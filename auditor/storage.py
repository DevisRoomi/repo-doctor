"""Ultra-lightweight SQLite + zlib local storage for Workspace projects, structured v2 reports, and Master Admin vault."""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import string
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import DB_PATH, DEFAULT_MAX_REPORTS_PER_PROJECT, FOLDER_COLORS, RULESET_VERSION

ENV_SETTING_FALLBACKS: dict[str, tuple[str, ...]] = {
    "gemini_api_key": ("GEMINI_API_KEY",),
    "openai_api_key": ("OPENAI_API_KEY",),
    "supabase_url": ("SUPABASE_URL",),
    "supabase_key": ("SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_KEY"),
    "netlify_token": ("NETLIFY_AUTH_TOKEN", "NETLIFY_TOKEN"),
    "vercel_token": ("VERCEL_TOKEN",),
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def slugify(name: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", name.strip().lower()).strip("-")
    return s or "project"


def generate_password(length: int = 12) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in pw)
            and any(c.isupper() for c in pw)
            and any(c.isdigit() for c in pw)
        ):
            return pw


class WorkspaceStorage:
    """Manages projects, zlib-compressed HTML + structured findings/remediation, dynamic folder locks, and settings."""

    def __init__(self, db_path: Path | str = DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 15000;")
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
        except sqlite3.OperationalError:
            pass
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    slug TEXT NOT NULL UNIQUE,
                    color TEXT NOT NULL DEFAULT 'blue',
                    repo_url TEXT NOT NULL DEFAULT '',
                    is_locked INTEGER NOT NULL DEFAULT 0,
                    password TEXT NOT NULL DEFAULT '',
                    latest_score INTEGER DEFAULT NULL,
                    latest_grade TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    mode TEXT NOT NULL DEFAULT 'quick',
                    score INTEGER NOT NULL DEFAULT 0,
                    grade TEXT NOT NULL DEFAULT 'C',
                    summary_json TEXT NOT NULL DEFAULT '{}',
                    html_zlib BLOB NOT NULL,
                    raw_size_bytes INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            # Safe non-destructive v2 column migrations on existing DBs
            existing_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(reports)").fetchall()
            }
            v2_columns = [
                ("commit_sha", "TEXT NOT NULL DEFAULT ''"),
                ("ruleset_version", "TEXT NOT NULL DEFAULT '1.0.0'"),
                ("findings_zlib", "BLOB DEFAULT NULL"),
                ("scorecard_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("stack_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("remediation_zlib", "BLOB DEFAULT NULL"),
                ("sarif_zlib", "BLOB DEFAULT NULL"),
            ]
            for col_name, col_def in v2_columns:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE reports ADD COLUMN {col_name} {col_def}")

    # ---------- Projects ----------

    def list_projects(self, include_passwords: bool = True) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT p.*,
                       COALESCE(agg.item_count, 0) AS item_count,
                       COALESCE(agg.compressed_bytes, 0) AS compressed_bytes
                FROM projects p
                LEFT JOIN (
                    SELECT project_id,
                           COUNT(*) AS item_count,
                           SUM(LENGTH(html_zlib)) AS compressed_bytes
                    FROM reports
                    GROUP BY project_id
                ) agg ON agg.project_id = p.id
                ORDER BY p.updated_at DESC, p.id DESC
                """
            ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["is_locked"] = bool(item["is_locked"])
            if not include_passwords:
                item.pop("password", None)
            results.append(item)
        return results

    def list_projects_with_reports(self, include_passwords: bool = True) -> list[dict[str, Any]]:
        """Fetches all projects and their reports in 2 SQL queries (eliminates N+1 in Dashboard API)."""
        projects = self.list_projects(include_passwords=include_passwords)
        if not projects:
            return []
        with self._connect() as conn:
            rep_rows = conn.execute(
                """
                SELECT id, project_id, title, mode, score, grade, summary_json,
                       commit_sha, ruleset_version,
                       (remediation_zlib IS NOT NULL) AS has_remediation,
                       (sarif_zlib IS NOT NULL) AS has_sarif,
                       LENGTH(html_zlib) AS compressed_bytes, raw_size_bytes, created_at
                FROM reports
                ORDER BY id DESC
                """
            ).fetchall()
        by_proj: dict[int, list[dict[str, Any]]] = {}
        for r in rep_rows:
            d = dict(r)
            d["has_remediation"] = bool(d.get("has_remediation"))
            d["has_sarif"] = bool(d.get("has_sarif"))
            try:
                d["summary"] = json.loads(d.pop("summary_json") or "{}")
            except json.JSONDecodeError:
                d["summary"] = {}
            by_proj.setdefault(d["project_id"], []).append(d)

        for p in projects:
            reps = by_proj.get(p["id"], [])
            p["reports"] = reps
            # Chronological score history for sparklines (oldest -> newest)
            p["score_history"] = [
                {"id": r["id"], "score": r["score"], "grade": r["grade"], "created_at": r["created_at"]}
                for r in reversed(reps)
            ]
        return projects

    def get_project(self, project_id: Optional[int] = None, slug: Optional[str] = None) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            if project_id is not None:
                row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            elif slug is not None:
                row = conn.execute("SELECT * FROM projects WHERE slug = ?", (slug,)).fetchone()
            else:
                return None
            if not row:
                return None
            item = dict(row)
            item["is_locked"] = bool(item["is_locked"])
            item["reports"] = self.list_reports(item["id"])
            item["item_count"] = len(item["reports"])
            return item

    def upsert_project(
        self,
        name: str,
        repo_url: str = "",
        color: Optional[str] = None,
        is_locked: Optional[bool] = None,
        password: Optional[str] = None,
    ) -> dict[str, Any]:
        slug = slugify(name)
        now = _now_iso()
        existing = self.get_project(slug=slug)
        if existing:
            new_color = color if color in FOLDER_COLORS else existing["color"]
            new_repo = repo_url or existing["repo_url"]
            new_locked = existing["is_locked"] if is_locked is None else bool(is_locked)
            new_pw = existing["password"] if password is None else password
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE projects
                    SET name = ?, color = ?, repo_url = ?, is_locked = ?, password = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (name.strip(), new_color, new_repo, int(new_locked), new_pw, now, existing["id"]),
                )
            return self.get_project(project_id=existing["id"])  # type: ignore[return-value]

        color_keys = list(FOLDER_COLORS.keys())
        chosen_color = color if color in FOLDER_COLORS else color_keys[abs(hash(slug)) % len(color_keys)]
        locked_val = 1 if is_locked else 0
        pw_val = password or ""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO projects (name, slug, color, repo_url, is_locked, password, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (name.strip(), slug, chosen_color, repo_url, locked_val, pw_val, now, now),
            )
            pid = cur.lastrowid
        return self.get_project(project_id=pid)  # type: ignore[return-value]

    def update_project_settings(
        self,
        project_id: int,
        name: Optional[str] = None,
        color: Optional[str] = None,
        is_locked: Optional[bool] = None,
        password: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        existing = self.get_project(project_id=project_id)
        if not existing:
            return None
        new_name = name.strip() if name and name.strip() else existing["name"]
        new_color = color if color in FOLDER_COLORS else existing["color"]
        new_locked = existing["is_locked"] if is_locked is None else bool(is_locked)
        new_pw = existing["password"] if password is None else password
        if new_locked and not new_pw.strip():
            new_pw = generate_password(10)
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE projects
                SET name = ?, color = ?, is_locked = ?, password = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_name, new_color, int(new_locked), new_pw, _now_iso(), project_id),
            )
        return self.get_project(project_id=project_id)

    def delete_project(self, project_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
            deleted = cur.rowcount > 0
        if deleted:
            self.vacuum()
        return deleted

    # ---------- Reports ----------

    def save_report(
        self,
        project_id: int,
        title: str,
        mode: str,
        score: int,
        grade: str,
        summary: dict[str, Any],
        html_content: str,
        *,
        commit_sha: str = "",
        ruleset_version: str = RULESET_VERSION,
        findings: list[dict[str, Any]] | None = None,
        scorecard: dict[str, Any] | None = None,
        stack: dict[str, Any] | None = None,
        remediation_md: str = "",
        sarif_json: str = "",
        max_reports_per_project: int | None = None,
    ) -> int:
        raw_bytes = html_content.encode("utf-8")
        compressed = zlib.compress(raw_bytes, level=9)
        findings_blob = (
            zlib.compress(json.dumps(findings, ensure_ascii=False).encode("utf-8"), level=9)
            if findings is not None
            else None
        )
        rem_blob = zlib.compress(remediation_md.encode("utf-8"), level=9) if remediation_md else None
        sarif_blob = zlib.compress(sarif_json.encode("utf-8"), level=9) if sarif_json else None
        now = _now_iso()
        limit = max_reports_per_project
        if limit is None:
            try:
                raw_lim = self.get_settings().get("max_reports_per_project", "")
                limit = int(raw_lim) if str(raw_lim).strip() != "" else DEFAULT_MAX_REPORTS_PER_PROJECT
            except (TypeError, ValueError):
                limit = DEFAULT_MAX_REPORTS_PER_PROJECT
        pruned = 0
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO reports (
                    project_id, title, mode, score, grade, summary_json, html_zlib,
                    raw_size_bytes, created_at, commit_sha, ruleset_version,
                    findings_zlib, scorecard_json, stack_json, remediation_zlib, sarif_zlib
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id,
                    title,
                    mode,
                    int(score),
                    grade,
                    json.dumps(summary, ensure_ascii=False),
                    compressed,
                    len(raw_bytes),
                    now,
                    commit_sha or "",
                    ruleset_version or RULESET_VERSION,
                    findings_blob,
                    json.dumps(scorecard or {}, ensure_ascii=False),
                    json.dumps(stack or {}, ensure_ascii=False),
                    rem_blob,
                    sarif_blob,
                ),
            )
            rid = cur.lastrowid
            conn.execute(
                """
                UPDATE projects
                SET latest_score = ?, latest_grade = ?, updated_at = ?
                WHERE id = ?
                """,
                (int(score), grade, now, project_id),
            )
            if limit and limit > 0:
                del_cur = conn.execute(
                    """
                    DELETE FROM reports
                    WHERE project_id = ?
                      AND id NOT IN (
                          SELECT id FROM reports
                          WHERE project_id = ?
                          ORDER BY id DESC
                          LIMIT ?
                      )
                    """,
                    (project_id, project_id, int(limit)),
                )
                pruned = del_cur.rowcount
        if pruned > 0:
            self.vacuum()
        return int(rid)

    def list_reports(self, project_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, project_id, title, mode, score, grade, summary_json,
                       commit_sha, ruleset_version,
                       (remediation_zlib IS NOT NULL) AS has_remediation,
                       (sarif_zlib IS NOT NULL) AS has_sarif,
                       LENGTH(html_zlib) AS compressed_bytes, raw_size_bytes, created_at
                FROM reports
                WHERE project_id = ?
                ORDER BY id DESC
                """,
                (project_id,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["has_remediation"] = bool(d.get("has_remediation"))
            d["has_sarif"] = bool(d.get("has_sarif"))
            try:
                d["summary"] = json.loads(d.pop("summary_json") or "{}")
            except json.JSONDecodeError:
                d["summary"] = {}
            out.append(d)
        return out

    def get_latest_report_snapshot(self, project_id: int) -> Optional[dict[str, Any]]:
        """Returns structured findings, score, and metadata of the most recent saved report for Audit Diff."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, title, score, grade, commit_sha, ruleset_version, findings_zlib, created_at
                FROM reports
                WHERE project_id = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (project_id,),
            ).fetchone()
        if not row:
            return None
        findings_list: list[dict[str, Any]] = []
        if row["findings_zlib"]:
            try:
                findings_list = json.loads(zlib.decompress(row["findings_zlib"]).decode("utf-8"))
            except Exception:
                findings_list = []
        return {
            "id": row["id"],
            "title": row["title"],
            "score": row["score"],
            "grade": row["grade"],
            "commit_sha": row["commit_sha"] or "",
            "ruleset_version": row["ruleset_version"] or "1.0.0",
            "created_at": row["created_at"],
            "findings": findings_list,
        }

    def get_score_history(self, project_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, title, score, grade, commit_sha, created_at
                FROM reports
                WHERE project_id = ?
                ORDER BY id ASC
                """,
                (project_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_report_html(self, report_id: int) -> Optional[str]:
        with self._connect() as conn:
            row = conn.execute("SELECT html_zlib FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row:
            return None
        return zlib.decompress(row["html_zlib"]).decode("utf-8")

    def get_report_remediation(self, report_id: int) -> Optional[str]:
        with self._connect() as conn:
            row = conn.execute("SELECT remediation_zlib FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row or not row["remediation_zlib"]:
            return None
        return zlib.decompress(row["remediation_zlib"]).decode("utf-8")

    def get_report_sarif(self, report_id: int) -> Optional[str]:
        with self._connect() as conn:
            row = conn.execute("SELECT sarif_zlib FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row or not row["sarif_zlib"]:
            return None
        return zlib.decompress(row["sarif_zlib"]).decode("utf-8")

    def get_report_findings(self, report_id: int) -> Optional[list[dict[str, Any]]]:
        with self._connect() as conn:
            row = conn.execute("SELECT findings_zlib FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row or not row["findings_zlib"]:
            return None
        return json.loads(zlib.decompress(row["findings_zlib"]).decode("utf-8"))

    def get_report_meta(self, report_id: int) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, project_id, title, mode, score, grade, summary_json,
                       commit_sha, ruleset_version,
                       LENGTH(html_zlib) AS compressed_bytes, raw_size_bytes, created_at
                FROM reports WHERE id = ?
                """,
                (report_id,),
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["summary"] = json.loads(d.pop("summary_json") or "{}")
        return d

    def delete_report(self, report_id: int) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT project_id FROM reports WHERE id = ?", (report_id,)).fetchone()
            if not row:
                return False
            project_id = row["project_id"]
            conn.execute("DELETE FROM reports WHERE id = ?", (report_id,))
            latest = conn.execute(
                "SELECT score, grade FROM reports WHERE project_id = ? ORDER BY id DESC LIMIT 1",
                (project_id,),
            ).fetchone()
            if latest:
                conn.execute(
                    "UPDATE projects SET latest_score = ?, latest_grade = ?, updated_at = ? WHERE id = ?",
                    (latest["score"], latest["grade"], _now_iso(), project_id),
                )
            else:
                conn.execute(
                    "UPDATE projects SET latest_score = NULL, latest_grade = '', updated_at = ? WHERE id = ?",
                    (_now_iso(), project_id),
                )
        self.vacuum()
        return True

    def clear_all_reports(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM reports")
            conn.execute("UPDATE projects SET latest_score = NULL, latest_grade = ''")
            deleted = cur.rowcount
        self.vacuum()
        return deleted

    # ---------- Settings ----------

    def get_settings(self, *, include_env_fallbacks: bool = True) -> dict[str, str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
        data = {r["key"]: r["value"] for r in rows}
        if include_env_fallbacks:
            for key, env_names in ENV_SETTING_FALLBACKS.items():
                if not data.get(key):
                    for env_name in env_names:
                        env_val = os.environ.get(env_name, "").strip()
                        if env_val:
                            data[key] = env_val
                            break
        return data

    def set_settings(self, updates: dict[str, str]) -> dict[str, str]:
        with self._connect() as conn:
            for k, v in updates.items():
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (str(k), str(v)),
                )
        return self.get_settings()

    # ---------- Maintenance ----------

    def vacuum(self) -> None:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        try:
            conn.execute("PRAGMA busy_timeout = 15000;")
            conn.execute("VACUUM;")
        except sqlite3.OperationalError:
            pass
        finally:
            conn.close()

    def get_storage_stats(self) -> dict[str, Any]:
        db_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
        with self._connect() as conn:
            p_count = conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
            r_count = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            raw_total = conn.execute("SELECT COALESCE(SUM(raw_size_bytes), 0) FROM reports").fetchone()[0]
            comp_total = conn.execute("SELECT COALESCE(SUM(LENGTH(html_zlib)), 0) FROM reports").fetchone()[0]
        ratio = round((1 - comp_total / raw_total) * 100, 1) if raw_total > 0 else 0.0
        return {
            "db_path": str(self.db_path),
            "db_bytes": db_bytes,
            "db_kb": round(db_bytes / 1024, 2),
            "project_count": p_count,
            "report_count": r_count,
            "raw_html_kb": round(raw_total / 1024, 2),
            "compressed_kb": round(comp_total / 1024, 2),
            "compression_saved_pct": ratio,
        }
