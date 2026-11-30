"""Ultra-lightweight SQLite + zlib local storage for Workspace projects, reports, and Master Admin vault."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
import string
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import DB_PATH, FOLDER_COLORS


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
    """Manages projects, zlib-compressed HTML reports, dynamic folder locks, and settings in 1 tiny SQLite file."""

    def __init__(self, db_path: Path | str = DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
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

    # ---------- Projects ----------

    def list_projects(self, include_passwords: bool = True) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT p.*,
                       (SELECT COUNT(*) FROM reports r WHERE r.project_id = p.id) AS item_count,
                       (SELECT COALESCE(SUM(LENGTH(r.html_zlib)), 0) FROM reports r WHERE r.project_id = p.id) AS compressed_bytes
                FROM projects p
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
    ) -> int:
        raw_bytes = html_content.encode("utf-8")
        compressed = zlib.compress(raw_bytes, level=9)
        now = _now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO reports (project_id, title, mode, score, grade, summary_json, html_zlib, raw_size_bytes, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        return int(rid)

    def list_reports(self, project_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, project_id, title, mode, score, grade, summary_json,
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
            try:
                d["summary"] = json.loads(d.pop("summary_json") or "{}")
            except json.JSONDecodeError:
                d["summary"] = {}
            out.append(d)
        return out

    def get_report_html(self, report_id: int) -> Optional[str]:
        with self._connect() as conn:
            row = conn.execute("SELECT html_zlib FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row:
            return None
        return zlib.decompress(row["html_zlib"]).decode("utf-8")

    def get_report_meta(self, report_id: int) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, project_id, title, mode, score, grade, summary_json,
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

    def get_settings(self) -> dict[str, str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
        return {r["key"]: r["value"] for r in rows}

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
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute("VACUUM;")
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
