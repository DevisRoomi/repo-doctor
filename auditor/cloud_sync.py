"""Optional zero-dependency Supabase REST Cloud Sync adapter (keeps laptop storage near 0%)."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
import zlib
from typing import Any

from .storage import WorkspaceStorage


class SupabaseSyncError(RuntimeError):
    pass


class SupabaseSync:
    """Syncs local SQLite Workspace projects and compressed reports to Supabase Postgres via PostgREST."""

    def __init__(self, url: str, api_key: str):
        self.url = url.rstrip("/")
        self.api_key = api_key.strip()
        if not self.url or not self.api_key:
            raise SupabaseSyncError("SUPABASE_URL dan SUPABASE_KEY harus diisi dulu di Settings.")

    def _request(self, method: str, endpoint: str, payload: Any = None, extra_headers: dict[str, str] | None = None) -> Any:
        headers = {
            "apikey": self.api_key,
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if extra_headers:
            headers.update(extra_headers)
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(f"{self.url}/rest/v1/{endpoint}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                body = resp.read().decode("utf-8")
                return json.loads(body) if body.strip() else None
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            raise SupabaseSyncError(f"Supabase HTTP {e.code}: {err_body}") from e
        except Exception as e:
            raise SupabaseSyncError(f"Gagal terhubung ke Supabase: {e}") from e

    def push(self, storage: WorkspaceStorage) -> dict[str, int]:
        projects = storage.list_projects(include_passwords=True)
        pushed_projects = 0
        pushed_reports = 0

        for proj in projects:
            payload = {
                "slug": proj["slug"],
                "name": proj["name"],
                "color": proj["color"],
                "repo_url": proj["repo_url"],
                "is_locked": bool(proj["is_locked"]),
                "password": proj["password"],
                "latest_score": proj["latest_score"],
                "latest_grade": proj["latest_grade"] or "",
                "updated_at": proj["updated_at"],
            }
            self._request(
                "POST",
                "audit_projects?on_conflict=slug",
                payload=payload,
                extra_headers={"Prefer": "resolution=merge-duplicates,return=minimal"},
            )
            pushed_projects += 1

            reports = storage.list_reports(proj["id"])
            for rep in reports:
                html = storage.get_report_html(rep["id"]) or ""
                comp_b64 = base64.b64encode(zlib.compress(html.encode("utf-8"), level=9)).decode("ascii")
                rep_key = f"{proj['slug']}::{rep['created_at']}::{rep['title']}"
                rep_payload = {
                    "report_key": rep_key,
                    "project_slug": proj["slug"],
                    "title": rep["title"],
                    "mode": rep["mode"],
                    "score": rep["score"],
                    "grade": rep["grade"],
                    "summary_json": rep.get("summary", {}),
                    "html_zlib_b64": comp_b64,
                    "created_at": rep["created_at"],
                }
                self._request(
                    "POST",
                    "audit_reports?on_conflict=report_key",
                    payload=rep_payload,
                    extra_headers={"Prefer": "resolution=merge-duplicates,return=minimal"},
                )
                pushed_reports += 1

        return {"pushed_projects": pushed_projects, "pushed_reports": pushed_reports}

    def pull(self, storage: WorkspaceStorage) -> dict[str, int]:
        remote_projects = self._request("GET", "audit_projects?select=*") or []
        remote_reports = self._request("GET", "audit_reports?select=*&order=created_at.asc") or []

        pulled_projects = 0
        pulled_reports = 0
        slug_to_id: dict[str, int] = {}

        for rp in remote_projects:
            proj = storage.upsert_project(
                name=rp["name"],
                repo_url=rp.get("repo_url", ""),
                color=rp.get("color", "blue"),
                is_locked=bool(rp.get("is_locked", False)),
                password=rp.get("password", ""),
            )
            slug_to_id[proj["slug"]] = proj["id"]
            pulled_projects += 1

        for rr in remote_reports:
            pid = slug_to_id.get(rr["project_slug"])
            if not pid:
                continue
            existing_titles = {(r["title"], r["created_at"]) for r in storage.list_reports(pid)}
            if (rr["title"], rr["created_at"]) in existing_titles:
                continue
            html = zlib.decompress(base64.b64decode(rr["html_zlib_b64"])).decode("utf-8")
            storage.save_report(
                project_id=pid,
                title=rr["title"],
                mode=rr.get("mode", "quick"),
                score=int(rr.get("score", 0)),
                grade=rr.get("grade", "C"),
                summary=rr.get("summary_json") or {},
                html_content=html,
            )
            pulled_reports += 1

        return {"pulled_projects": pulled_projects, "pulled_reports": pulled_reports}
