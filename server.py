"""Zero-dependency local Master Admin Web Dashboard server (http://127.0.0.1:8765).

Hardened in v2.0:
- Path.is_relative_to() protection against sibling-prefix traversal
- Origin/Host localhost guard against cross-site CSRF on mutating endpoints
- No raw stack trace leakage in HTTP 500 responses
- Zero N+1 queries on /api/state
- Download endpoints for AI_REMEDIATION_PACK.md & SARIF 2.1.0
"""

from __future__ import annotations

import json
import mimetypes
import secrets
import sys
import threading
import webbrowser
from datetime import datetime
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from auditor.ai_client import run_byok_analysis
from auditor.cloud_sync import SupabaseSync
from auditor.config import DEFAULT_PORTAL_DIR, FOLDER_COLORS, RULESET_VERSION, TEMPLATES_DIR
from auditor.deployer import deploy_portal
from auditor.detector import infer_project_name
from auditor.publisher import publish_static_portal
from auditor.renderer import render_report_html
from auditor.scanner_runner import run_deterministic_scan
from auditor.scanners.common import cleanup_stale_temp_clones
from auditor.storage import WorkspaceStorage, generate_password


def _is_allowed_local_origin(origin: str) -> bool:
    """Allows empty Origin (direct curl/local client) or explicit 127.0.0.1 / localhost origins."""
    if not origin:
        return True
    parsed = urlparse(origin)
    return parsed.scheme in {"http", "https"} and parsed.hostname in {"127.0.0.1", "localhost", "::1"}


def make_handler(storage: WorkspaceStorage, portal_dir: Path, session_token: str = ""):
    portal_root = portal_dir.resolve()
    required_token = session_token.strip()

    class MasterAdminHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _is_authorized(self) -> bool:
            if not required_token:
                return True
            hdr_tok = self.headers.get("X-RepoDoctor-Token", "").strip()
            if hdr_tok and secrets.compare_digest(hdr_tok, required_token):
                return True
            raw_cookie = self.headers.get("Cookie", "")
            if raw_cookie:
                jar = SimpleCookie()
                try:
                    jar.load(raw_cookie)
                except Exception:
                    return False
                morsel = jar.get("rd_session")
                if morsel and secrets.compare_digest(morsel.value, required_token):
                    return True
            return False

        def _require_auth_json(self) -> bool:
            if self._is_authorized():
                return True
            self._send_json({"error": "Unauthorized: buka dashboard lewat URL bertoken di terminal."}, 401)
            return False

        def _send_json(self, data: Any, status: int = 200) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _send_text(self, text: str, content_type: str = "text/plain; charset=utf-8", status: int = 200, filename: str = "") -> None:
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html_text: str, status: int = 200) -> None:
            self._send_text(html_text, content_type="text/html; charset=utf-8", status=status)

        def _check_csrf_origin(self) -> bool:
            origin = self.headers.get("Origin", "").strip()
            if not _is_allowed_local_origin(origin):
                self._send_json({"error": "Forbidden: cross-origin mutation rejected."}, 403)
                return False
            return True

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 5_000_000:
                raise ValueError("Payload terlalu besar (maksimal 5 MB).")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")

        def _serve_portal_file(self, sub_path: str) -> None:
            rel = sub_path.lstrip("/") or "index.html"
            try:
                target = (portal_root / rel).resolve()
            except OSError:
                self._send_html("<h3>Path tidak valid.</h3>", status=400)
                return
            if not target.is_relative_to(portal_root) or not target.exists() or target.is_dir():
                self._send_html(
                    "<h3>Portal belum di-build.</h3><p>Klik tombol <strong>Build Portal Siap Deploy</strong> dulu di Master Admin Dashboard.</p>",
                    status=404,
                )
                return
            mime, _ = mimetypes.guess_type(str(target))
            body = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/" or path == "/index.html":
                if required_token:
                    qs = parse_qs(parsed.query)
                    q_tok = (qs.get("token") or [""])[0].strip()
                    if q_tok and secrets.compare_digest(q_tok, required_token):
                        self.send_response(HTTPStatus.FOUND)
                        self.send_header("Set-Cookie", f"rd_session={required_token}; HttpOnly; SameSite=Strict; Path=/")
                        self.send_header("Location", "/")
                        self.send_header("Cache-Control", "no-store")
                        self.end_headers()
                        return
                    if not self._is_authorized():
                        self._send_html(
                            "<!doctype html><html><head><meta charset='utf-8'><title>Repo Doctor — Sesi Terkunci</title>"
                            "<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:grid;place-items:center;min-height:100vh;margin:0;padding:24px}"
                            ".card{max-width:480px;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px}"
                            "h2{margin:0 0 10px;color:#38bdf8}p{color:#cbd5e1;line-height:1.6}code{background:#0f172a;padding:2px 6px;border-radius:6px;color:#fbbf24}</style></head>"
                            "<body><div class='card'><h2>Master Admin Terkunci</h2>"
                            "<p>Demi melindungi Master Password Vault dari script lokal lain, dashboard ini memakai token sesi acak.</p>"
                            "<p>Buka URL lengkap bertoken (<code>http://127.0.0.1:PORT/?token=...</code>) yang tampil di terminal <code>audit.py serve</code>.</p>"
                            "</div></body></html>",
                            status=401,
                        )
                        return
                tpl = (TEMPLATES_DIR / "dashboard.html").read_text(encoding="utf-8")
                self._send_html(tpl)
                return

            if path == "/portal":
                self.send_response(HTTPStatus.MOVED_PERMANENTLY)
                self.send_header("Location", "/portal/")
                self.end_headers()
                return

            if path.startswith("/portal/"):
                self._serve_portal_file(path[len("/portal/"):])
                return

            if not self._require_auth_json():
                return

            if path == "/api/state":
                projects = storage.list_projects_with_reports(include_passwords=True)
                settings = storage.get_settings()
                safe_settings = {
                    "workspace_title": settings.get("workspace_title", "Workspace"),
                    "gemini_api_key_set": bool(settings.get("gemini_api_key")),
                    "openai_api_key_set": bool(settings.get("openai_api_key")),
                    "supabase_url": settings.get("supabase_url", ""),
                    "supabase_key_set": bool(settings.get("supabase_key")),
                    "deploy_provider": settings.get("deploy_provider", "netlify_api"),
                    "netlify_site_id": settings.get("netlify_site_id", ""),
                    "netlify_token_set": bool(settings.get("netlify_token")),
                    "vercel_token_set": bool(settings.get("vercel_token")),
                    "portal_git_url": settings.get("portal_git_url", ""),
                    "portal_git_branch": settings.get("portal_git_branch", "main"),
                    "live_portal_url": settings.get("live_portal_url", ""),
                }
                self._send_json(
                    {
                        "ruleset_version": RULESET_VERSION,
                        "projects": projects,
                        "colors": FOLDER_COLORS,
                        "storage": storage.get_storage_stats(),
                        "settings": safe_settings,
                        "portal_built": (portal_root / "index.html").exists(),
                    }
                )
                return

            if path.startswith("/api/reports/") and path.endswith("/html"):
                try:
                    rid = int(path.split("/")[3])
                except ValueError:
                    self._send_json({"error": "ID laporan tidak valid"}, 400)
                    return
                html_doc = storage.get_report_html(rid)
                if html_doc is None:
                    self._send_html("<h3>Laporan tidak ditemukan.</h3>", 404)
                    return
                self._send_html(html_doc)
                return

            if path.startswith("/api/reports/") and path.endswith("/remediation.md"):
                try:
                    rid = int(path.split("/")[3])
                except ValueError:
                    self._send_json({"error": "ID laporan tidak valid"}, 400)
                    return
                md = storage.get_report_remediation(rid)
                if md is None:
                    self._send_json({"error": "AI Remediation Pack belum tersedia untuk laporan versi lama ini."}, 404)
                    return
                self._send_text(md, content_type="text/markdown; charset=utf-8", filename=f"AI_REMEDIATION_PACK_{rid}.md")
                return

            if path.startswith("/api/reports/") and path.endswith("/sarif"):
                try:
                    rid = int(path.split("/")[3])
                except ValueError:
                    self._send_json({"error": "ID laporan tidak valid"}, 400)
                    return
                sarif = storage.get_report_sarif(rid)
                if sarif is None:
                    self._send_json({"error": "Ekspor SARIF belum tersedia untuk laporan versi lama ini."}, 404)
                    return
                self._send_text(sarif, content_type="application/sarif+json; charset=utf-8", filename=f"repo-doctor-{rid}.sarif")
                return

            if path == "/api/generate-password":
                self._send_json({"password": generate_password(12)})
                return

            self._send_json({"error": "Endpoint tidak ditemukan"}, 404)

        def do_POST(self) -> None:
            if not self._check_csrf_origin():
                return
            if not self._require_auth_json():
                return
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json()

                if path == "/api/audit":
                    target = str(body.get("target") or "").strip()
                    if not target:
                        self._send_json({"error": "URL GitHub atau path folder lokal wajib diisi."}, 400)
                        return
                    project_name = str(body.get("project_name") or "").strip() or infer_project_name(target)
                    color = body.get("color") or None
                    is_locked = bool(body.get("is_locked", False))
                    password = str(body.get("password") or "").strip()
                    if is_locked and not password:
                        password = generate_password(10)
                    mode = str(body.get("mode") or "quick").strip().lower()
                    run_tests = bool(body.get("run_tests", False))
                    theme = str(body.get("theme") or "").strip().lower() or None

                    facts = run_deterministic_scan(
                        target,
                        run_tests=run_tests,
                        project_name=project_name,
                    )

                    ai_payload = None
                    if mode in {"gemini", "openai"}:
                        settings = storage.get_settings()
                        key_name = "gemini_api_key" if mode == "gemini" else "openai_api_key"
                        ai_payload = run_byok_analysis(
                            facts,
                            provider=mode,
                            api_key=settings.get(key_name, ""),
                        )

                    existing_proj = storage.get_project(slug=project_name.lower().replace(" ", "-"))
                    prev_snapshot = storage.get_latest_report_snapshot(existing_proj["id"]) if existing_proj else None
                    score_history = storage.get_score_history(existing_proj["id"]) if existing_proj else []

                    html_doc, summary = render_report_html(
                        facts,
                        ai_payload,
                        previous_snapshot=prev_snapshot,
                        score_history=score_history,
                        default_theme=theme,
                    )
                    proj = storage.upsert_project(
                        name=project_name,
                        repo_url=facts["meta"]["repo_url"] or target,
                        color=color,
                        is_locked=is_locked if body.get("set_lock_on_create") else None,
                        password=password if body.get("set_lock_on_create") else None,
                    )
                    stamp = datetime.now().strftime("%d %b %Y %H:%M")
                    title = f"Audit {project_name} ({stamp})"
                    artifacts = summary.pop("_artifacts", {})
                    rep_id = storage.save_report(
                        project_id=proj["id"],
                        title=title,
                        mode=summary["audit_mode"],
                        score=summary["overall_score"],
                        grade=summary["overall_grade"],
                        summary=summary,
                        html_content=html_doc,
                        commit_sha=(facts.get("stack") or {}).get("git", {}).get("commit_sha", ""),
                        ruleset_version=summary.get("ruleset_version", RULESET_VERSION),
                        findings=artifacts.get("findings"),
                        scorecard=artifacts.get("scorecard"),
                        stack=facts.get("stack"),
                        remediation_md=artifacts.get("remediation_md", ""),
                        sarif_json=artifacts.get("sarif_json", ""),
                    )
                    self._send_json(
                        {
                            "ok": True,
                            "project_id": proj["id"],
                            "report_id": rep_id,
                            "score": summary["overall_score"],
                            "grade": summary["overall_grade"],
                            "total_findings": summary["total_findings"],
                            "was_temp_cleaned": facts["meta"]["was_temp_cloned_and_cleaned"],
                        }
                    )
                    return

                if path == "/api/publish":
                    settings = storage.get_settings()
                    ws_title = settings.get("workspace_title", "Workspace")
                    res = publish_static_portal(storage, out_dir=portal_root, workspace_title=ws_title)
                    deploy_res = None
                    if body.get("deploy"):
                        deploy_res = deploy_portal(portal_root, settings)
                        if deploy_res.get("url") and str(deploy_res["url"]).startswith("http"):
                            storage.set_settings({"live_portal_url": str(deploy_res["url"])})
                    self._send_json({"ok": True, **res, "deploy": deploy_res})
                    return

                if path == "/api/settings":
                    updates: dict[str, str] = {}
                    secret_keys = {"gemini_api_key", "openai_api_key", "supabase_key", "netlify_token", "vercel_token"}
                    allowed_keys = (
                        "workspace_title",
                        "gemini_api_key",
                        "openai_api_key",
                        "supabase_url",
                        "supabase_key",
                        "deploy_provider",
                        "netlify_site_id",
                        "netlify_token",
                        "vercel_token",
                        "portal_git_url",
                        "portal_git_branch",
                        "live_portal_url",
                    )
                    for k in allowed_keys:
                        if k in body and body[k] is not None:
                            val = str(body[k]).strip()
                            if k in secret_keys and val == "":
                                continue
                            updates[k] = val
                    storage.set_settings(updates)
                    self._send_json({"ok": True})
                    return

                if path == "/api/sync":
                    direction = str(body.get("direction") or "push").lower()
                    settings = storage.get_settings()
                    syncer = SupabaseSync(settings.get("supabase_url", ""), settings.get("supabase_key", ""))
                    if direction == "push":
                        res = syncer.push(storage)
                    elif direction == "pull":
                        res = syncer.pull(storage)
                    else:
                        self._send_json({"error": "direction harus 'push' atau 'pull'"}, 400)
                        return
                    self._send_json({"ok": True, **res})
                    return

                if path == "/api/storage/clear-reports":
                    count = storage.clear_all_reports()
                    self._send_json({"ok": True, "deleted_reports": count})
                    return

                self._send_json({"error": "Endpoint tidak ditemukan"}, 404)
            except Exception as e:
                print(f"[Repo Doctor Server Error] {type(e).__name__}: {e}", file=sys.stderr)
                self._send_json({"error": str(e) or "Terjadi kesalahan internal server."}, 500)

        def do_PATCH(self) -> None:
            if not self._check_csrf_origin():
                return
            if not self._require_auth_json():
                return
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json()
                if path.startswith("/api/projects/"):
                    pid = int(path.split("/")[3])
                    updated = storage.update_project_settings(
                        project_id=pid,
                        name=body.get("name"),
                        color=body.get("color"),
                        is_locked=body.get("is_locked") if "is_locked" in body else None,
                        password=body.get("password") if "password" in body else None,
                    )
                    if not updated:
                        self._send_json({"error": "Proyek tidak ditemukan"}, 404)
                        return
                    self._send_json({"ok": True, "project": updated})
                    return
                self._send_json({"error": "Endpoint tidak ditemukan"}, 404)
            except Exception as e:
                print(f"[Repo Doctor Server Error] {type(e).__name__}: {e}", file=sys.stderr)
                self._send_json({"error": str(e) or "Gagal memperbarui data."}, 500)

        def do_DELETE(self) -> None:
            if not self._check_csrf_origin():
                return
            if not self._require_auth_json():
                return
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                if path.startswith("/api/projects/"):
                    pid = int(path.split("/")[3])
                    ok = storage.delete_project(pid)
                    self._send_json({"ok": ok})
                    return
                if path.startswith("/api/reports/"):
                    rid = int(path.split("/")[3])
                    ok = storage.delete_report(rid)
                    self._send_json({"ok": ok})
                    return
                self._send_json({"error": "Endpoint tidak ditemukan"}, 404)
            except Exception as e:
                print(f"[Repo Doctor Server Error] {type(e).__name__}: {e}", file=sys.stderr)
                self._send_json({"error": str(e) or "Gagal menghapus data."}, 500)

    return MasterAdminHandler


def run_server(
    port: int = 8765,
    db_path: Path | None = None,
    portal_dir: Path = DEFAULT_PORTAL_DIR,
    *,
    open_browser: bool = False,
) -> None:
    cleaned = cleanup_stale_temp_clones()
    storage = WorkspaceStorage(db_path) if db_path else WorkspaceStorage()
    session_token = secrets.token_urlsafe(24)
    handler_cls = make_handler(storage, portal_dir, session_token=session_token)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler_cls)
    launch_url = f"http://127.0.0.1:{port}/?token={session_token}"
    print(f"\n  Repo Doctor Studio v{RULESET_VERSION} — Master Admin Dashboard (Session-Protected)")
    print(f"  Buka di browser : {launch_url}")
    print(f"  Database lokal  : {storage.db_path}")
    if cleaned:
        print(f"  Temp cleanup    : {cleaned} folder clone lama dibersihkan otomatis.")
    print(f"  Tekan Ctrl+C untuk mematikan (0% RAM saat ditutup).\n")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(launch_url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer dimatikan bersih. Terima kasih!")
    finally:
        server.server_close()
