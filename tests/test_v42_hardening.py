"""Unit tests for Repo Doctor v4.2.0 Master Final Hardening."""

from __future__ import annotations

import http.client
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor.config import RULESET_VERSION
from auditor.scanners.common import (
    cleanup_stale_temp_clones,
    iter_repo_files,
    read_text_safe,
    repo_scan_cache,
    safe_rmtree,
)
from auditor.storage import WorkspaceStorage
from server import make_handler


class TestV42Hardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="repo_auditor_v42_"))

    def tearDown(self) -> None:
        safe_rmtree(self.tmp)

    def test_ruleset_version_is_4_2_0(self) -> None:
        self.assertEqual(RULESET_VERSION, "4.2.0")

    def test_sqlite_wal_mode_and_report_auto_prune(self) -> None:
        storage = WorkspaceStorage(self.tmp / "workspace.db")
        with storage._connect() as conn:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        self.assertEqual(str(mode).lower(), "wal")

        proj = storage.upsert_project(name="PruneDemo", repo_url="https://github.com/a/b")
        for i in range(6):
            storage.save_report(
                project_id=proj["id"],
                title=f"Audit #{i + 1}",
                mode="quick",
                score=70 + i,
                grade="B",
                summary={"i": i},
                html_content=f"<html><body>Report {i}</body></html>",
                max_reports_per_project=3,
            )
        reports = storage.list_reports(proj["id"])
        self.assertEqual(len(reports), 3)
        self.assertEqual(reports[0]["title"], "Audit #6")
        self.assertEqual(reports[-1]["title"], "Audit #4")

    def test_env_setting_fallback_without_db_plaintext(self) -> None:
        storage = WorkspaceStorage(self.tmp / "env.db")
        prev = os.environ.get("NETLIFY_AUTH_TOKEN")
        try:
            os.environ["NETLIFY_AUTH_TOKEN"] = "nfp_test_env_fallback_123"
            settings = storage.get_settings()
            self.assertEqual(settings.get("netlify_token"), "nfp_test_env_fallback_123")
            raw_db_settings = storage.get_settings(include_env_fallbacks=False)
            self.assertNotIn("netlify_token", raw_db_settings)
        finally:
            if prev is None:
                os.environ.pop("NETLIFY_AUTH_TOKEN", None)
            else:
                os.environ["NETLIFY_AUTH_TOKEN"] = prev

    def test_stale_temp_clone_cleanup_handles_readonly_files(self) -> None:
        prefix = f"repo_auditor_test_stale_{os.getpid()}_"
        stale_dir = Path(tempfile.mkdtemp(prefix=prefix))
        fresh_dir = Path(tempfile.mkdtemp(prefix=prefix))
        try:
            ro_file = stale_dir / "pack.idx"
            ro_file.write_text("locked", encoding="utf-8")
            os.chmod(ro_file, stat.S_IREAD)
            old_ts = time.time() - 5 * 3600
            os.utime(stale_dir, (old_ts, old_ts))

            removed = cleanup_stale_temp_clones(max_age_hours=2.0, prefix=prefix)
            self.assertGreaterEqual(removed, 1)
            self.assertFalse(stale_dir.exists())
            self.assertTrue(fresh_dir.exists())
        finally:
            safe_rmtree(stale_dir)
            safe_rmtree(fresh_dir)

    def test_single_pass_repo_scan_cache_and_release(self) -> None:
        sample = self.tmp / "sample.py"
        sample.write_text("print('hello world')\n", encoding="utf-8")

        with repo_scan_cache(self.tmp) as state:
            first_files = list(iter_repo_files(self.tmp))
            second_files = list(iter_repo_files(self.tmp))
            self.assertEqual(first_files, second_files)
            self.assertGreaterEqual(state["walk_hits"], 1)

            t1 = read_text_safe(sample)
            t2 = read_text_safe(sample)
            self.assertEqual(t1, t2)
            self.assertGreaterEqual(state["text_hits"], 1)

        # Cache cleared after context exit
        self.assertEqual(len(state["texts"]), 0)
        self.assertIsNone(state["files_no_assets"])

    def test_server_session_token_guard(self) -> None:
        storage = WorkspaceStorage(self.tmp / "srv.db")
        portal_dir = self.tmp / "portal"
        portal_dir.mkdir(parents=True, exist_ok=True)
        token = "secret_session_tok_xyz"
        handler_cls = make_handler(storage, portal_dir, session_token=token)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. Unauthenticated /api/state -> 401
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/state")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 401)
            conn.close()

            # 2. Unauthenticated / -> 401 lock page
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 401)
            self.assertIn("Terkunci", body)
            conn.close()

            # 3. Valid /?token=... -> 302 with HttpOnly SameSite=Strict cookie
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", f"/?token={token}")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 302)
            cookie_hdr = resp.getheader("Set-Cookie") or ""
            self.assertIn(f"rd_session={token}", cookie_hdr)
            self.assertIn("HttpOnly", cookie_hdr)
            self.assertIn("SameSite=Strict", cookie_hdr)
            conn.close()

            # 4. Authenticated via X-RepoDoctor-Token header -> 200
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/state", headers={"X-RepoDoctor-Token": token})
            resp = conn.getresponse()
            payload = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertEqual(payload["ruleset_version"], "4.2.0")
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
