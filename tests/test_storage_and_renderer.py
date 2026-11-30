"""Automated tests for SQLite+zlib storage, Master Admin dynamic locks, deletion, scoring, and HTML renderer."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor.renderer import render_report_html
from auditor.scanners.common import safe_rmtree
from auditor.scoring import merge_and_score
from auditor.storage import WorkspaceStorage


class TestStorageAndRenderer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="repo_auditor_store_"))
        self.storage = WorkspaceStorage(self.tmp / "workspace.db")

    def tearDown(self) -> None:
        safe_rmtree(self.tmp)

    def test_sqlite_zlib_compression_dynamic_lock_and_delete(self) -> None:
        proj = self.storage.upsert_project(
            name="Basoku",
            repo_url="https://github.com/user/basoku",
            color="emerald",
            is_locked=True,
            password="MySecretPassword!1",
        )
        self.assertTrue(proj["is_locked"])
        self.assertEqual(proj["password"], "MySecretPassword!1")

        big_html = "<html><body><h1>Laporan Audit</h1>" + ("<p>Detail temuan keamanan dan solusi.</p>" * 400) + "</body></html>"
        rid = self.storage.save_report(
            project_id=proj["id"],
            title="Audit Perdana",
            mode="antigravity",
            score=84,
            grade="B",
            summary={"total_findings": 3},
            html_content=big_html,
        )
        restored = self.storage.get_report_html(rid)
        self.assertEqual(restored, big_html)

        stats = self.storage.get_storage_stats()
        self.assertGreater(stats["compression_saved_pct"], 80.0)

        # Dynamic unlock toggle
        updated = self.storage.update_project_settings(proj["id"], is_locked=False)
        self.assertIsNotNone(updated)
        self.assertFalse(updated["is_locked"])  # type: ignore[index]

        # Delete report & project
        self.assertTrue(self.storage.delete_report(rid))
        self.assertEqual(len(self.storage.list_reports(proj["id"])), 0)
        self.assertTrue(self.storage.delete_project(proj["id"]))
        self.assertEqual(len(self.storage.list_projects()), 0)

    def test_scoring_dedup_dismiss_and_xss_safe_html_render(self) -> None:
        facts = {
            "meta": {"project_name": "Demo<script>alert(1)</script>", "repo_url": "https://github.com/x/y", "scanned_at": "2026-12-01"},
            "stack": {"frameworks": ["Laravel"], "packages_highlight": [], "languages": {"PHP": 5}},
            "structure": {"total_files": 5, "total_loc": 200, "large_assets": [], "env_status": {"has_gitignore": True, "has_env_example": True, "env_tracked_in_git": False}},
            "dependencies": {"vulnerabilities": []},
            "tests": {"ran": False, "runner": "skip"},
            "manual_qa": {
                "limitations": [{"title": "UI Nyata", "detail": "Cek manual di HP."}],
                "checklist": [{"id": "QA-1", "category": "Auth", "title": "Tes IDOR", "steps": "Buka URL lain", "expected": "403", "triggered_by": ["web.php"], "source": "auto"}],
            },
            "deterministic_findings": [
                {
                    "id": "DET-FALSEPOS",
                    "rule_id": "LARAVEL-BLADE-XSS",
                    "domain": "security",
                    "severity": "High",
                    "priority": "P0",
                    "title": "False positive sample",
                    "file": "safe.blade.php",
                    "line": 10,
                    "snippet": "{!! $safe !!}",
                    "why_it_matters": "Test",
                    "fix_recommendation": "Test",
                    "fix_code": "",
                }
            ],
        }
        ai_payload = {
            "audit_mode": "antigravity",
            "executive_summary": "Ringkasan ramah dari AI.",
            "dismissed_deterministic_ids": ["DET-FALSEPOS"],
            "findings": [
                {
                    "id": "AI-001",
                    "domain": "logic",
                    "severity": "Medium",
                    "priority": "P1",
                    "title": "Diskon bisa minus <img src=x onerror=alert(1)>",
                    "file": "app/Services/Cart.php",
                    "line": 42,
                    "why_it_matters": "Pembeli bisa dapat harga negatif.",
                    "fix_recommendation": "Clamp minimum ke 0.",
                    "fix_code": "$total = max(0, $subtotal - $discount);",
                }
            ],
            "extra_manual_checks": [
                {
                    "id": "QA-AI-01",
                    "category": "Promo",
                    "title": "Tes kupon kadaluarsa",
                    "steps": "Masukkan kode kupon lama.",
                    "expected": "Ditolak.",
                }
            ],
        }

        scored = merge_and_score(facts, ai_payload)
        self.assertEqual(len(scored["findings"]), 1)
        self.assertEqual(scored["findings"][0]["id"], "AI-001")
        self.assertEqual(len(scored["manual_qa"]["checklist"]), 2)

        html_doc, meta = render_report_html(facts, ai_payload)
        self.assertEqual(meta["total_findings"], 1)
        # Ensure raw script/img XSS tags are escaped
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertNotIn("<img src=x onerror=alert(1)>", html_doc)
        self.assertIn("Batas Deteksi & Checklist Tes Mandiri", html_doc)
        self.assertIn("Tes kupon kadaluarsa", html_doc)


if __name__ == "__main__":
    unittest.main()
