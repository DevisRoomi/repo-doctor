"""Unit tests for Repo Doctor v4.0.0 (Mentor Audit Upgrades: Architecture, Cross-file DB, Inventory, Coverage, UI)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from auditor.inventory import build_project_inventory
from auditor.config import RULESET_VERSION
from auditor.renderer import render_report_html
from auditor.scanner_runner import run_deterministic_scan
from auditor.scanners.architecture import scan_architecture
from auditor.scanners.database import scan_database
from auditor.scanners.laravel import scan_laravel
from auditor.scoring import merge_and_score


class RepoDoctorV4Tests(unittest.TestCase):
    def test_architecture_god_file_and_duplication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "app" / "Livewire"
            app_dir.mkdir(parents=True)
            # 1. God file (>650 LOC)
            god_lines = ["<?php", "class BigComponent {"] + [f"    public function m{i}() {{ return {i}; }}" for i in range(660)] + ["}"]
            (app_dir / "BigComponent.php").write_text("\n".join(god_lines), encoding="utf-8")

            # 2. Duplicated 12-line block across 3 files
            dup_block = "\n".join([f"        $val{i} = normalize_phone_number($input_{i});" for i in range(12)])
            for idx in range(3):
                (app_dir / f"Helper{idx}.php").write_text(f"<?php\nclass Helper{idx} {{\n    public function boot() {{\n{dup_block}\n    }}\n}}\n", encoding="utf-8")

            # 3. Blade @foreach with inline preg_replace
            views = root / "resources" / "views"
            views.mkdir(parents=True)
            (views / "list.blade.php").write_text("@foreach($items as $it)\n  {!! preg_replace('/a/', 'b', $it->body) !!}\n@endforeach\n", encoding="utf-8")

            findings, meta = scan_architecture(root)
            rule_ids = {f["rule_id"] for f in findings}
            self.assertIn("ARCH-GOD-FILE", rule_ids)
            self.assertIn("ARCH-DUPLICATE-BLOCK", rule_ids)
            self.assertIn("ARCH-INLINE-FOREACH-REGEX", rule_ids)
            self.assertGreaterEqual(meta["god_files_count"], 1)
            self.assertGreaterEqual(meta["duplication_count"], 1)

    def test_cross_file_softdeletes_unique_and_laravel_mentor_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "composer.json").write_text('{"require": {"laravel/framework": "^11.0"}}', encoding="utf-8")
            migs = root / "database" / "migrations"
            migs.mkdir(parents=True)
            (migs / "2026_01_01_create_materials_table.php").write_text(
                "<?php\nSchema::create('materials', function (Blueprint $table) {\n"
                "    $table->id();\n    $table->string('name')->unique();\n    $table->softDeletes();\n});\n"
                "public function down(): void {\n    // empty\n}\n",
                encoding="utf-8",
            )
            db_findings = scan_database(root)
            db_ids = {f["rule_id"] for f in db_findings}
            self.assertIn("DB-SOFTDELETE-UNIQUE-CONFLICT", db_ids)
            self.assertIn("DB-MIGRATION-DOWN-INCOMPLETE", db_ids)

            # Laravel mentor rules
            views = root / "resources" / "views"
            views.mkdir(parents=True)
            (root / "public" / "fonts").mkdir(parents=True)
            (views / "app.blade.php").write_text(
                '<link href="https://fonts.bunny.net/css?family=inter" rel="stylesheet">\n'
                '<div wire:poll.15s></div>\n'
                '<video autoplay muted src="/hero.mp4"></video>\n'
                '<script>navigator.clipboard.writeText("abc");</script>\n',
                encoding="utf-8",
            )
            routes = root / "routes"
            routes.mkdir(parents=True)
            (routes / "web.php").write_text("<?php\nRoute::redirect('/old', '/new');\n", encoding="utf-8")
            ctrl = root / "app" / "Http" / "Controllers"
            ctrl.mkdir(parents=True)
            (ctrl / "RegisterController.php").write_text(
                "<?php\n$req->validate(['password' => 'required|min:8|max:128']);\n",
                encoding="utf-8",
            )
            cfg = root / "config"
            cfg.mkdir(parents=True)
            (cfg / "app.php").write_text("<?php\nreturn ['locale' => env('APP_LOCALE', 'en')];\n", encoding="utf-8")
            (root / ".env.example").write_text("APP_LOCALE=id\nAPP_DEBUG=true\n", encoding="utf-8")

            lv_findings = scan_laravel(root)
            lv_ids = {f["rule_id"] for f in lv_findings}
            self.assertIn("PERF-WIRE-POLL-NO-VISIBLE", lv_ids)
            self.assertIn("PERF-VIDEO-AUTOPLAY-MOBILE", lv_ids)
            self.assertIn("UX-CLIPBOARD-NO-FALLBACK", lv_ids)
            self.assertIn("PERF-EXTERNAL-FONT-CDN", lv_ids)
            self.assertIn("LARAVEL-ROUTE-REDIRECT-302", lv_ids)
            self.assertIn("AUTH-BCRYPT-MAX-72", lv_ids)
            self.assertIn("OPS-ENV-LOCALE-MISMATCH", lv_ids)

    def test_inventory_coverage_scoring_and_html_render(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text('{"dependencies": {"next": "15.0.0", "react": "19.0.0"}}', encoding="utf-8")
            app_dir = root / "src" / "app"
            (app_dir / "api" / "health").mkdir(parents=True)
            (app_dir / "page.tsx").write_text("export default function Home() { return <main>Hi</main>; }\n", encoding="utf-8")
            (app_dir / "api" / "health" / "route.ts").write_text("export async function GET() { return Response.json({ok:true}); }\n", encoding="utf-8")
            (root / ".env.example").write_text("APP_DEBUG=true\n", encoding="utf-8")

            facts = run_deterministic_scan(str(root), run_tests=False)
            self.assertGreaterEqual(facts["inventory"]["routes_count"], 2)

            scored = merge_and_score(facts, None, repo_root=root)
            self.assertEqual(scored["coverage"]["coverage_pct"], 75)
            self.assertTrue(scored["domain_scores"]["frontend"]["runtime_untested"])
            self.assertGreaterEqual(len(scored["executive_qa"]), 5)

            html_doc, summary = render_report_html(facts, None, repo_root=root)
            self.assertEqual(summary["ruleset_version"], RULESET_VERSION)
            self.assertIn("STATIC ONLY", html_doc)
            self.assertIn("/api/health", html_doc)
            self.assertIn("Executive Q&amp;A Summary", html_doc)
            self.assertIn("Pertanyaan Kritis", html_doc)

    def test_critical_stress_test_resilience_questions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text('{"dependencies": {"react": "19.0.0"}}', encoding="utf-8")
            src = root / "src"
            src.mkdir()
            (root / "index.html").write_text(
                '<script src="https://cdn.tailwindcss.com"></script>\n',
                encoding="utf-8",
            )
            (src / "checkout.ts").write_text(
                "export async function submitOrder(payload: any) {\n"
                "  return fetch('https://api.payment.test/charge', { method: 'POST', body: JSON.stringify(payload) });\n"
                "}\n",
                encoding="utf-8",
            )

            facts = run_deterministic_scan(str(root), run_tests=False)
            scored = merge_and_score(facts, None, repo_root=root)
            by_id = {q["id"]: q for q in scored["critical_questions"]}

            self.assertEqual(by_id["CRIT-OFFLINE"]["status"], "RISKY")
            self.assertIn("CDN eksternal", by_id["CRIT-OFFLINE"]["answer"])
            self.assertEqual(by_id["CRIT-THIRD-PARTY"]["status"], "RISKY")
            self.assertEqual(by_id["CRIT-CONCURRENCY"]["status"], "RISKY")
            self.assertEqual(by_id["CRIT-ENV-PRIVACY"]["status"], "READY")

            html_doc, _ = render_report_html(facts, None, repo_root=root)
            self.assertIn("saat internet mati atau CDN eksternal down", html_doc)


if __name__ == "__main__":
    unittest.main()
