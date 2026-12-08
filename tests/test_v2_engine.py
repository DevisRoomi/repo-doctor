"""Comprehensive unit & accuracy tests for Repo Doctor v2 (Stack Gating, FP Guards, 20-Checks, Verifier, Diff, Remediation, Self-Security)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor.diff_engine import compute_audit_diff
from auditor.publisher import publish_static_portal
from auditor.renderer import render_report_html
from auditor.scanner_runner import run_deterministic_scan
from auditor.scanners.common import safe_rmtree
from auditor.scanners.tests_runner import run_repo_tests
from auditor.scoring import merge_and_score
from auditor.storage import WorkspaceStorage
from auditor.verifier import verify_ai_payload
from server import _is_allowed_local_origin


class TestRepoDoctorV2(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="repo_doctor_v2_test_"))

    def tearDown(self) -> None:
        safe_rmtree(self.tmp)

    def _write(self, base: Path, rel: str, content: str | bytes) -> None:
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")

    def test_strict_stack_gating_pure_python_skips_laravel_and_jsts(self) -> None:
        repo = self.tmp / "pure-py"
        self._write(repo, "requirements.txt", "fastapi==0.115.0\nuvicorn==0.30.0\n")
        self._write(repo, ".gitignore", ".env\n__pycache__/\n")
        self._write(repo, ".env.example", "API_SECRET=\n")
        self._write(
            repo,
            "app/main.py",
            """from fastapi import FastAPI
app = FastAPI()
DEBUG = True

def query_user(cur, uid):
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
""",
        )
        facts = run_deterministic_scan(str(repo))
        self.assertIn("python", facts["stack"]["active_stacks"])
        self.assertIn("fastapi", facts["stack"]["active_stacks"])
        self.assertIn("laravel", facts["meta"]["scanners_skipped"])
        self.assertIn("jsts", facts["meta"]["scanners_skipped"])

        rule_ids = {f["rule_id"] for f in facts["deterministic_findings"]}
        self.assertIn("SEC-DEBUG-DEFAULT-TRUE", rule_ids)
        self.assertIn("SEC-SQL-CONCAT", rule_ids)
        # Ensure ZERO Laravel/Dart/JS rules fired on pure Python repo
        self.assertFalse(any(r.startswith(("LARAVEL-", "JSTS-", "DART-", "NEXT-")) for r in rule_ids))

    def test_monorepo_typescript_and_dart_flutter_detection(self) -> None:
        repo = self.tmp / "fullstack-monorepo"
        self._write(repo, ".gitignore", ".env\nnode_modules/\n")
        self._write(repo, "apps/web/package.json", json.dumps({"dependencies": {"next": "15.1.0", "typescript": "5.7.0"}}))
        self._write(repo, "apps/web/.env.example", "NEXT_PUBLIC_API_SECRET=bad\n")
        self._write(repo, "apps/web/src/Button.tsx", "export function B(){ return <button onClick={() => {}}>Go</button>; }\n")
        self._write(repo, "mobile/pubspec.yaml", "name: demo_app\ndependencies:\n  flutter:\n    sdk: flutter\n  shared_preferences: ^2.3.0\n")
        self._write(
            repo,
            "mobile/lib/auth_service.dart",
            """import 'package:shared_preferences/shared_preferences.dart';
Future<void> saveTok(SharedPreferences prefs, String token) async {
  await prefs.setString('auth_token', token);
  final url = 'http://api.example.com/v1/login';
}
""",
        )

        facts = run_deterministic_scan(str(repo))
        stacks = set(facts["stack"]["active_stacks"])
        self.assertEqual(facts["stack"]["project_type"], "monorepo")
        self.assertTrue({"typescript", "nextjs", "dart", "flutter"}.issubset(stacks))

        rule_ids = {f["rule_id"] for f in facts["deterministic_findings"]}
        self.assertIn("DART-INSECURE-STORAGE", rule_ids)
        self.assertIn("DART-CLEARTEXT-HTTP", rule_ids)
        self.assertIn("JSTS-PUBLIC-SECRET-ENV", rule_ids)
        self.assertIn("VIBE-POTEMKIN-HANDLER", rule_ids)

    def test_fp_guards_from_basoku_and_kataloka_real_cases(self) -> None:
        repo = self.tmp / "safe-fp-laravel"
        self._write(repo, "composer.json", json.dumps({"require": {"laravel/framework": "^12.0"}}))
        self._write(repo, "artisan", "#!/usr/bin/env php\n")
        self._write(repo, ".gitignore", ".env\n")
        self._write(repo, ".env.example", "APP_NAME=Safe\n")
        # 1. Dev-guarded withoutVerifying() -> must be Low confidence (0 penalty!)
        self._write(
            repo,
            "app/Services/AiClient.php",
            """<?php
class AiClient {
    public function send() {
        $req = Http::timeout(10);
        if (! app()->isProduction()) {
            $req = $req->withoutVerifying();
        }
        return $req->get('https://example.com');
    }
}
""",
        )
        # 2. Safe match($driver) expression in selectRaw + bindings -> Low confidence (0 penalty!)
        self._write(
            repo,
            "app/Services/Stats.php",
            """<?php
class Stats {
    public function monthly($driver, $year) {
        $monthExpr = match ($driver) {
            'sqlite' => "strftime('%m', created_at)",
            default => "MONTH(created_at)",
        };
        return DB::table('orders')->selectRaw("{$monthExpr} as m", [$year])->get();
    }
}
""",
        )
        # 3. Blade {!! json_encode(...) !!} -> Low confidence (0 penalty!)
        self._write(repo, "resources/views/chart.blade.php", "<script>const labels = {!! json_encode($labels) !!};</script>")
        # 4. Large PNG inside docs/screenshots/ -> completely ignored!
        self._write(repo, "docs/screenshots/preview.png", b"\x89PNG" + b"0" * (700 * 1024))

        facts = run_deterministic_scan(str(repo))
        scored = merge_and_score(facts)
        active_rules = {f["rule_id"] for f in scored["findings"]}
        self.assertNotIn("SEC-SSL-DISABLED", active_rules)
        self.assertNotIn("LARAVEL-RAW-SQL", active_rules)
        self.assertNotIn("LARAVEL-BLADE-XSS", active_rules)
        self.assertNotIn("ASSET-LARGE-FILE", active_rules)
        self.assertEqual(scored["overall_score"], 100)

    def test_20_checks_and_laravel_deep_vibe_pack(self) -> None:
        repo = self.tmp / "vuln-laravel-v2"
        self._write(repo, "composer.json", json.dumps({"require": {"laravel/framework": "^12.0", "livewire/livewire": "^3.0"}}))
        self._write(repo, "artisan", "#!/usr/bin/env php\n")
        self._write(repo, ".gitignore", ".env\n")
        self._write(repo, ".env.example", "APP_NAME=Test\n")
        # Committed non-empty sqlite DB (Check #14)
        self._write(repo, "database/prod.sqlite", b"SQLite format 3\x00" + b"data" * 50)
        # Firebase open rules + Supabase SQL without RLS (Check #14)
        self._write(repo, "firestore.rules", "rules_version = '2'; service cloud.firestore { match /databases/{d}/documents { allow read, write: if true; } }")
        self._write(repo, "supabase/migrations/001_init.sql", "CREATE TABLE public.orders (id uuid primary key);")
        # Role in $fillable (Check #13)
        self._write(repo, "app/Models/User.php", "<?php class User extends Authenticatable { protected $fillable = ['name', 'email', 'role']; }\n")
        # Auth::login without session()->regenerate() (Check #17) + env() outside config + validation max:150 vs varchar(100)
        self._write(
            repo,
            "database/migrations/2026_01_01_create_materials.php",
            "<?php Schema::create('materials', function (Blueprint $table) { $table->id(); $table->string('material_name', 100); });\n",
        )
        self._write(
            repo,
            "app/Http/Controllers/AuthController.php",
            """<?php
class AuthController {
    public function login($user) {
        $key = env('EXTRA_SECRET_KEY');
        Auth::login($user);
        return redirect('/');
    }
    public function store(Request $request) {
        $request->validate(['material_name' => 'required|string|max:150']);
        Order::create($request->all());
    }
}
""",
        )
        # Webhook without signature verification
        self._write(
            repo,
            "app/Http/Controllers/MidtransWebhookController.php",
            "<?php class MidtransWebhookController { public function handle($r) { if ($r->transaction_status === 'settlement') { Order::markPaid(); } } }\n",
        )

        facts = run_deterministic_scan(str(repo))
        rule_ids = {f["rule_id"] for f in facts["deterministic_findings"]}
        for expected in (
            "SEC-COMMITTED-DB-FILE",
            "SEC-FIREBASE-RULES-OPEN",
            "SEC-SUPABASE-NO-RLS",
            "SEC-ROLE-IN-FILLABLE",
            "SEC-SESSION-NO-REGENERATE",
            "VIBE-LARAVEL-ENV-OUTSIDE-CONFIG",
            "LARAVEL-VALIDATION-COL-MISMATCH",
            "SEC-WEBHOOK-NO-SIGNATURE",
            "VIBE-ENV-DRIFT",
        ):
            self.assertIn(expected, rule_ids, f"Expected rule {expected} missing! Got: {rule_ids}")

        scored = merge_and_score(facts)
        self.assertEqual(scored["launch_gate"]["status"], "BLOCKED")
        self.assertGreater(scored["scorecard"]["counts"]["FAIL"], 0)

    def test_zero_hallucination_evidence_verifier(self) -> None:
        repo = self.tmp / "verify-repo"
        self._write(repo, "app/Order.php", "<?php\nfunction calcTotal($price, $qty) {\n    return $price * $qty;\n}\n")

        ai_payload = {
            "audit_mode": "antigravity",
            "executive_summary": "Test verifier.",
            "dismissed_deterministic_ids": ["DET-REAL1234", "DET-BOGUS999"],
            "findings": [
                {
                    "id": "AI-REAL",
                    "domain": "logic",
                    "severity": "High",
                    "priority": "P1",
                    "title": "Negative qty allowed",
                    "file": "app/Order.php",
                    "line": 3,
                    "snippet": "return $price * $qty;",
                    "why_it_matters": "Negatif.",
                    "fix_recommendation": "Validasi min 1.",
                },
                {
                    "id": "AI-FAKE-FILE",
                    "domain": "security",
                    "severity": "Critical",
                    "priority": "P0",
                    "title": "Ghost file bug",
                    "file": "app/NonExistent.php",
                    "line": 10,
                    "snippet": "eval($x);",
                    "why_it_matters": "Fake.",
                    "fix_recommendation": "Fake.",
                },
                {
                    "id": "AI-FAKE-LINE",
                    "domain": "security",
                    "severity": "Critical",
                    "priority": "P0",
                    "title": "Out of range line",
                    "file": "app/Order.php",
                    "line": 999,
                    "snippet": "return $price * $qty;",
                    "why_it_matters": "Fake.",
                    "fix_recommendation": "Fake.",
                },
                {
                    "id": "AI-FAKE-SNIPPET",
                    "domain": "security",
                    "severity": "Critical",
                    "priority": "P0",
                    "title": "Mismatched snippet",
                    "file": "app/Order.php",
                    "line": 2,
                    "snippet": "DB::unprepared($totallyHallucinatedVariable);",
                    "why_it_matters": "Fake.",
                    "fix_recommendation": "Fake.",
                },
            ],
        }
        cleaned, rep = verify_ai_payload(ai_payload, repo_root=repo, valid_deterministic_ids={"DET-REAL1234"})
        self.assertEqual(rep["verified"], 1)
        self.assertEqual(rep["unverified_citations"], 3)
        self.assertEqual(cleaned["dismissed_deterministic_ids"], ["DET-REAL1234"])

        # Fake findings must be downgraded to Low -> 0 score penalty!
        by_id = {f["id"]: f for f in cleaned["findings"]}
        self.assertEqual(by_id["AI-REAL"]["verification_status"], "VERIFIED")
        for fake_id in ("AI-FAKE-FILE", "AI-FAKE-LINE", "AI-FAKE-SNIPPET"):
            self.assertEqual(by_id[fake_id]["verification_status"], "UNVERIFIED_CITATION")
            self.assertEqual(by_id[fake_id]["confidence"], "Low")

    def test_audit_diff_remediation_sarif_and_domain_grouped_html(self) -> None:
        prev = {
            "title": "v1",
            "score": 50,
            "grade": "F",
            "commit_sha": "abc1234",
            "findings": [
                {"id": "F1", "rule_id": "SEC-ROLE-IN-FILLABLE", "file": "app/User.php", "domain": "security", "priority": "P0", "title": "Role fillable"},
                {"id": "F2", "rule_id": "DB-FLOAT-MONEY", "file": "mig.php", "domain": "database", "priority": "P1", "title": "Float money"},
            ],
        }
        cur = [
            {"id": "F2", "rule_id": "DB-FLOAT-MONEY", "file": "mig.php", "domain": "database", "priority": "P1", "severity": "High", "title": "Float money"},
            {"id": "F3", "rule_id": "VIBE-ENV-DRIFT", "file": "app/A.php", "domain": "ops", "priority": "P3", "severity": "Low", "title": "Env drift"},
        ]
        diff = compute_audit_diff(cur, 88, "B", prev)
        self.assertTrue(diff["has_previous"])
        self.assertEqual(diff["score_delta"], 38)
        self.assertEqual(diff["counts"]["fixed"], 1)
        self.assertEqual(diff["counts"]["new"], 1)
        self.assertEqual(diff["counts"]["still_open"], 1)

        facts = {
            "meta": {"project_name": "DemoV2", "repo_url": "", "scanned_at": "2026-12-05T15:00:00+07:00"},
            "stack": {"frameworks": ["Laravel"], "packages_highlight": [], "languages": {"PHP": 5}, "active_domains": ["security", "logic", "database", "frontend", "ops"]},
            "structure": {"total_files": 5, "total_loc": 100, "large_assets": [], "env_status": {"has_gitignore": True, "has_env_example": True}},
            "dependencies": {"vulnerabilities": []},
            "tests": {"ran": False, "runner": "skip"},
            "manual_qa": {"limitations": [], "checklist": []},
            "deterministic_findings": [],
        }
        ai = {
            "audit_mode": "antigravity",
            "executive_summary": "Mantap.",
            "findings": [
                {
                    "id": "AI-1",
                    "rule_id": "DB-FLOAT-MONEY",
                    "domain": "database",
                    "severity": "High",
                    "priority": "P1",
                    "title": "Float money",
                    "file": "mig.php",
                    "line": 10,
                    "why_it_matters": "Selisih uang.",
                    "fix_recommendation": "Ganti decimal.",
                }
            ],
        }
        html_doc, summary = render_report_html(facts, ai, previous_snapshot=prev, default_theme="retro")
        self.assertIn('data-theme="retro"', html_doc)
        self.assertIn("sec-domain-security", html_doc)
        self.assertIn("sec-domain-database", html_doc)
        self.assertIn("AI_REMEDIATION_PACK", html_doc)
        self.assertIn("Salin Prompt untuk AI", html_doc)
        sarif_obj = json.loads(summary["_artifacts"]["sarif_json"])
        self.assertEqual(sarif_obj["version"], "2.1.0")
        self.assertEqual(len(sarif_obj["runs"][0]["results"]), 1)

    def test_self_security_hardening_fixes(self) -> None:
        # 1. Server local origin CSRF guard
        self.assertTrue(_is_allowed_local_origin(""))
        self.assertTrue(_is_allowed_local_origin("http://127.0.0.1:8765"))
        self.assertTrue(_is_allowed_local_origin("http://localhost:8765"))
        self.assertFalse(_is_allowed_local_origin("https://evil.example.com"))

        # 2. Publisher HTML-escapes workspace_title
        st = WorkspaceStorage(self.tmp / "ws.db")
        out_dir = self.tmp / "portal_out"
        publish_static_portal(st, out_dir=out_dir, workspace_title='My<script>alert(1)</script>WS')
        idx_html = (out_dir / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>alert(1)</script>", idx_html)

        # 3. Laravel test runner blocks when bootstrap/cache/config.php exists
        fake_laravel = self.tmp / "cached-laravel"
        self._write(fake_laravel, "artisan", "#!/usr/bin/env php\n")
        self._write(fake_laravel, "vendor/autoload.php", "<?php\n")
        self._write(fake_laravel, "bootstrap/cache/config.php", "<?php return [];\n")
        res = run_repo_tests(fake_laravel)
        self.assertFalse(res["ran"])
        if "DIBLOKIR" in res["runner"]:
            self.assertIn("SAFETY GUARD", res["output_tail"])


if __name__ == "__main__":
    unittest.main()
