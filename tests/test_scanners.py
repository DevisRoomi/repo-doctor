"""Automated tests for multi-stack detection, Laravel/JS-TS/DB/Security scanners, and Manual QA generator."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor.scanner_runner import run_deterministic_scan
from auditor.scanners.common import safe_rmtree


class TestMultiStackScanners(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="repo_auditor_test_"))

    def tearDown(self) -> None:
        safe_rmtree(self.tmp)

    def _write(self, base: Path, rel: str, content: str | bytes) -> None:
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")

    def test_laravel_fixture_catches_all_hazards_and_manual_qa(self) -> None:
        repo = self.tmp / "mini-laravel"
        self._write(repo, "composer.json", json.dumps({
            "require": {"laravel/framework": "^11.0", "midtrans/midtrans-php": "^2.5"}
        }))
        self._write(repo, "artisan", "#!/usr/bin/env php\n")
        self._write(repo, ".gitignore", ".env\nvendor/\n")
        self._write(repo, ".env.example", "APP_NAME=Basoku\nAPP_KEY=\n")
        self._write(repo, "config/app.php", "<?php return ['debug' => env('APP_DEBUG', true)];\n")
        self._write(repo, "resources/views/order.blade.php", "<div>{!! $order->customer_note !!}</div><form>@csrf</form>")
        self._write(
            repo,
            "app/Http/Controllers/OrderController.php",
            """<?php
class OrderController {
    public function index() {
        $orders = Order::all();
        $res = DB::raw("SELECT * FROM orders WHERE id = $id");
        $token = "AIzaSyD-1234567890abcdefghijklmnopqrstuvw";
        $path = $request->file('proof')->store('proofs');
        return view('order', compact('orders', 'res'));
    }
}
""",
        )
        self._write(repo, "app/Models/Order.php", "<?php class Order extends Model { protected $guarded = []; }\n")
        self._write(
            repo,
            "routes/web.php",
            "<?php\nRoute::get('/ping', function () { return 'ok'; });\nRoute::post('/orders/create', [OrderController::class, 'store']);\n",
        )
        self._write(
            repo,
            "database/migrations/2026_01_01_create_orders_table.php",
            """<?php
Schema::create('orders', function (Blueprint $table) {
    $table->id();
    $table->unsignedBigInteger('user_id');
    $table->float('total_price');
    $table->timestamps();
});
""",
        )
        # Giant image (> 500 KB)
        self._write(repo, "public/images/hero-huge.png", b"\x89PNG" + b"0" * (650 * 1024))

        facts = run_deterministic_scan(str(repo))
        self.assertIn("laravel", facts["stack"]["stacks"])

        rule_ids = {f["rule_id"] for f in facts["deterministic_findings"]}
        expected_rules = {
            "LARAVEL-BLADE-XSS",
            "LARAVEL-RAW-SQL",
            "LARAVEL-MASS-ASSIGNMENT",
            "LARAVEL-CLOSURE-ROUTE",
            "LARAVEL-UNPROTECTED-ROUTE",
            "LARAVEL-UNBOUNDED-ALL",
            "SEC-SECRET-GEMINI",
            "SEC-DEBUG-DEFAULT-TRUE",
            "DB-FLOAT-MONEY",
            "DB-FK-NO-INDEX",
            "DB-TX-NO-SOFTDELETE",
            "ASSET-LARGE-FILE",
        }
        for r in expected_rules:
            self.assertIn(r, rule_ids, f"Rule {r} tidak terdeteksi! Terdeteksi: {rule_ids}")

        # Secret must be redacted in snippet
        sec_f = [f for f in facts["deterministic_findings"] if f["rule_id"] == "SEC-SECRET-GEMINI"][0]
        self.assertIn("***REDACTED***", sec_f["snippet"])
        self.assertNotIn("1234567890abcdefghijklmnopqrstuvw", sec_f["snippet"])

        # Manual QA limitations & checklist must be generated
        self.assertGreaterEqual(len(facts["manual_qa"]["limitations"]), 4)
        qa_ids = {c["id"] for c in facts["manual_qa"]["checklist"]}
        self.assertIn("QA-PAY-DOUBLE", qa_ids)
        self.assertIn("QA-UP-MALICIOUS", qa_ids)
        self.assertIn("QA-UI-MOBILE", qa_ids)

    def test_nextjs_fixture_catches_xss_and_public_secret(self) -> None:
        repo = self.tmp / "mini-nextjs"
        self._write(repo, "package.json", json.dumps({
            "dependencies": {"next": "15.0.0", "react": "19.0.0"}
        }))
        self._write(repo, ".env.example", "NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_test_xxx\n")
        self._write(
            repo,
            "src/app/page.tsx",
            """export default function Page({ html }: { html: string }) {
  return (
    <main>
      <img src="/banner.jpg" alt="banner" />
      <div dangerouslySetInnerHTML={{ __html: html }} />
    </main>
  );
}
""",
        )

        facts = run_deterministic_scan(str(repo))
        self.assertIn("nextjs", facts["stack"]["stacks"])
        rule_ids = {f["rule_id"] for f in facts["deterministic_findings"]}
        self.assertIn("JSTS-PUBLIC-SECRET-ENV", rule_ids)
        self.assertIn("JSTS-DOM-XSS", rule_ids)
        self.assertIn("NEXT-RAW-IMG", rule_ids)


if __name__ == "__main__":
    unittest.main()
