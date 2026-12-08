"""Automated tests for Repo Doctor v3.0.0 Tahap C packs (Next/TS/Express, Dart/Flutter, Python/OWASP LLM 2025, .repodoctorignore, BYOK Smart Context)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor.ai_client import package_smart_source_context
from auditor.scanner_runner import run_deterministic_scan
from auditor.scanners.common import safe_rmtree


class TestRepoDoctorV3Packs(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="repo_doctor_v3_test_"))

    def tearDown(self) -> None:
        safe_rmtree(self.tmp)

    def _write(self, base: Path, rel: str, content: str) -> None:
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    def test_nextjs_express_tailwind_xs_and_ts_pack(self) -> None:
        repo = self.tmp / "ts-next-express"
        self._write(repo, ".gitignore", ".env\nnode_modules/\n")
        self._write(repo, "package.json", json.dumps({"dependencies": {"next": "15.2.0", "express": "4.21.0", "typescript": "5.7.0"}}))
        self._write(repo, "tailwind.config.ts", "export default { theme: { extend: {} } };\n")
        self._write(repo, "src/app/actions.ts", "'use server';\nexport async function deleteOrder(id: string) { return id; }\n")
        self._write(repo, "src/server.ts", "import express from 'express';\nconst app = express();\napp.listen(3000);\n")
        self._write(repo, "src/Header.tsx", "// @ts-ignore\nexport function H(){ return <div className='hidden xs:flex xs:text-sm xs:p-2'>Hi</div>; }\n")

        facts = run_deterministic_scan(str(repo))
        rules = {f["rule_id"] for f in facts["deterministic_findings"]}
        self.assertIn("NEXT-ACTION-NO-AUTH", rules)
        self.assertIn("EXPRESS-NO-HELMET", rules)
        self.assertIn("TS-IGNORE-ABUSE", rules)
        self.assertIn("VIBE-TAILWIND-UNDEFINED-XS", rules)
        self.assertIn("dart_flutter", facts["meta"]["scanners_skipped"])
        self.assertIn("laravel", facts["meta"]["scanners_skipped"])

    def test_dart_flutter_deep_pack(self) -> None:
        repo = self.tmp / "flutter-app"
        self._write(repo, ".gitignore", ".env\nbuild/\n")
        self._write(repo, "pubspec.yaml", "name: shop_app\ndependencies:\n  flutter:\n    sdk: flutter\n")
        self._write(
            repo,
            "android/app/src/main/AndroidManifest.xml",
            '<manifest><application android:usesCleartextTraffic="true" android:debuggable="true" android:allowBackup="true"></application></manifest>',
        )
        self._write(
            repo,
            "lib/login_page.dart",
            """import 'dart:io';
class _LoginState extends State<LoginPage> {
  final _emailCtrl = TextEditingController();
  void setupHttp(HttpClient c) {
    c.badCertificateCallback = (cert, host, port) => true;
  }
}
""",
        )

        facts = run_deterministic_scan(str(repo))
        rules = {f["rule_id"] for f in facts["deterministic_findings"]}
        self.assertIn("FLUTTER-ANDROID-CLEARTEXT", rules)
        self.assertIn("FLUTTER-ANDROID-DEBUGGABLE", rules)
        self.assertIn("FLUTTER-ANDROID-ALLOW-BACKUP", rules)
        self.assertIn("DART-SSL-BYPASS", rules)
        self.assertIn("FLUTTER-CONTROLLER-NO-DISPOSE", rules)
        self.assertIn("laravel", facts["meta"]["scanners_skipped"])
        self.assertIn("jsts", facts["meta"]["scanners_skipped"])

    def test_python_web_and_owasp_llm_2025_pack(self) -> None:
        repo = self.tmp / "py-llm-app"
        self._write(repo, ".gitignore", ".env\n__pycache__/\n")
        self._write(repo, "requirements.txt", "django==5.1\nopenai==1.50.0\npyyaml==6.0\n")
        self._write(repo, "settings.py", "ALLOWED_HOSTS = ['*']\n")
        self._write(
            repo,
            "ai_agent.py",
            """import pickle, yaml
from openai import OpenAI
client = OpenAI()

def run_agent(request):
    cfg = yaml.load(request.body)
    obj = pickle.loads(request.body)
    system_prompt = f"You are helpful. User said: {request.GET['q']}"
    completion = client.chat.completions.create(model="gpt-4o", messages=[{"role": "system", "content": system_prompt}])
    eval(completion.choices[0].message.content)
""",
        )

        facts = run_deterministic_scan(str(repo))
        rules = {f["rule_id"] for f in facts["deterministic_findings"]}
        self.assertIn("ai_llm", facts["stack"]["active_stacks"])
        self.assertIn("PY-INSECURE-PICKLE", rules)
        self.assertIn("PY-UNSAFE-YAML", rules)
        self.assertIn("DJANGO-ALLOWED-HOSTS-WILDCARD", rules)
        self.assertIn("LLM01-PROMPT-INJECTION", rules)
        self.assertIn("LLM05-UNSAFE-OUTPUT-EXEC", rules)
        self.assertIn("LLM10-UNBOUNDED-TOKENS", rules)

    def test_repodoctorignore_and_byok_smart_context_packager(self) -> None:
        repo = self.tmp / "ignore-demo"
        self._write(repo, ".gitignore", ".env\n")
        self._write(repo, "package.json", json.dumps({"dependencies": {"express": "4.21.0"}}))
        self._write(repo, "src/auth.ts", "export function login() { return true; }\n")
        self._write(repo, "src/server.ts", "import express from 'express';\nconst app = express();\n")
        self._write(repo, ".repodoctorignore", "# Accepted risk\nrule:EXPRESS-NO-HELMET path:src/server.ts\n")

        facts = run_deterministic_scan(str(repo))
        rules = {f["rule_id"] for f in facts["deterministic_findings"]}
        self.assertNotIn("EXPRESS-NO-HELMET", rules)
        self.assertGreaterEqual(facts["meta"]["suppressed_by_ignore"], 1)

        excerpts = package_smart_source_context(facts, repo_root=repo, max_total_chars=8000, max_files=5)
        self.assertTrue(len(excerpts) >= 1)
        self.assertTrue(any("src/auth.ts" in e["file"] for e in excerpts))


if __name__ == "__main__":
    unittest.main()
