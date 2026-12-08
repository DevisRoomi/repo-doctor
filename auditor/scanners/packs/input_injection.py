"""Input validation, sanitization, SSRF, Path Traversal, and Open Redirect pack (Checks #7, #8 + Advanced Web Sec)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ...parsers.code_blocks import extract_php_methods
from ..common import extract_snippet, is_test_or_docs_path, iter_repo_files, make_finding, read_text_safe

PHP_UNVALIDATED_CREATE_RE = re.compile(r"::(?:create|update|insert|fill)\s*\(\s*\$request->all\s*\(\s*\)\s*\)")
JS_UNVALIDATED_BODY_RE = re.compile(r"(?:create|update|insertOne|findByIdAndUpdate)\s*\(\s*(?:\{\s*data\s*:\s*)?req\.body\s*\}?\s*\)")
SSRF_RE = re.compile(
    r"(Http::(?:get|post|put)\s*\(\s*(?:\$request->|\$url|request\()|file_get_contents\s*\(\s*\$request->|"
    r"\bfetch\s*\(\s*req\.(?:body|query|params)\.|requests\.(?:get|post)\s*\(\s*request\.(?:args|form|json))"
)
PATH_TRAVERSAL_RE = re.compile(
    r"(Storage::(?:get|download|delete)\s*\(\s*\$request->|response\(\)->download\s*\(\s*\$request->|"
    r"res\.(?:sendFile|download)\s*\([^)]*req\.(?:query|params|body)\.|send_file\s*\([^)]*request\.)"
)
OPEN_REDIRECT_RE = re.compile(
    r"(redirect\s*\(\s*\$request->(?:input|get|query)\s*\(|return\s+redirect\s*\(\s*request\s*\(\s*['\"](?:next|url|redirect|return)['\"]|"
    r"res\.redirect\s*\(\s*req\.(?:query|body)\.(?:next|url|redirect|returnTo))"
)
PY_SQL_FSTRING_RE = re.compile(r"""(?:execute|raw)\s*\(\s*f["']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b""", re.IGNORECASE)
PY_SUBPROCESS_SHELL_RE = re.compile(r"\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True")


def scan_input_and_injection(repo_root: Path, active_stacks: set[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_rules: dict[str, int] = {}

    def _cap(rule_id: str, limit: int = 3) -> bool:
        cnt = seen_rules.get(rule_id, 0)
        if cnt >= limit:
            return True
        seen_rules[rule_id] = cnt + 1
        return False

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        ext = fpath.suffix.lower()
        if is_test_or_docs_path(rel):
            continue
        if ext not in {".php", ".js", ".jsx", ".ts", ".tsx", ".py"}:
            continue

        txt = read_text_safe(fpath)
        if not txt:
            continue
        lines = txt.splitlines()

        # Check #7: Unvalidated $request->all() directly into create/update (PHP/Laravel)
        if ext == ".php" and (active_stacks & {"php", "laravel"}):
            for meth in extract_php_methods(txt):
                m_unval = PHP_UNVALIDATED_CREATE_RE.search(meth["body"])
                if m_unval and "validate(" not in meth["body"] and "FormRequest" not in txt:
                    ln = meth["start_line"] + meth["body"].count("\n", 0, m_unval.start())
                    if not _cap("SEC-UNVALIDATED-MASS-INPUT", 3):
                        findings.append(
                            make_finding(
                                rule_id="SEC-UNVALIDATED-MASS-INPUT",
                                domain="security",
                                severity="High",
                                priority="P1",
                                confidence="High",
                                check_no=7,
                                owasp="A05:2025 Injection",
                                cwe="CWE-20",
                                title=f"Method {meth['name']}() menyimpan $request->all() langsung tanpa validasi",
                                file=rel,
                                line=ln,
                                snippet=extract_snippet(lines, ln),
                                why_it_matters=(
                                    "Melempar `$request->all()` langsung ke `::create()` atau `->update()` tanpa `$request->validate()` "
                                    "membuat input sembarangan (tipe salah, teks terlalu panjang, atau kolom sensitif) masuk langsung ke DB."
                                ),
                                why_technical="Unvalidated mass input passed directly to Eloquent persistence (CWE-20).",
                                fix_recommendation="Validasi input dulu dengan `$validated = $request->validate([...])` lalu simpan `$validated` saja.",
                                fix_code="$validated = $request->validate([\n    'name' => ['required', 'string', 'max:100'],\n]);\nModel::create($validated);",
                            )
                        )

        # Check #7: Node/Express raw req.body directly into DB create/update
        if ext in {".js", ".ts"} and (active_stacks & {"nodejs", "express", "nestjs", "nextjs"}):
            for m in JS_UNVALIDATED_BODY_RE.finditer(txt):
                if any(v in txt for v in ("zod", "joi", "yup", "class-validator", "safeParse(", ".parse(")):
                    break
                ln = txt.count("\n", 0, m.start()) + 1
                if not _cap("SEC-UNVALIDATED-MASS-INPUT", 3):
                    findings.append(
                        make_finding(
                            rule_id="SEC-UNVALIDATED-MASS-INPUT",
                            domain="security",
                            severity="High",
                            priority="P1",
                            confidence="Medium",
                            check_no=7,
                            owasp="A05:2025 Injection",
                            cwe="CWE-20",
                            title="Payload req.body langsung disimpan ke database tanpa schema validasi (Zod/Joi)",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters="User bisa menyisipkan properti tambahan seperti `role: 'admin'` atau merusak tipe data di database.",
                            fix_recommendation="Validasi `req.body` dengan Zod/Joi dan ambil hanya field yang diizinkan.",
                        )
                    )
                break

        # Check #9: Python SQL f-string & subprocess shell=True (strictly gated to python!)
        if ext == ".py" and ("python" in active_stacks):
            for m in PY_SQL_FSTRING_RE.finditer(txt):
                ln = txt.count("\n", 0, m.start()) + 1
                if not _cap("SEC-SQL-CONCAT", 3):
                    findings.append(
                        make_finding(
                            rule_id="SEC-SQL-CONCAT",
                            domain="security",
                            severity="Critical",
                            priority="P0",
                            confidence="High",
                            check_no=9,
                            owasp="A05:2025 Injection",
                            cwe="CWE-89",
                            title="Query SQL memakai Python f-string (rawan SQL Injection!)",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters="Interpolasi f-string langsung di dalam SQL memungkinkan penyerang menyuntikkan perintah SQL berbahaya.",
                            fix_recommendation="Gunakan parameterized query (`cursor.execute('SELECT ... WHERE id = %s', (user_id,))`).",
                        )
                    )
            for m in PY_SUBPROCESS_SHELL_RE.finditer(txt):
                ln = txt.count("\n", 0, m.start()) + 1
                if not _cap("SEC-EVAL-EXEC", 3):
                    findings.append(
                        make_finding(
                            rule_id="SEC-EVAL-EXEC",
                            domain="security",
                            severity="High",
                            priority="P1",
                            confidence="High",
                            check_no=9,
                            owasp="A05:2025 Injection",
                            cwe="CWE-78",
                            title="subprocess dipanggil dengan shell=True (rawan Command Injection)",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters="Jika argumen berasal dari input user, `shell=True` memungkinkan eksekusi perintah OS sembarangan.",
                            fix_recommendation="Kirim command sebagai list argumen dengan `shell=False` (default).",
                        )
                    )

        # Advanced Security: SSRF, Path Traversal, Open Redirect
        for rule_id, pat, sev, prio, cwe, title, why, fix in [
            (
                "SEC-SSRF-RISK",
                SSRF_RE,
                "High",
                "P1",
                "CWE-918",
                "Potensi SSRF: Server melakukan HTTP request ke URL dari input user",
                "Penyerang bisa memasukkan URL internal (seperti http://169.254.169.254 atau localhost) untuk mencuri kredensial cloud/layanan internal.",
                "Validasi skema https://, blokir IP privat/loopback, dan batasi ke daftar domain allowlist.",
            ),
            (
                "SEC-PATH-TRAVERSAL",
                PATH_TRAVERSAL_RE,
                "High",
                "P1",
                "CWE-22",
                "Potensi Path Traversal pada akses/download file dari parameter user",
                "Penyerang bisa mengirim `../../.env` agar server mengunduh file rahasia di luar folder penyimpanan.",
                "Jangan pakai path langsung dari user; pakai ID database atau pastikan `realpath` berada di dalam folder dasar (`basename()` / `is_relative_to`).",
            ),
            (
                "SEC-OPEN-REDIRECT",
                OPEN_REDIRECT_RE,
                "Medium",
                "P2",
                "CWE-601",
                "Potensi Open Redirect dari parameter URL user",
                "Penyerang bisa memancing korban memakai link domain resmimu untuk diarahkan ke situs phishing palsu.",
                "Validasi agar URL tujuan hanya path relatif internal (diawali `/` tunggal, bukan `//evil.com`).",
            ),
        ]:
            m = pat.search(txt)
            if m and not _cap(rule_id, 2):
                ln = txt.count("\n", 0, m.start()) + 1
                findings.append(
                    make_finding(
                        rule_id=rule_id,
                        domain="security",
                        severity=sev,
                        priority=prio,
                        confidence="Medium",
                        owasp="A01:2025 Broken Access Control",
                        cwe=cwe,
                        title=title,
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=why,
                        fix_recommendation=fix,
                    )
                )

    return findings
