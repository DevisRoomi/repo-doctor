"""Config, debug mode, error leakage, DB public/permissions, Supabase/Firebase rules, Docker & CI/CD pack (Checks #5, #6, #14, #15)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..common import extract_snippet, is_test_or_docs_path, iter_repo_files, make_finding, read_text_safe

PHP_DEBUG_CALL_RE = re.compile(r"\b(dd|dump|var_dump|phpinfo)\s*\(")
PY_DEBUG_TRUE_RE = re.compile(r"(^\s*DEBUG\s*=\s*True\b|\.run\s*\([^)]*debug\s*=\s*True)", re.IGNORECASE | re.MULTILINE)
ERROR_LEAK_RE = re.compile(
    r"(->getMessage\s*\(\)|->getTraceAsString\s*\(\)|err\.stack|error\.stack|traceback\.format_exc\s*\(\))"
)
RESPONSE_CONTEXT_RE = re.compile(r"(?i)(return|json|response|send|flash|withErrors|jsonify|render)")
DOCKER_DB_PORT_RE = re.compile(r"""^\s*-\s*['"]?(?:0\.0\.0\.0:)?(\d{4,5}):(3306|5432|27017|6379|1433)['"]?""", re.MULTILINE)
FIREBASE_OPEN_RE = re.compile(r"allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+true\s*;", re.IGNORECASE)
SUPABASE_CREATE_TABLE_RE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-zA-Z0-9_\"']+)", re.IGNORECASE)
SUPABASE_RLS_TRUE_RE = re.compile(r"CREATE\s+POLICY[\s\S]{0,250}USING\s*\(\s*true\s*\)", re.IGNORECASE)
DB_ROOT_RE = re.compile(r"(?i)(DB_USERNAME\s*=\s*root\b|MYSQL_USER\s*=\s*root\b|GRANT\s+ALL\s+PRIVILEGES\s+ON\s+\*\.\*)")


def scan_config_db_ops(repo_root: Path, active_stacks: set[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_rules: dict[str, int] = {}

    def _cap(rule_id: str, limit: int = 3) -> bool:
        cnt = seen_rules.get(rule_id, 0)
        if cnt >= limit:
            return True
        seen_rules[rule_id] = cnt + 1
        return False

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        name = fpath.name.lower()
        ext = fpath.suffix.lower()

        if is_test_or_docs_path(rel):
            continue

        # 1. Laravel Telescope / Debugbar in composer require (not require-dev!) — Check #5
        if name == "composer.json" and (active_stacks & {"php", "laravel"}):
            try:
                comp = json.loads(read_text_safe(fpath) or "{}")
                prod_req = comp.get("require") or {}
                for pkg in ("barryvdh/laravel-debugbar", "laravel/telescope", "clockwork/clockwork"):
                    if pkg in prod_req and not _cap("SEC-DEBUG-LEFTOVER", 3):
                        findings.append(
                            make_finding(
                                rule_id="SEC-DEBUG-LEFTOVER",
                                domain="security",
                                severity="High",
                                priority="P1",
                                confidence="High",
                                check_no=5,
                                owasp="A02:2025 Security Misconfiguration",
                                cwe="CWE-489",
                                title=f"Tool debug '{pkg}' terpasang di require produksi (bukan require-dev)",
                                file=rel,
                                line=1,
                                snippet=f'"{pkg}": "{prod_req[pkg]}"',
                                why_it_matters=(
                                    "Debugbar/Telescope di dependency produksi berisiko aktif di server live dan membeberkan "
                                    "seluruh query SQL, request, serta session pengguna."
                                ),
                                fix_recommendation=f"Pindahkan '{pkg}' ke bagian 'require-dev' di composer.json.",
                                fix_code=f"composer remove {pkg} && composer require --dev {pkg}",
                            )
                        )
            except json.JSONDecodeError:
                pass

        # 2. Firebase firestore.rules / storage.rules open access — Check #14
        if name in {"firestore.rules", "storage.rules"} or lower.endswith(".rules"):
            txt = read_text_safe(fpath) or ""
            lines = txt.splitlines()
            for m in FIREBASE_OPEN_RE.finditer(txt):
                ln = txt.count("\n", 0, m.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="SEC-FIREBASE-RULES-OPEN",
                        domain="security",
                        severity="Critical",
                        priority="P0",
                        confidence="High",
                        check_no=14,
                        owasp="A01:2025 Broken Access Control",
                        cwe="CWE-284",
                        title=f"Firebase Rules ({name}) terbuka bebas untuk publik (if true)!",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=(
                            "Aturan `allow read, write: if true` membuat SIAPA SAJA di internet bisa membaca, mengubah, "
                            "atau menghapus seluruh database Firestore/Storage kamu tanpa login."
                        ),
                        why_technical="Permissive Firebase Security Rules allow unauthenticated read/write (CWE-284).",
                        fix_recommendation="Wajibkan autentikasi `request.auth != null` dan cek kepemilikan `request.auth.uid == resource.data.userId`.",
                        fix_code="allow read, write: if request.auth != null && request.auth.uid == userId;",
                    )
                )
                break

        # 3. Supabase SQL RLS checks — Check #14 & #15
        if ("supabase" in lower or "supabase" in active_stacks) and ext == ".sql":
            txt = read_text_safe(fpath) or ""
            lines = txt.splitlines()
            has_rls = bool(re.search(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", txt, re.IGNORECASE))
            m_tbl = SUPABASE_CREATE_TABLE_RE.search(txt)
            if m_tbl and not has_rls and not _cap("SEC-SUPABASE-NO-RLS", 3):
                ln = txt.count("\n", 0, m_tbl.start()) + 1
                tbl = m_tbl.group(1)
                findings.append(
                    make_finding(
                        rule_id="SEC-SUPABASE-NO-RLS",
                        domain="security",
                        severity="High",
                        priority="P0",
                        confidence="High",
                        check_no=14,
                        owasp="A01:2025 Broken Access Control",
                        cwe="CWE-284",
                        title=f"Tabel Supabase '{tbl}' dibuat tanpa ENABLE ROW LEVEL SECURITY (RLS)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=(
                            "Di Supabase, tabel tanpa RLS di schema public bisa langsung dibaca/diubah siapa saja "
                            "menggunakan anon key yang memang publik di frontend."
                        ),
                        fix_recommendation=f"Aktifkan RLS pada tabel {tbl} dan buat policy berbasis auth.uid().",
                        fix_code=f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;\nCREATE POLICY \"owner_only\" ON {tbl} USING (auth.uid() = user_id);",
                    )
                )
            m_true = SUPABASE_RLS_TRUE_RE.search(txt)
            if m_true and not _cap("SEC-SUPABASE-RLS-TRUE", 2):
                ln = txt.count("\n", 0, m_true.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="SEC-SUPABASE-RLS-TRUE",
                        domain="security",
                        severity="High",
                        priority="P1",
                        confidence="Medium",
                        check_no=15,
                        owasp="A01:2025 Broken Access Control",
                        cwe="CWE-284",
                        title="Policy RLS Supabase memakai USING (true) terlalu longgar",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="USING (true) membuka seluruh baris tabel kepada role terkait tanpa filter kepemilikan user.",
                        fix_recommendation="Batasi policy dengan `auth.uid() = user_id` atau role yang tepat.",
                    )
                )

        # 4. Docker / Docker Compose checks — Check #14 & Ops
        if name.startswith("docker-compose") and ext in {".yml", ".yaml"}:
            txt = read_text_safe(fpath) or ""
            lines = txt.splitlines()
            for m in DOCKER_DB_PORT_RE.finditer(txt):
                ln = txt.count("\n", 0, m.start()) + 1
                line_s = lines[ln - 1]
                if "127.0.0.1:" in line_s or "localhost:" in line_s:
                    continue
                if not _cap("SEC-DOCKER-DB-PUBLIC-PORT", 2):
                    findings.append(
                        make_finding(
                            rule_id="SEC-DOCKER-DB-PUBLIC-PORT",
                            domain="security",
                            severity="High",
                            priority="P1",
                            confidence="High",
                            check_no=14,
                            owasp="A02:2025 Security Misconfiguration",
                            cwe="CWE-284",
                            title=f"Port database ({m.group(2)}) di {name} terekspos ke semua interface (0.0.0.0)",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters=(
                                "Mapping port `3306:3306` di Docker menembus firewall UFW Linux secara default dan membuat "
                                "database bisa di-brute-force langsung dari internet publik."
                            ),
                            fix_recommendation="Bind port hanya ke localhost (`127.0.0.1:3306:3306`) atau hapus `ports:` agar hanya bisa diakses via network internal Docker.",
                            fix_code=f'ports:\n  - "127.0.0.1:{m.group(1)}:{m.group(2)}"',
                        )
                    )

        if name == "dockerfile" or name.startswith("dockerfile."):
            txt = read_text_safe(fpath) or ""
            lines = txt.splitlines()
            has_latest = bool(re.search(r"^FROM\s+[^\s:]+:latest\b", txt, re.MULTILINE | re.IGNORECASE))
            has_user = bool(re.search(r"^USER\s+(?!root\b)\S+", txt, re.MULTILINE | re.IGNORECASE))
            if (has_latest or not has_user) and not _cap("OPS-DOCKER-ROOT-LATEST", 2):
                reasons = []
                if has_latest:
                    reasons.append("memakai tag `:latest` yang tidak deterministik")
                if not has_user:
                    reasons.append("berjalan sebagai `USER root`")
                findings.append(
                    make_finding(
                        rule_id="OPS-DOCKER-ROOT-LATEST",
                        domain="ops",
                        severity="Medium",
                        priority="P2",
                        confidence="High",
                        owasp="A02:2025 Security Misconfiguration",
                        cwe="CWE-250",
                        title=f"Dockerfile {' dan '.join(reasons)}",
                        file=rel,
                        line=1,
                        snippet=extract_snippet(lines, 1, radius=3),
                        why_it_matters=(
                            "Tag `:latest` bisa mendadak merusak build saat upstream update, dan container berstatus root "
                            "memperbesar dampak jika aplikasi berhasil ditembus penyerang."
                        ),
                        fix_recommendation="Pin versi image eksplisit (mis. `node:22-alpine`) dan tambahkan non-root `USER node` / `USER appuser`.",
                    )
                )

        # 5. GitHub Actions unsafe workflow — Ops / Supply Chain
        if lower.startswith(".github/workflows/") and ext in {".yml", ".yaml"}:
            txt = read_text_safe(fpath) or ""
            lines = txt.splitlines()
            if "pull_request_target" in txt and "actions/checkout" in txt and not _cap("OPS-CI-UNSAFE-WORKFLOW", 2):
                ln = next((i + 1 for i, l in enumerate(lines) if "pull_request_target" in l), 1)
                findings.append(
                    make_finding(
                        rule_id="OPS-CI-UNSAFE-WORKFLOW",
                        domain="ops",
                        severity="High",
                        priority="P1",
                        confidence="High",
                        owasp="A03:2025 Software Supply Chain Failures",
                        cwe="CWE-829",
                        title="GitHub Actions memakai pull_request_target + checkout (rawan Pwn Request)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=(
                            "Event `pull_request_target` berjalan dengan akses secret repo. Jika dikombinasikan dengan checkout kode PR luar, "
                            "kontributor asing bisa mencuri semua secret CI/CD."
                        ),
                        fix_recommendation="Gunakan event `pull_request` biasa untuk build/test PR eksternal.",
                    )
                )

        # 6. DB root user / GRANT ALL (Check #15) — skip .env.example unless explicit docker/sql/prod config
        if ext in {".sql", ".yml", ".yaml", ".env"} and ".example" not in name:
            txt = read_text_safe(fpath) or ""
            lines = txt.splitlines()
            m_root = DB_ROOT_RE.search(txt)
            if m_root and not _cap("SEC-DB-ROOT-USER", 2):
                ln = txt.count("\n", 0, m_root.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="SEC-DB-ROOT-USER",
                        domain="security",
                        severity="High",
                        priority="P1",
                        confidence="Medium",
                        check_no=15,
                        owasp="A01:2025 Broken Access Control",
                        cwe="CWE-250",
                        title="Database memakai akun superuser 'root' atau GRANT ALL PRIVILEGES",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=(
                            "Jika aplikasi terhubung ke DB memakai akun root, satu celah SQLi kecil memberi penyerang kendali penuh "
                            "untuk membaca/menghapus seluruh database lain di server."
                        ),
                        fix_recommendation="Buat user database khusus aplikasi dengan izin minimal (SELECT, INSERT, UPDATE, DELETE pada 1 DB saja).",
                    )
                )

        # 7. Debug leftovers & Error leakage in code files (Checks #5 & #6)
        if ext not in {".php", ".py", ".js", ".jsx", ".ts", ".tsx"}:
            continue
        txt = read_text_safe(fpath)
        if not txt:
            continue
        lines = txt.splitlines()

        if ext == ".php" and (active_stacks & {"php", "laravel"}):
            for m in PHP_DEBUG_CALL_RE.finditer(txt):
                ln = txt.count("\n", 0, m.start()) + 1
                if lines[ln - 1].strip().startswith(("//", "#", "*")):
                    continue
                if not _cap("SEC-DEBUG-LEFTOVER", 3):
                    findings.append(
                        make_finding(
                            rule_id="SEC-DEBUG-LEFTOVER",
                            domain="security",
                            severity="High",
                            priority="P1",
                            confidence="High",
                            check_no=5,
                            owasp="A02:2025 Security Misconfiguration",
                            cwe="CWE-489",
                            title=f"Fungsi debug {m.group(1)}() tertinggal di kode PHP",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters=(
                                "Fungsi dd()/dump()/phpinfo() yang tertinggal di kode produksi dapat menghentikan aplikasi "
                                "atau membocorkan isi memori, konfigurasi server, dan variabel sensitif ke pengunjung."
                            ),
                            fix_recommendation=f"Hapus pemanggilan {m.group(1)}() sebelum deploy produksi.",
                        )
                    )
                break

        if ext == ".py" and ("python" in active_stacks):
            for m in PY_DEBUG_TRUE_RE.finditer(txt):
                ln = txt.count("\n", 0, m.start()) + 1
                if "os.getenv" in lines[ln - 1] or "os.environ" in lines[ln - 1]:
                    continue
                if not _cap("SEC-DEBUG-DEFAULT-TRUE", 2):
                    findings.append(
                        make_finding(
                            rule_id="SEC-DEBUG-DEFAULT-TRUE",
                            domain="security",
                            severity="High",
                            priority="P1",
                            confidence="High",
                            check_no=5,
                            owasp="A02:2025 Security Misconfiguration",
                            cwe="CWE-489",
                            title="Mode DEBUG=True aktif secara hardcoded di kode Python",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters=(
                                "Debug mode aktif di Django/Flask menampilkan stack trace penuh (dan di Flask bahkan membuka "
                                "Werkzeug interactive debugger yang bisa dipakai untuk Remote Code Execution!)."
                            ),
                            fix_recommendation="Baca status debug dari environment variable dengan default False: `DEBUG = os.getenv('DEBUG', 'false').lower() == 'true'`.",
                        )
                    )
                break

        # Check #6: Error message / stack trace returned directly to HTTP response
        for m in ERROR_LEAK_RE.finditer(txt):
            ln = txt.count("\n", 0, m.start()) + 1
            line_s = lines[ln - 1]
            if line_s.strip().startswith(("//", "#", "*")):
                continue
            # Ignore internal logging lines (Log::error, console.error, logger.error)
            if re.search(r"(?i)(Log::|logger\.|logging\.|console\.error|error_log|print\()", line_s):
                continue
            if RESPONSE_CONTEXT_RE.search(line_s) and not _cap("SEC-ERROR-LEAK", 3):
                findings.append(
                    make_finding(
                        rule_id="SEC-ERROR-LEAK",
                        domain="security",
                        severity="Medium",
                        priority="P1",
                        confidence="Medium",
                        check_no=6,
                        owasp="A10:2025 Mishandling of Exceptional Conditions",
                        cwe="CWE-209",
                        title="Pesan error internal / stack trace dikirim langsung ke respons user",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=(
                            "Mengirim `$e->getMessage()` atau `err.stack` langsung ke browser dapat membocorkan nama tabel DB, "
                            "query SQL, path server, atau pesan error internal kepada peretas."
                        ),
                        why_technical="Detailed internal exception message/stack trace returned in HTTP response (CWE-209).",
                        fix_recommendation="Catat detail error di log server (`Log::error($e)`), lalu kirim pesan ramah generik ke user.",
                        fix_code="Log::error('Gagal memproses request', ['error' => $e->getMessage()]);\nreturn response()->json(['message' => 'Terjadi kesalahan pada server.'], 500);",
                    )
                )
                break

    return findings
