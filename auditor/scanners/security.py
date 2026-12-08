"""Cross-stack security scanner v2 (secrets, debug flags, dangerous sinks, SQL concat, CORS, dev-guarded SSL FP guard)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..parsers.code_blocks import surrounding_lines
from .common import (
    extract_snippet,
    is_test_or_docs_path,
    iter_repo_files,
    make_finding,
    mask_secret,
    read_text_safe,
)

SECRET_PATTERNS = [
    ("SEC-SECRET-AWS", "AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC-SECRET-OPENAI", "OpenAI API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("SEC-SECRET-GEMINI", "Google / Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,45}\b")),
    ("SEC-SECRET-GITHUB", "GitHub Personal Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("SEC-SECRET-STRIPE", "Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b")),
    ("SEC-SECRET-MIDTRANS", "Midtrans Server Key", re.compile(r"\b(?:SB-)?Mid-server-[A-Za-z0-9_-]{15,}\b")),
    ("SEC-SECRET-XENDIT", "Xendit API Key", re.compile(r"\bxnd_(?:production|development)_[A-Za-z0-9]{20,}\b")),
    ("SEC-SECRET-TELEGRAM", "Telegram Bot Token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,40}\b")),
    ("SEC-SECRET-SLACK", "Slack Token / Webhook", re.compile(r"(?:\bxox[baprs]-[0-9A-Za-z-]{16,}\b|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)")),
    ("SEC-SECRET-PRIVKEY", "Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("SEC-SECRET-DB-URI", "Database URI dengan Password", re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^/\s:@'\"`]+:[^/\s@'\"`]{6,}@[^\s'\"`]+")),
]

HARDCODED_CRED_RE = re.compile(
    r"""(?i)\b(?:db_password|api_secret|jwt_secret|secret_key|private_key|service_role_key|supabase_service_role_key|midtrans_server_key|xendit_secret)\b\s*[:=]\s*['"](?!change_?me|your_|example|xxx|null|test|placeholder|dummy|\s*['"])([^'"]{10,})['"]"""
)

DEV_GUARD_RE = re.compile(
    r"(?i)(!\s*app\s*\(\s*\)\s*->\s*isProduction|isLocal\s*\(\)|environment\s*\(\s*['\"](?:local|dev|development|testing)|NODE_ENV\s*!==?\s*['\"]production|process\.env\.NODE_ENV\s*===?\s*['\"]development|kDebugMode)"
)

DANGEROUS_SINKS = [
    (
        "SEC-EVAL-EXEC",
        9,
        "A05:2025 Injection",
        "CWE-78",
        "Pemakaian eval() atau eksekusi shell dinamis",
        re.compile(r"\b(eval|shell_exec|passthru|system|proc_open)\s*\("),
        "High",
        "P1",
        "Fungsi eval() atau shell_exec() bisa menjalankan perintah sistem operasi secara langsung. "
        "Jika ada input user yang lolos ke sini, penyerang bisa mengambil alih seluruh server (Remote Code Execution).",
        "Arbitrary command/code execution sink (CWE-78/CWE-95).",
        "Hindari eval()/shell_exec(). Gunakan library standar yang aman atau whitelist argumen dengan escapeshellarg().",
    ),
    (
        "SEC-UNSERIALIZE",
        9,
        "A08:2025 Software or Data Integrity Failures",
        "CWE-502",
        "Pemakaian unserialize() PHP yang rawan Object Injection",
        re.compile(r"\bunserialize\s*\("),
        "High",
        "P1",
        "unserialize() pada data yang bisa dimodifikasi user dapat memicu PHP Object Injection dan eksekusi kode berbahaya.",
        "Insecure deserialization in PHP (CWE-502).",
        "Ganti unserialize() dengan json_decode($data, true), atau wajibkan opsi ['allowed_classes' => false].",
    ),
    (
        "SEC-SQL-CONCAT",
        9,
        "A05:2025 Injection",
        "CWE-89",
        "Potensi SQL Injection lewat penggabungan string query",
        re.compile(r"""(?i)["'`]\s*(SELECT|INSERT|UPDATE|DELETE)\s+.+?\s*(?:\.\s*\$|\$\{|\+\s*[a-zA-Z_])"""),
        "Critical",
        "P0",
        "Menempelkan variabel langsung ke dalam teks SQL membuat peretas bisa menyisipkan perintah SQL tambahan "
        "(SQL Injection) untuk mencuri seluruh isi database atau menghapus tabel.",
        "Dynamic SQL string concatenation / template interpolation without bind parameters (CWE-89).",
        "Selalu gunakan Parameterized Query / Prepared Statements atau Query Builder dengan tanda tanya (?) / binding.",
    ),
    (
        "SEC-SSL-DISABLED",
        None,
        "A04:2025 Cryptographic Failures",
        "CWE-295",
        "Verifikasi sertifikat SSL dimatikan (rawan penyadapan MITM)",
        re.compile(r"(?i)(CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|withoutVerifying\s*\(\)|rejectUnauthorized\s*:\s*false|verify\s*=\s*False)"),
        "Medium",
        "P2",
        "Mematikan verifikasi SSL membuat koneksi HTTP aplikasi mudah disadap atau dipalsukan pihak ketiga di tengah jalan (Man-in-the-Middle).",
        "TLS certificate validation disabled (CWE-295).",
        "Hapus opsi penonaktifan SSL di produksi dan pastikan bundle sertifikat CA server sudah terbaru.",
    ),
]

CODE_SUFFIXES = {
    ".php", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".dart", ".go", ".rs",
    ".java", ".kt", ".rb", ".cs", ".vue", ".svelte", ".astro", ".env", ".yml", ".yaml", ".json", ".toml",
}


def scan_security(repo_root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_rules_per_file: dict[tuple[str, str], int] = {}

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        is_example = lower.endswith((".env.example", ".env.sample", ".env.template"))
        in_test_or_docs = is_test_or_docs_path(rel)

        if fpath.suffix.lower() not in CODE_SUFFIXES and not lower.endswith(".env"):
            continue

        text = read_text_safe(fpath)
        if not text:
            continue
        lines = text.splitlines()

        # 1. Secret patterns (skip examples and test fixtures)
        if not is_example and not in_test_or_docs:
            for rule_id, label, regex in SECRET_PATTERNS:
                for m in regex.finditer(text):
                    val = m.group(0)
                    if rule_id == "SEC-SECRET-DB-URI" and any(
                        ph in val.lower() for ph in ("localhost", "127.0.0.1", "password@", "user:pass", "example", "changeme")
                    ):
                        continue
                    line_no = text.count("\n", 0, m.start()) + 1
                    key = (rel, rule_id)
                    if seen_rules_per_file.get(key, 0) >= 2:
                        continue
                    seen_rules_per_file[key] = seen_rules_per_file.get(key, 0) + 1
                    raw_line = lines[line_no - 1]
                    masked_val = mask_secret(val)
                    safe_lines = list(lines)
                    safe_lines[line_no - 1] = raw_line.replace(val, masked_val)
                    findings.append(
                        make_finding(
                            rule_id=rule_id,
                            domain="security",
                            severity="Critical",
                            priority="P0",
                            confidence="High",
                            check_no=1,
                            owasp="A04:2025 Cryptographic Failures",
                            cwe="CWE-798",
                            title=f"Terdeteksi {label} tertulis langsung (hardcoded) di kode",
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(safe_lines, line_no),
                            why_it_matters=(
                                "Kunci rahasia (API Key / Token) yang ditulis langsung di dalam kode bisa dicuri siapa saja "
                                "yang melihat repositori. Akibatnya tagihan API bisa jebol atau akun/server kamu dibajak."
                            ),
                            why_technical=f"Hardcoded {label} matched deterministic signature in source tree (CWE-798).",
                            fix_recommendation=(
                                "Cabut (revoke) dan buat ulang kunci yang sudah telanjur terekspos, lalu pindahkan ke file .env "
                                "dan baca lewat env() / process.env / os.getenv() / config."
                            ),
                            fix_code="# Pindahkan ke .env (wajib ada di .gitignore):\nAPI_KEY=isi_kunci_baru_di_sini",
                            anti_regression="Pastikan key baru juga ditambahkan ke .env.example (kosong) dan server produksi.",
                            verify_cmd="Pastikan grep/scan ulang tidak menemukan string kunci asli di seluruh repo & riwayat Git.",
                        )
                    )

            for m in HARDCODED_CRED_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                line_s = lines[line_no - 1]
                if any(env_fn in line_s for env_fn in ("env(", "process.env", "os.getenv", "os.environ", "fromEnvironment")):
                    continue
                key = (rel, "SEC-HARDCODED-CRED")
                if seen_rules_per_file.get(key, 0) >= 2:
                    continue
                seen_rules_per_file[key] = seen_rules_per_file.get(key, 0) + 1
                raw_val = m.group(1)
                safe_lines = list(lines)
                safe_lines[line_no - 1] = line_s.replace(raw_val, mask_secret(raw_val, keep=3))
                findings.append(
                    make_finding(
                        rule_id="SEC-HARDCODED-CRED",
                        domain="security",
                        severity="High",
                        priority="P0",
                        confidence="High",
                        check_no=3,
                        owasp="A04:2025 Cryptographic Failures",
                        cwe="CWE-798",
                        title="Kredensial / Secret tampak ditulis hardcoded di kode sumber",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(safe_lines, line_no),
                        why_it_matters=(
                            "Menyimpan password atau secret key langsung di source code memudahkan kebocoran akses "
                            "dan menyulitkan pergantian kunci saat pindah dari lokal ke server produksi."
                        ),
                        why_technical="Sensitive credential literal assigned in source without environment indirection (CWE-798).",
                        fix_recommendation="Pindahkan nilai secret ke environment variable (.env) dan jangan di-commit ke Git.",
                        anti_regression="Jangan lupa dokumentasikan nama variabelnya di .env.example tanpa nilai asli.",
                    )
                )

        # 2. Dangerous sinks (skip json/yaml/env/tests)
        if not in_test_or_docs and fpath.suffix.lower() in {".php", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".dart", ".go"}:
            for rule_id, chk_no, owasp, cwe, title, regex, sev, prio, why, why_tech, fix in DANGEROUS_SINKS:
                if rule_id == "SEC-UNSERIALIZE" and fpath.suffix.lower() != ".php":
                    continue
                for m in regex.finditer(text):
                    line_no = text.count("\n", 0, m.start()) + 1
                    line_str = lines[line_no - 1].strip()
                    if line_str.startswith(("//", "#", "*")):
                        continue

                    # FP Guard for SEC-SSL-DISABLED: if guarded by !app()->isProduction() / local dev check -> downgrade to Low!
                    conf = "High"
                    eff_sev, eff_prio = sev, prio
                    if rule_id == "SEC-SSL-DISABLED":
                        ctx = surrounding_lines(lines, line_no, before=8, after=2)
                        if DEV_GUARD_RE.search(ctx):
                            conf = "Low"
                            eff_sev, eff_prio = "Low", "P3"

                    key = (rel, rule_id)
                    if seen_rules_per_file.get(key, 0) >= 3:
                        continue
                    seen_rules_per_file[key] = seen_rules_per_file.get(key, 0) + 1
                    findings.append(
                        make_finding(
                            rule_id=rule_id,
                            domain="security",
                            severity=eff_sev,
                            priority=eff_prio,
                            confidence=conf,
                            check_no=chk_no,
                            owasp=owasp,
                            cwe=cwe,
                            title=title if conf != "Low" else f"{title} (tampak terjaga guard dev — perlu verifikasi)",
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(lines, line_no),
                            why_it_matters=why,
                            why_technical=why_tech,
                            fix_recommendation=fix,
                        )
                    )

        # 3. CORS wildcard + credentials in config/cors.php or JS config
        if "cors" in lower and ("*" in text) and re.search(r"(?i)supports_credentials['\"]?\s*(=>|:)\s*true|credentials\s*:\s*true", text):
            findings.append(
                make_finding(
                    rule_id="SEC-CORS-WILDCARD-CRED",
                    domain="security",
                    severity="High",
                    priority="P1",
                    confidence="High",
                    owasp="A02:2025 Security Misconfiguration",
                    cwe="CWE-942",
                    title="Konfigurasi CORS mengizinkan wildcard '*' bersamaan dengan credentials=true",
                    file=rel,
                    line=1,
                    snippet="allowed_origins: ['*'] + supports_credentials: true",
                    why_it_matters=(
                        "Kombinasi CORS '*' dengan credentials=true membuka celah agar website jahat lain bisa melakukan "
                        "permintaan atas nama user yang sedang login (mencuri data sesi/cookie)."
                    ),
                    why_technical="Overly permissive CORS policy combined with credentialed requests (CWE-942).",
                    fix_recommendation="Batasi allowed_origins hanya ke domain frontend resmi kamu (misal https://app.domainkamu.com).",
                )
            )

        # 4. Laravel APP_DEBUG default true in config/app.php (monorepo-aware suffix check)
        if lower == "config/app.php" or lower.endswith("/config/app.php"):
            m_dbg = re.search(r"['\"]debug['\"]\s*=>\s*(?:\(bool\)\s*)?env\(\s*['\"]APP_DEBUG['\"]\s*,\s*true\s*\)", text)
            if m_dbg:
                line_no = text.count("\n", 0, m_dbg.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="SEC-DEBUG-DEFAULT-TRUE",
                        domain="security",
                        severity="Medium",
                        priority="P1",
                        confidence="High",
                        check_no=5,
                        owasp="A02:2025 Security Misconfiguration",
                        cwe="CWE-489",
                        title="Nilai default APP_DEBUG di config/app.php adalah true",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Jika suatu saat file .env di server produksi lupa mengisi APP_DEBUG=false, Laravel akan "
                            "menampilkan halaman error lengkap beserta stack trace, query SQL, dan variabel lingkungan sensitif."
                        ),
                        why_technical="Fail-open debug fallback in Laravel config/app.php (CWE-489).",
                        fix_recommendation="Ubah fallback default menjadi false agar aman secara default (fail-safe).",
                        fix_code="'debug' => (bool) env('APP_DEBUG', false),",
                    )
                )

    return findings
