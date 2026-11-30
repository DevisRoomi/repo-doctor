"""Cross-stack security scanner (secrets, debug flags, dangerous sinks, SQL concat, CORS)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .common import extract_snippet, iter_repo_files, make_finding, read_text_safe

SECRET_PATTERNS = [
    ("SEC-SECRET-AWS", "AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC-SECRET-OPENAI", "OpenAI API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("SEC-SECRET-GEMINI", "Google / Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,45}\b")),
    ("SEC-SECRET-GITHUB", "GitHub Personal Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("SEC-SECRET-STRIPE", "Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b")),
    ("SEC-SECRET-MIDTRANS", "Midtrans Server Key", re.compile(r"\b(?:SB-)?Mid-server-[A-Za-z0-9_-]{15,}\b")),
    ("SEC-SECRET-PRIVKEY", "Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

HARDCODED_CRED_RE = re.compile(
    r"""(?i)\b(?:db_password|api_secret|jwt_secret|secret_key|private_key)\b\s*[:=]\s*['"](?!change_?me|your_|example|xxx|null|test|\s*['"])([^'"]{10,})['"]"""
)

DANGEROUS_SINKS = [
    (
        "SEC-EVAL-EXEC",
        "Pemakaian eval() atau eksekusi shell dinamis",
        re.compile(r"\b(eval|shell_exec|passthru|system|proc_open)\s*\("),
        "High",
        "P1",
        "Fungsi eval() atau shell_exec() bisa menjalankan perintah sistem operasi secara langsung. "
        "Jika ada input user yang lolos ke sini, penyerang bisa mengambil alih seluruh server (Remote Code Execution).",
        "Hindari eval()/shell_exec(). Gunakan library standar yang aman atau whitelist argumen dengan escapeshellarg().",
    ),
    (
        "SEC-UNSERIALIZE",
        "Pemakaian unserialize() PHP yang rawan Object Injection",
        re.compile(r"\bunserialize\s*\("),
        "High",
        "P1",
        "unserialize() pada data yang bisa dimodifikasi user dapat memicu PHP Object Injection dan eksekusi kode berbahaya.",
        "Ganti unserialize() dengan json_decode($data, true), atau wajibkan opsi ['allowed_classes' => false].",
    ),
    (
        "SEC-SQL-CONCAT",
        "Potensi SQL Injection lewat penggabungan string query",
        re.compile(r"""(?i)["']\s*(SELECT|INSERT|UPDATE|DELETE)\s+.+?\s*(?:\.\s*\$|\$\{|\+\s*[a-zA-Z_])"""),
        "Critical",
        "P0",
        "Menempelkan variabel langsung ke dalam teks SQL membuat peretas bisa menyisipkan perintah SQL tambahan "
        "(SQL Injection) untuk mencuri seluruh isi database atau menghapus tabel.",
        "Selalu gunakan Parameterized Query / Prepared Statements atau Query Builder dengan tanda tanya (?) / binding.",
    ),
    (
        "SEC-SSL-DISABLED",
        "Verifikasi sertifikat SSL dimatikan (rawan penyadapan MITM)",
        re.compile(r"(?i)(CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|withoutVerifying\s*\(\)|rejectUnauthorized\s*:\s*false|verify\s*=\s*False)"),
        "Medium",
        "P2",
        "Mematikan verifikasi SSL membuat koneksi HTTP aplikasi mudah disadap atau dipalsukan pihak ketiga di tengah jalan (Man-in-the-Middle).",
        "Hapus opsi penonaktifan SSL di produksi dan pastikan bundle sertifikat CA server sudah terbaru.",
    ),
]

CODE_SUFFIXES = {".php", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".vue", ".svelte", ".env", ".yml", ".yaml", ".json"}


def scan_security(repo_root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_rules_per_file: dict[tuple[str, str], int] = {}

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        if lower.endswith(".env.example") or "test" in lower.split("/") or "fixture" in lower:
            # Skip example templates and test fixtures for hardcoded secret false positives
            is_example = lower.endswith(".env.example")
        else:
            is_example = False

        if fpath.suffix.lower() not in CODE_SUFFIXES and not lower.endswith(".env"):
            continue

        text = read_text_safe(fpath)
        if not text:
            continue
        lines = text.splitlines()

        # 1. Secret patterns
        if not is_example:
            for rule_id, label, regex in SECRET_PATTERNS:
                for m in regex.finditer(text):
                    line_no = text.count("\n", 0, m.start()) + 1
                    key = (rel, rule_id)
                    if seen_rules_per_file.get(key, 0) >= 2:
                        continue
                    seen_rules_per_file[key] = seen_rules_per_file.get(key, 0) + 1
                    # Mask actual secret in snippet for safety
                    raw_line = lines[line_no - 1]
                    masked_val = m.group(0)[:6] + "***REDACTED***"
                    safe_lines = list(lines)
                    safe_lines[line_no - 1] = raw_line.replace(m.group(0), masked_val)
                    findings.append(
                        make_finding(
                            rule_id=rule_id,
                            domain="security",
                            severity="Critical",
                            priority="P0",
                            title=f"Terdeteksi {label} tertulis langsung (hardcoded) di kode",
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(safe_lines, line_no),
                            why_it_matters=(
                                "Kunci rahasia (API Key / Token) yang ditulis langsung di dalam kode bisa dicuri siapa saja "
                                "yang melihat repositori. Akibatnya tagihan API bisa jebol atau akun/server kamu dibajak."
                            ),
                            fix_recommendation=(
                                "Cabut (revoke) dan buat ulang kunci yang sudah telanjur terekspos, lalu pindahkan ke file .env "
                                "dan baca lewat env() / process.env / os.getenv()."
                            ),
                            fix_code="# Pindahkan ke .env (yang diabaikan oleh .gitignore):\nAPI_KEY=isi_kunci_baru_di_sini",
                        )
                    )

            for m in HARDCODED_CRED_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                if "env(" in lines[line_no - 1] or "process.env" in lines[line_no - 1] or "os.getenv" in lines[line_no - 1]:
                    continue
                key = (rel, "SEC-HARDCODED-CRED")
                if seen_rules_per_file.get(key, 0) >= 2:
                    continue
                seen_rules_per_file[key] = seen_rules_per_file.get(key, 0) + 1
                findings.append(
                    make_finding(
                        rule_id="SEC-HARDCODED-CRED",
                        domain="security",
                        severity="High",
                        priority="P0",
                        title="Kredensial / Secret tampak ditulis hardcoded di kode sumber",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Menyimpan password atau secret key langsung di source code memudahkan kebocoran akses "
                            "dan menyulitkan pergantian kunci saat pindah dari lokal ke server produksi."
                        ),
                        fix_recommendation="Pindahkan nilai secret ke environment variable (.env) dan jangan di-commit ke Git.",
                    )
                )

        # 2. Dangerous sinks (skip json/yaml/env)
        if fpath.suffix.lower() in {".php", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py"}:
            for rule_id, title, regex, sev, prio, why, fix in DANGEROUS_SINKS:
                if rule_id == "SEC-UNSERIALIZE" and fpath.suffix.lower() != ".php":
                    continue
                for m in regex.finditer(text):
                    line_no = text.count("\n", 0, m.start()) + 1
                    line_str = lines[line_no - 1].strip()
                    if line_str.startswith(("//", "#", "*")):
                        continue
                    key = (rel, rule_id)
                    if seen_rules_per_file.get(key, 0) >= 3:
                        continue
                    seen_rules_per_file[key] = seen_rules_per_file.get(key, 0) + 1
                    findings.append(
                        make_finding(
                            rule_id=rule_id,
                            domain="security",
                            severity=sev,
                            priority=prio,
                            title=title,
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(lines, line_no),
                            why_it_matters=why,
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
                    title="Konfigurasi CORS mengizinkan wildcard '*' bersamaan dengan credentials=true",
                    file=rel,
                    line=1,
                    snippet="allowed_origins: ['*'] + supports_credentials: true",
                    why_it_matters=(
                        "Kombinasi CORS '*' dengan credentials=true membuka celah agar website jahat lain bisa melakukan "
                        "permintaan atas nama user yang sedang login (mencuri data sesi/cookie)."
                    ),
                    fix_recommendation="Batasi allowed_origins hanya ke domain frontend resmi kamu (misal https://app.domainkamu.com).",
                )
            )

        # 4. Laravel APP_DEBUG default true in config/app.php
        if lower == "config/app.php":
            m_dbg = re.search(r"['\"]debug['\"]\s*=>\s*(?:\(bool\)\s*)?env\(\s*['\"]APP_DEBUG['\"]\s*,\s*true\s*\)", text)
            if m_dbg:
                line_no = text.count("\n", 0, m_dbg.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="SEC-DEBUG-DEFAULT-TRUE",
                        domain="security",
                        severity="Medium",
                        priority="P1",
                        title="Nilai default APP_DEBUG di config/app.php adalah true",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Jika suatu saat file .env di server produksi lupa mengisi APP_DEBUG=false, Laravel akan "
                            "menampilkan halaman error lengkap beserta stack trace, query SQL, dan variabel lingkungan sensitif."
                        ),
                        fix_recommendation="Ubah fallback default menjadi false agar aman secara default (fail-safe).",
                        fix_code="'debug' => (bool) env('APP_DEBUG', false),",
                    )
                )

    return findings
