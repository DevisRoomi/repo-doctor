"""Central Rule Registry, 20 Launch Security Checks catalog, and Strict Stack Gating helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Rule:
    rule_id: str
    check_no: int | None
    title: str
    domain: str              # security | logic | database | frontend | ops
    severity: str            # Critical | High | Medium | Low | Info
    confidence: str          # High | Medium | Low
    owasp_2025: str          # e.g. "A05:2025 Injection"
    cwe: str                 # e.g. "CWE-89"
    stacks: tuple[str, ...]  # ("*",) or ("laravel",) or ("typescript", "javascript")
    pillar: str = "security"
    detector: str = "deterministic"


# Official 20 Launch Security Checks Catalog (mapped to OWASP Top 10:2025)
LAUNCH_CHECKS_20: list[dict[str, Any]] = [
    {"check_no": 1, "name": "API key aman", "owasp": "A04:2025 Cryptographic Failures", "cwe": "CWE-798", "requires_any_stack": None},
    {"check_no": 2, "name": ".env jangan public", "owasp": "A02:2025 Security Misconfiguration", "cwe": "CWE-200", "requires_any_stack": None},
    {"check_no": 3, "name": "No hardcode secret", "owasp": "A04:2025 Cryptographic Failures", "cwe": "CWE-798", "requires_any_stack": None},
    {"check_no": 4, "name": "Cek secret di Git", "owasp": "A04:2025 Cryptographic Failures", "cwe": "CWE-312", "requires_any_stack": None},
    {"check_no": 5, "name": "Debug mode OFF", "owasp": "A02:2025 Security Misconfiguration", "cwe": "CWE-489", "requires_any_stack": None},
    {"check_no": 6, "name": "Error jangan bocor", "owasp": "A10:2025 Mishandling of Exceptional Conditions", "cwe": "CWE-209", "requires_any_stack": None},
    {"check_no": 7, "name": "Validasi input", "owasp": "A05:2025 Injection", "cwe": "CWE-20", "requires_any_stack": None},
    {"check_no": 8, "name": "Sanitasi input", "owasp": "A05:2025 Injection", "cwe": "CWE-79", "requires_any_stack": None},
    {"check_no": 9, "name": "Anti SQL injection", "owasp": "A05:2025 Injection", "cwe": "CWE-89", "requires_any_stack": None},
    {"check_no": 10, "name": "Anti XSS", "owasp": "A05:2025 Injection", "cwe": "CWE-79", "requires_any_stack": None},
    {"check_no": 11, "name": "Server-side auth", "owasp": "A01:2025 Broken Access Control", "cwe": "CWE-306", "requires_any_stack": None},
    {"check_no": 12, "name": "Cek akses user (IDOR)", "owasp": "A01:2025 Broken Access Control", "cwe": "CWE-639", "requires_any_stack": None},
    {"check_no": 13, "name": "Role admin aman", "owasp": "A01:2025 Broken Access Control", "cwe": "CWE-269", "requires_any_stack": None},
    {"check_no": 14, "name": "DB jangan public", "owasp": "A02:2025 Security Misconfiguration", "cwe": "CWE-284", "requires_any_stack": None},
    {"check_no": 15, "name": "DB permission ketat", "owasp": "A01:2025 Broken Access Control", "cwe": "CWE-250", "requires_any_stack": None},
    {"check_no": 16, "name": "Hash password", "owasp": "A04:2025 Cryptographic Failures", "cwe": "CWE-916", "requires_any_stack": None},
    {"check_no": 17, "name": "Session aman", "owasp": "A07:2025 Authentication Failures", "cwe": "CWE-384", "requires_any_stack": None},
    {"check_no": 18, "name": "Reset password aman", "owasp": "A07:2025 Authentication Failures", "cwe": "CWE-640", "requires_any_stack": None},
    {"check_no": 19, "name": "Batasi upload file", "owasp": "A06:2025 Insecure Design", "cwe": "CWE-434", "requires_any_stack": None},
    {"check_no": 20, "name": "Hardening / scan upload", "owasp": "A06:2025 Insecure Design", "cwe": "CWE-434", "requires_any_stack": None},
]

OWASP_2025_CATEGORIES: list[tuple[str, str]] = [
    ("A01:2025", "Broken Access Control & SSRF"),
    ("A02:2025", "Security Misconfiguration"),
    ("A03:2025", "Software Supply Chain Failures"),
    ("A04:2025", "Cryptographic Failures"),
    ("A05:2025", "Injection"),
    ("A06:2025", "Insecure Design"),
    ("A07:2025", "Authentication Failures"),
    ("A08:2025", "Software or Data Integrity Failures"),
    ("A09:2025", "Security Logging and Alerting Failures"),
    ("A10:2025", "Mishandling of Exceptional Conditions"),
]

_REGISTRY: dict[str, Rule] = {}


def register_rules(rules: list[Rule]) -> None:
    for r in rules:
        _REGISTRY[r.rule_id] = r


def get_rule(rule_id: str) -> Rule | None:
    return _REGISTRY.get(rule_id)


def all_rules() -> list[Rule]:
    return list(_REGISTRY.values())


def stack_matches(rule_stacks: tuple[str, ...], active_stacks: set[str]) -> bool:
    """Strict Stack Gating: universal '*' always runs; stack-specific rules ONLY run if active."""
    if "*" in rule_stacks:
        return True
    return bool(set(rule_stacks) & active_stacks)


def rules_for_stacks(active_stacks: set[str]) -> list[Rule]:
    return [r for r in _REGISTRY.values() if stack_matches(r.stacks, active_stacks)]


# Populate Core v2.1 Rule Metadata Catalog
register_rules([
    # Check 1-4: Secrets & Git
    Rule("SEC-SECRET-AWS", 1, "AWS Access Key hardcoded", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SECRET-OPENAI", 1, "OpenAI API Key hardcoded", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SECRET-GEMINI", 1, "Google/Gemini API Key hardcoded", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SECRET-GITHUB", 1, "GitHub Token hardcoded", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SECRET-STRIPE", 1, "Stripe Live Key hardcoded", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SECRET-MIDTRANS", 1, "Midtrans Server Key hardcoded", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SECRET-XENDIT", 1, "Xendit API Key hardcoded", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SECRET-SUPABASE-SERVICE", 1, "Supabase service_role key terekspos", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SECRET-PRIVKEY", 1, "Private Key material di repositori", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-321", ("*",)),
    Rule("SEC-SECRET-TELEGRAM", 1, "Telegram Bot Token hardcoded", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SECRET-SLACK", 1, "Slack Token/Webhook hardcoded", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SECRET-DB-URI", 1, "Database URI berisi password hardcoded", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("JSTS-PUBLIC-SECRET-ENV", 1, "Secret memakai prefix publik NEXT_PUBLIC_/VITE_", "security", "Critical", "High", "A02:2025 Security Misconfiguration", "CWE-200", ("nodejs", "javascript", "typescript", "nextjs", "react", "vue", "svelte")),
    Rule("GIT-ENV-TRACKED", 2, "File .env ikut ter-commit di Git", "security", "Critical", "High", "A02:2025 Security Misconfiguration", "CWE-200", ("*",)),
    Rule("SEC-ENV-IN-PUBLIC", 2, "File .env atau key berada di folder publik", "security", "Critical", "High", "A02:2025 Security Misconfiguration", "CWE-538", ("*",)),
    Rule("SEC-HARDCODED-CRED", 3, "Kredensial / secret hardcoded di kode", "security", "High", "High", "A04:2025 Cryptographic Failures", "CWE-798", ("*",)),
    Rule("SEC-SEEDER-WEAK-ADMIN", 3, "Kredensial admin default / lemah hardcoded di seeder", "security", "High", "Medium", "A07:2025 Authentication Failures", "CWE-798", ("php", "laravel", "python", "nodejs", "typescript")),
    Rule("SEC-GIT-HISTORY-SECRET", 4, "Secret ditemukan di riwayat commit Git", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-312", ("*",)),
    # Check 5-6: Debug & Error Handling
    Rule("SEC-DEBUG-DEFAULT-TRUE", 5, "APP_DEBUG default true di konfigurasi", "security", "Medium", "High", "A02:2025 Security Misconfiguration", "CWE-489", ("*",)),
    Rule("SEC-DEBUG-LEFTOVER", 5, "Fungsi debug (dd/dump/phpinfo) tertinggal di kode", "security", "High", "High", "A02:2025 Security Misconfiguration", "CWE-489", ("*",)),
    Rule("SEC-ERROR-LEAK", 6, "Pesan exception / stack trace dikirim langsung ke client", "security", "Medium", "Medium", "A10:2025 Mishandling of Exceptional Conditions", "CWE-209", ("*",)),
    Rule("LOGIC-SILENT-CATCH", 6, "Blok catch/except kosong menelan error secara diam-diam", "logic", "Medium", "Medium", "A10:2025 Mishandling of Exceptional Conditions", "CWE-390", ("*",), pillar="vibe_code"),
    # Check 7-10: Input, Sanitization, SQLi, XSS
    Rule("SEC-UNVALIDATED-MASS-INPUT", 7, "Input mentah ($request->all() / req.body) langsung disimpan tanpa validasi", "security", "High", "Medium", "A05:2025 Injection", "CWE-20", ("*",)),
    Rule("SEC-UNSANITIZED-HTML-INPUT", 8, "HTML/SVG user diproses tanpa sanitasi (DOMPurify/HTMLPurifier)", "security", "Medium", "Medium", "A05:2025 Injection", "CWE-79", ("*",)),
    Rule("SEC-SQL-CONCAT", 9, "SQL Injection lewat penggabungan string variabel", "security", "Critical", "High", "A05:2025 Injection", "CWE-89", ("*",)),
    Rule("LARAVEL-RAW-SQL", 9, "Raw SQL Laravel dengan interpolasi variabel", "security", "Critical", "High", "A05:2025 Injection", "CWE-89", ("php", "laravel")),
    Rule("SEC-PRISMA-RAW-UNSAFE", 9, "Prisma $queryRawUnsafe / $executeRawUnsafe rawan SQLi", "security", "Critical", "High", "A05:2025 Injection", "CWE-89", ("prisma", "typescript", "javascript", "nodejs")),
    Rule("SEC-EVAL-EXEC", 9, "Eksekusi eval() atau shell dinamis berbahaya", "security", "High", "High", "A05:2025 Injection", "CWE-78", ("*",)),
    Rule("SEC-UNSERIALIZE", 9, "unserialize() PHP rawan Object Injection", "security", "High", "High", "A08:2025 Software or Data Integrity Failures", "CWE-502", ("php", "laravel")),
    Rule("LARAVEL-BLADE-XSS", 10, "Blade {!! ... !!} tanpa escaping rawan XSS", "security", "High", "High", "A05:2025 Injection", "CWE-79", ("php", "laravel")),
    Rule("JSTS-DOM-XSS", 10, "dangerouslySetInnerHTML / innerHTML / v-html / {@html} rawan XSS", "security", "High", "High", "A05:2025 Injection", "CWE-79", ("nodejs", "javascript", "typescript", "nextjs", "react", "vue", "svelte", "astro")),
    # Check 11-13: Auth, IDOR, Admin Role
    Rule("LARAVEL-UNPROTECTED-ROUTE", 11, "Route mutasi POST/PUT/DELETE tanpa middleware auth", "security", "High", "High", "A01:2025 Broken Access Control", "CWE-306", ("php", "laravel")),
    Rule("SEC-LIVEWIRE-ACTION-NO-AUTH", 11, "Aksi mutasi Livewire tanpa verifikasi auth/otorisasi", "security", "High", "Medium", "A01:2025 Broken Access Control", "CWE-306", ("livewire", "laravel")),
    Rule("SEC-IDOR-CANDIDATE", 12, "Kandidat IDOR: mutasi/hapus record by ID tanpa cek kepemilikan", "security", "High", "Medium", "A01:2025 Broken Access Control", "CWE-639", ("*",)),
    Rule("LARAVEL-LIVEWIRE-UNLOCKED-ID", 12, "Properti ID sensitif Livewire tanpa atribut #[Locked]", "security", "High", "Medium", "A01:2025 Broken Access Control", "CWE-639", ("livewire", "laravel")),
    Rule("LARAVEL-MASS-ASSIGNMENT", 13, "Model memakai $guarded = [] bebas mass-assignment", "security", "Medium", "High", "A01:2025 Broken Access Control", "CWE-915", ("php", "laravel")),
    Rule("SEC-ROLE-IN-FILLABLE", 13, "Kolom role/is_admin masuk ke $fillable (rawan privilege escalation)", "security", "Critical", "High", "A01:2025 Broken Access Control", "CWE-269", ("php", "laravel")),
    # Check 14-15: DB Public & Permissions
    Rule("SEC-COMMITTED-DB-FILE", 14, "File database (.sqlite/.db/.sql dump) ikut ter-commit di repo", "security", "Critical", "High", "A02:2025 Security Misconfiguration", "CWE-200", ("*",)),
    Rule("SEC-DOCKER-DB-PUBLIC-PORT", 14, "Port database di docker-compose terekspos ke 0.0.0.0", "security", "High", "High", "A02:2025 Security Misconfiguration", "CWE-284", ("docker", "*")),
    Rule("SEC-FIREBASE-RULES-OPEN", 14, "Firebase Rules mengizinkan akses publik (if true)", "security", "Critical", "High", "A01:2025 Broken Access Control", "CWE-284", ("firebase", "*")),
    Rule("SEC-SUPABASE-NO-RLS", 14, "Tabel SQL Supabase belum mengaktifkan Row Level Security (RLS)", "security", "High", "High", "A01:2025 Broken Access Control", "CWE-284", ("supabase", "*")),
    Rule("SEC-DB-ROOT-USER", 15, "Konfigurasi DB memakai user root / password kosong / GRANT ALL", "security", "High", "Medium", "A01:2025 Broken Access Control", "CWE-250", ("*",)),
    Rule("SEC-SUPABASE-RLS-TRUE", 15, "Policy RLS Supabase memakai USING (true) terlalu longgar", "security", "High", "Medium", "A01:2025 Broken Access Control", "CWE-284", ("supabase", "*")),
    # Check 16-18: Password, Session, Reset
    Rule("SEC-WEAK-PASSWORD-HASH", 16, "Password di-hash memakai md5/sha1 atau disimpan plaintext", "security", "Critical", "High", "A04:2025 Cryptographic Failures", "CWE-916", ("*",)),
    Rule("SEC-SESSION-NO-REGENERATE", 17, "Auth::login() tanpa session()->regenerate() (Session Fixation)", "security", "High", "High", "A07:2025 Authentication Failures", "CWE-384", ("php", "laravel")),
    Rule("SEC-SESSION-COOKIE-INSECURE", 17, "Cookie session kurang secure/http_only/same_site atau CSRF wildcard", "security", "High", "High", "A07:2025 Authentication Failures", "CWE-614", ("*",)),
    Rule("SEC-JWT-INSECURE", 17, "JWT tanpa expiry / disimpan di localStorage / verifikasi lemah", "security", "High", "Medium", "A07:2025 Authentication Failures", "CWE-347", ("nodejs", "javascript", "typescript", "python", "php")),
    Rule("SEC-RESET-PASSWORD-WEAK", 18, "Reset password / OTP memakai rand() atau tanpa throttle", "security", "High", "Medium", "A07:2025 Authentication Failures", "CWE-330", ("*",)),
    # Check 19-20: File Uploads
    Rule("SEC-UPLOAD-UNRESTRICTED", 19, "Upload file tanpa batasan MIME/ukuran atau memakai nama asli user", "security", "High", "High", "A06:2025 Insecure Design", "CWE-434", ("*",)),
    Rule("SEC-UPLOAD-NO-HARDENING", 20, "Upload file belum menerapkan hardening memadai (Level < 3/5)", "security", "Medium", "Medium", "A06:2025 Insecure Design", "CWE-434", ("*",)),
    # Extra Advanced Security
    Rule("SEC-SSRF-RISK", None, "Potensi SSRF: HTTP request ke URL langsung dari input user", "security", "High", "Medium", "A01:2025 Broken Access Control", "CWE-918", ("*",)),
    Rule("SEC-PATH-TRAVERSAL", None, "Potensi Path Traversal pada akses/unduh file dari input user", "security", "High", "Medium", "A01:2025 Broken Access Control", "CWE-22", ("*",)),
    Rule("SEC-OPEN-REDIRECT", None, "Potensi Open Redirect dari parameter URL user", "security", "Medium", "Medium", "A01:2025 Broken Access Control", "CWE-601", ("*",)),
    Rule("SEC-WEBHOOK-NO-SIGNATURE", None, "Endpoint webhook pembayaran tanpa verifikasi signature kriptografis", "security", "Critical", "High", "A08:2025 Software or Data Integrity Failures", "CWE-345", ("*",)),
    Rule("SEC-CORS-WILDCARD-CRED", None, "CORS wildcard '*' bersamaan dengan credentials=true", "security", "High", "High", "A02:2025 Security Misconfiguration", "CWE-942", ("*",)),
    Rule("SEC-SSL-DISABLED", None, "Verifikasi SSL dimatikan di luar guard dev", "security", "Medium", "High", "A04:2025 Cryptographic Failures", "CWE-295", ("*",)),
    # Vibe-Coding & AI-Slop Pack
    Rule("VIBE-POTEMKIN-HANDLER", None, "Tombol/fitur palsu (empty onClick / Coming soon / TODO auth)", "logic", "Medium", "Medium", "A06:2025 Insecure Design", "CWE-1059", ("*",), pillar="vibe_code"),
    Rule("VIBE-MOCK-DATA-PROD", None, "Data dummy/mock atau bypass pembayaran tertinggal di kode produksi", "logic", "High", "Medium", "A06:2025 Insecure Design", "CWE-489", ("*",), pillar="vibe_code"),
    Rule("VIBE-LOCALHOST-HARDCODED", None, "URL localhost / 127.0.0.1 tertulis hardcoded di kode aplikasi", "ops", "Medium", "Medium", "A02:2025 Security Misconfiguration", "CWE-1188", ("*",), pillar="vibe_code"),
    Rule("VIBE-ENV-DRIFT", None, "Variabel env dipakai di kode tapi tidak tercatat di .env.example", "ops", "Low", "High", "A02:2025 Security Misconfiguration", "CWE-1188", ("*",), pillar="vibe_code"),
    Rule("VIBE-LARAVEL-ENV-OUTSIDE-CONFIG", None, "Pemanggilan env() di luar config/ (akan bernilai null saat config:cache)", "ops", "High", "High", "A02:2025 Security Misconfiguration", "CWE-1188", ("php", "laravel"), pillar="vibe_code"),
    Rule("LARAVEL-MULTI-WRITE-NO-TX", None, "Beberapa operasi tulis DB dalam 1 method tanpa DB::transaction()", "logic", "Medium", "Medium", "A06:2025 Insecure Design", "CWE-362", ("php", "laravel")),
    Rule("LARAVEL-VALIDATION-COL-MISMATCH", None, "Validasi max: melebihi panjang VARCHAR kolom migrasi (crash MySQL strict)", "database", "High", "High", "A10:2025 Mishandling of Exceptional Conditions", "CWE-20", ("php", "laravel")),
    Rule("LARAVEL-LIVEWIRE-MISSING-KEY", None, "Loop @foreach berisi komponen Livewire tanpa wire:key", "frontend", "Medium", "Medium", "A06:2025 Insecure Design", "CWE-703", ("livewire", "laravel")),
    # Ops, Docker, CI/CD
    Rule("OPS-DOCKER-ROOT-LATEST", None, "Dockerfile memakai tag :latest atau berjalan sebagai USER root", "ops", "Medium", "High", "A02:2025 Security Misconfiguration", "CWE-250", ("docker", "*")),
    Rule("OPS-CI-UNSAFE-WORKFLOW", None, "GitHub Actions memakai pull_request_target berbahaya atau action tanpa pin", "ops", "High", "High", "A03:2025 Software Supply Chain Failures", "CWE-829", ("ci_cd", "*")),
    Rule("GIT-NO-GITIGNORE", None, "Tidak ditemukan file .gitignore di root proyek", "ops", "Medium", "High", "A02:2025 Security Misconfiguration", "CWE-200", ("*",)),
    Rule("ENV-NO-EXAMPLE", None, "Tidak ada file .env.example sebagai panduan setup", "ops", "Low", "High", "A02:2025 Security Misconfiguration", "CWE-1188", ("*",)),
    # Dart / Flutter core starter rules (prioritized per user!)
    Rule("DART-INSECURE-STORAGE", 17, "Token/secret disimpan di SharedPreferences alih-alih FlutterSecureStorage", "security", "High", "High", "A04:2025 Cryptographic Failures", "CWE-312", ("dart", "flutter")),
    Rule("DART-CLEARTEXT-HTTP", 17, "Pemanggilan API menggunakan HTTP cleartext (bukan HTTPS)", "security", "Medium", "Medium", "A04:2025 Cryptographic Failures", "CWE-319", ("dart", "flutter")),
])
