"""Auth, IDOR, Admin Role, Password Hashing, Session/JWT, Reset Password, Payment Webhooks, and Dart/Flutter Security Pack (Checks #11–#13, #16–#18)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ...parsers.code_blocks import extract_php_methods
from ..common import extract_snippet, is_test_or_docs_path, iter_repo_files, make_finding, read_text_safe

FILLABLE_ROLE_RE = re.compile(
    r"(?:\$fillable\s*=\s*\[|#\[Fillable\s*\(\s*\[)([^\]]*)(?:\]\s*\)|])",
    re.DOTALL,
)
PRIVILEGED_COLS_RE = re.compile(r"['\"](role|is_admin|is_superadmin|admin|permissions|role_id|balance|saldo|is_verified|email_verified_at)['\"]")
WEAK_HASH_RE = re.compile(r"(?i)\b(?:md5|sha1)\s*\([^)]*(?:password|pass|pwd)\b")
SESSION_INSECURE_PHP_RE = re.compile(r"['\"](http_only|secure)['\"]\s*=>\s*false\b")
CSRF_WILDCARD_RE = re.compile(r"\$except\s*=\s*\[\s*['\"]\*['\"]\s*\]")
JWT_LOCALSTORAGE_RE = re.compile(r"localStorage\.setItem\s*\(\s*['\"][^'\"]*(?:token|jwt|auth|access_token)[^'\"]*['\"]", re.IGNORECASE)
JWT_NO_EXP_RE = re.compile(r"jwt\.sign\s*\([^)]+\)")
WEAK_RAND_TOKEN_RE = re.compile(r"(?i)(?:token|otp|reset|code|pin)\s*=\s*(?:rand|mt_rand|Math\.random)\s*\(")
PHP_IDOR_MUTATION_RE = re.compile(r"::find(?:OrFail)?\s*\(\s*\$(?:id|request->[a-zA-Z_]+)\s*\)\s*->\s*(?:update|delete|forceDelete)\s*\(")
WEBHOOK_SIG_HINTS = ("hash_equals", "signature_key", "x-callback-token", "constructevent", "hmac", "sha512", "sha256", "verify")

# Dart / Flutter starter security patterns (STRICTLY gated to dart/flutter stacks!)
DART_SHARED_PREFS_SECRET_RE = re.compile(
    r"prefs\.setString\s*\(\s*['\"][^'\"]*(?:token|jwt|password|secret|api_?key|refresh)[^'\"]*['\"]",
    re.IGNORECASE,
)
DART_CLEARTEXT_HTTP_RE = re.compile(r"""['"]http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2)[a-zA-Z0-9.-]+""")


def scan_auth_and_access(repo_root: Path, active_stacks: set[str]) -> list[dict[str, Any]]:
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
        ext = fpath.suffix.lower()
        if is_test_or_docs_path(rel):
            continue
        if ext not in {".php", ".js", ".jsx", ".ts", ".tsx", ".py", ".dart"}:
            continue

        txt = read_text_safe(fpath)
        if not txt:
            continue
        lines = txt.splitlines()

        # --- PHP / LARAVEL CHECKS (strictly gated!) ---
        if ext == ".php" and (active_stacks & {"php", "laravel"}):
            # Check #13: Privileged columns inside $fillable / #[Fillable] on User/Account model
            if "models/" in lower or "extends authenticatable" in txt.lower() or "extends model" in txt.lower():
                m_fill = FILLABLE_ROLE_RE.search(txt)
                if m_fill:
                    m_priv = PRIVILEGED_COLS_RE.search(m_fill.group(1))
                    if m_priv and not _cap("SEC-ROLE-IN-FILLABLE", 2):
                        ln = txt.count("\n", 0, m_fill.start()) + 1
                        findings.append(
                            make_finding(
                                rule_id="SEC-ROLE-IN-FILLABLE",
                                domain="security",
                                severity="Critical",
                                priority="P0",
                                confidence="High",
                                check_no=13,
                                owasp="A01:2025 Broken Access Control",
                                cwe="CWE-269",
                                title=f"Kolom hak akses '{m_priv.group(1)}' dimasukkan ke $fillable (rawan Privilege Escalation)",
                                file=rel,
                                line=ln,
                                snippet=extract_snippet(lines, ln),
                                why_it_matters=(
                                    f"Memasukkan `{m_priv.group(1)}` ke `$fillable` membuka risiko user biasa menaikkan statusnya sendiri "
                                    "menjadi admin atau memanipulasi saldo jika ada endpoint yang mengisi model dari input request."
                                ),
                                why_technical=f"Privileged attribute '{m_priv.group(1)}' exposed in mass-assignment allowlist (CWE-269).",
                                fix_recommendation=f"Keluarkan `{m_priv.group(1)}` dari `$fillable` dan ubah hanya secara eksplisit (`$user->role = ...; $user->save();`) di aksi khusus admin.",
                            )
                        )

            # Check #17: Auth::login() without session()->regenerate() inside same PHP method
            for meth in extract_php_methods(txt):
                body = meth["body"]
                if ("Auth::login(" in body or "Auth::attempt(" in body or "auth()->login(" in body) and "regenerate(" not in body:
                    if not _cap("SEC-SESSION-NO-REGENERATE", 2):
                        findings.append(
                            make_finding(
                                rule_id="SEC-SESSION-NO-REGENERATE",
                                domain="security",
                                severity="High",
                                priority="P1",
                                confidence="High",
                                check_no=17,
                                owasp="A07:2025 Authentication Failures",
                                cwe="CWE-384",
                                title=f"Method {meth['name']}() melakukan Auth::login() tanpa session()->regenerate()",
                                file=rel,
                                line=meth["start_line"],
                                snippet=extract_snippet(lines, meth["start_line"], radius=3),
                                why_it_matters=(
                                    "Tanpa `session()->regenerate()` setelah login/registrasi, aplikasi rentan terhadap serangan "
                                    "Session Fixation (penyerang bisa menanamkan session ID lama lalu mengambil alih akun saat korban login)."
                                ),
                                why_technical="Authentication state transition without session ID regeneration (CWE-384).",
                                fix_recommendation="Tambahkan `request()->session()->regenerate();` tepat setelah `Auth::login()` / `Auth::attempt()` berhasil.",
                                fix_code="Auth::login($user);\nrequest()->session()->regenerate();",
                            )
                        )

                # Check #12: IDOR candidate in method mutating record by ID without owner/policy check
                m_idor = PHP_IDOR_MUTATION_RE.search(body)
                if m_idor and not any(chk in body for chk in ("authorize(", "user_id", "Auth::id()", "auth()->id()", "Gate::", "isAdmin", "abort_unless", "abort_if")):
                    ln = meth["start_line"] + body.count("\n", 0, m_idor.start())
                    if not _cap("SEC-IDOR-CANDIDATE", 3):
                        findings.append(
                            make_finding(
                                rule_id="SEC-IDOR-CANDIDATE",
                                domain="security",
                                severity="High",
                                priority="P1",
                                confidence="Medium",
                                check_no=12,
                                owasp="A01:2025 Broken Access Control",
                                cwe="CWE-639",
                                title=f"Kandidat IDOR di {meth['name']}(): ubah/hapus data by ID tanpa cek pemilik",
                                file=rel,
                                line=ln,
                                snippet=extract_snippet(lines, ln),
                                why_it_matters=(
                                    "Mengambil data langsung dengan `find($id)` lalu meng-update/menghapus tanpa memeriksa apakah "
                                    "data itu milik user yang login (atau admin) memungkinkan user A menghapus data milik user B!"
                                ),
                                why_technical="Direct object reference mutation without ownership or Policy guard (CWE-639).",
                                fix_recommendation="Gunakan Policy (`$this->authorize('update', $item)`) atau filter `->where('user_id', auth()->id())->findOrFail($id)`.",
                                fix_code="$item = Order::where('user_id', auth()->id())->findOrFail($id);",
                            )
                        )

            # Check #17: Insecure session config or CSRF wildcard
            if lower.endswith("config/session.php"):
                for m in SESSION_INSECURE_PHP_RE.finditer(txt):
                    if m.group(1) == "http_only":
                        ln = txt.count("\n", 0, m.start()) + 1
                        findings.append(
                            make_finding(
                                rule_id="SEC-SESSION-COOKIE-INSECURE",
                                domain="security",
                                severity="High",
                                priority="P1",
                                confidence="High",
                                check_no=17,
                                owasp="A07:2025 Authentication Failures",
                                cwe="CWE-1004",
                                title="Cookie session http_only diset false di config/session.php",
                                file=rel,
                                line=ln,
                                snippet=extract_snippet(lines, ln),
                                why_it_matters="Tanpa HttpOnly, cookie sesi bisa langsung dicuri lewat JavaScript (`document.cookie`) bila ada celah XSS.",
                                fix_recommendation="Set `'http_only' => true` dan `'same_site' => 'lax'` di config/session.php.",
                                fix_code="'http_only' => true,",
                            )
                        )
                        break

            if CSRF_WILDCARD_RE.search(txt) and not _cap("SEC-SESSION-COOKIE-INSECURE", 2):
                ln = next((i + 1 for i, l in enumerate(lines) if "$except" in l), 1)
                findings.append(
                    make_finding(
                        rule_id="SEC-SESSION-COOKIE-INSECURE",
                        domain="security",
                        severity="Critical",
                        priority="P0",
                        confidence="High",
                        check_no=17,
                        owasp="A01:2025 Broken Access Control",
                        cwe="CWE-352",
                        title="Proteksi CSRF dimatikan total untuk semua route ($except = ['*'])!",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Mematikan CSRF secara global membuat website jahat lain bisa memaksa browser user yang sedang login melakukan aksi berbahaya.",
                        fix_recommendation="Hapus `'*'` dan kecualikan hanya endpoint webhook pembayaran yang sudah diverifikasi dengan signature.",
                    )
                )

        # --- UNIVERSAL AUTH / CRYPTO / WEBHOOK CHECKS ---
        # Check #16: Weak password hashing (md5 / sha1)
        m_hash = WEAK_HASH_RE.search(txt)
        if m_hash and not _cap("SEC-WEAK-PASSWORD-HASH", 2):
            ln = txt.count("\n", 0, m_hash.start()) + 1
            findings.append(
                make_finding(
                    rule_id="SEC-WEAK-PASSWORD-HASH",
                    domain="security",
                    severity="Critical",
                    priority="P0",
                    confidence="High",
                    check_no=16,
                    owasp="A04:2025 Cryptographic Failures",
                    cwe="CWE-916",
                    title="Password di-hash memakai algoritma lemah (MD5 / SHA1)",
                    file=rel,
                    line=ln,
                    snippet=extract_snippet(lines, ln),
                    why_it_matters=(
                        "MD5 dan SHA1 sudah sangat usang dan bisa dipecahkan GPU dalam hitungan detik jika database bocor."
                    ),
                    why_technical="Weak fast hash algorithm used for password storage (CWE-916).",
                    fix_recommendation="Gunakan bcrypt / Argon2id (`Hash::make()` di Laravel, `bcrypt`/`argon2` di Node/Python).",
                )
            )

        # Check #18: Non-cryptographic rand() for token/OTP/reset code
        m_rand = WEAK_RAND_TOKEN_RE.search(txt)
        if m_rand and not _cap("SEC-RESET-PASSWORD-WEAK", 2):
            ln = txt.count("\n", 0, m_rand.start()) + 1
            findings.append(
                make_finding(
                    rule_id="SEC-RESET-PASSWORD-WEAK",
                    domain="security",
                    severity="High",
                    priority="P1",
                    confidence="High",
                    check_no=18,
                    owasp="A07:2025 Authentication Failures",
                    cwe="CWE-330",
                    title="Token / OTP / kode reset dibuat dengan generator acak tidak aman (rand / Math.random)",
                    file=rel,
                    line=ln,
                    snippet=extract_snippet(lines, ln),
                    why_it_matters="Angka dari `rand()` / `Math.random()` dapat diprediksi secara matematis sehingga kode OTP/reset password bisa ditebak.",
                    fix_recommendation="Gunakan CSPRNG: `random_int()` / `Str::random(64)` (PHP), `crypto.randomBytes()` (Node), atau `secrets.token_urlsafe()` (Python).",
                )
            )

        # Check #17: JWT stored in localStorage or signed without expiresIn (JS/TS only!)
        if ext in {".js", ".jsx", ".ts", ".tsx"} and (active_stacks & {"javascript", "typescript", "nodejs"}):
            m_ls = JWT_LOCALSTORAGE_RE.search(txt)
            if m_ls and not _cap("SEC-JWT-INSECURE", 2):
                ln = txt.count("\n", 0, m_ls.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="SEC-JWT-INSECURE",
                        domain="security",
                        severity="Medium",
                        priority="P2",
                        confidence="Medium",
                        check_no=17,
                        owasp="A07:2025 Authentication Failures",
                        cwe="CWE-922",
                        title="Token autentikasi disimpan di localStorage (rawan dicuri jika ada XSS)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Semua skrip JS di halaman (termasuk script pihak ketiga jika ada XSS) bebas membaca `localStorage` dan mencuri token login.",
                        fix_recommendation="Simpan session/refresh token di cookie `HttpOnly`, `Secure`, `SameSite=Lax` dari backend.",
                    )
                )
            for m_jwt in JWT_NO_EXP_RE.finditer(txt):
                call = m_jwt.group(0)
                if "expiresIn" not in call and "exp" not in call and not _cap("SEC-JWT-INSECURE", 2):
                    ln = txt.count("\n", 0, m_jwt.start()) + 1
                    findings.append(
                        make_finding(
                            rule_id="SEC-JWT-INSECURE",
                            domain="security",
                            severity="High",
                            priority="P1",
                            confidence="Medium",
                            check_no=17,
                            owasp="A07:2025 Authentication Failures",
                            cwe="CWE-613",
                            title="JWT dibuat dengan jwt.sign() tanpa batas kadaluarsa (expiresIn)",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters="Token JWT tanpa `expiresIn` berlaku SELAMANYA — jika dicuri sekali, penyerang punya akses permanen.",
                            fix_recommendation="Tambahkan `{ expiresIn: '15m' }` (atau `'1h'`) pada opsi `jwt.sign()`.",
                            fix_code="jwt.sign(payload, process.env.JWT_SECRET!, { expiresIn: '1h' });",
                        )
                    )
                    break

        # Payment Webhook missing signature verification
        if any(w in lower for w in ("webhook", "callback", "midtrans", "xendit", "tripay")) and any(
            pay in txt.lower() for pay in ("midtrans", "xendit", "stripe", "tripay", "transaction_status", "settlement")
        ):
            low_txt = txt.lower()
            if not any(h in low_txt for h in WEBHOOK_SIG_HINTS) and not _cap("SEC-WEBHOOK-NO-SIGNATURE", 2):
                findings.append(
                    make_finding(
                        rule_id="SEC-WEBHOOK-NO-SIGNATURE",
                        domain="security",
                        severity="Critical",
                        priority="P0",
                        confidence="High",
                        owasp="A08:2025 Software or Data Integrity Failures",
                        cwe="CWE-345",
                        title="Handler webhook pembayaran tidak terlihat memverifikasi signature kriptografis",
                        file=rel,
                        line=1,
                        snippet=extract_snippet(lines, 1, radius=4),
                        why_it_matters=(
                            "Tanpa verifikasi signature Midtrans/Xendit/Stripe (dengan `hash_equals`), siapa pun bisa mengirim "
                            "POST palsu bertuliskan `status: paid` lewat Postman agar pesanan langsung dianggap LUNAS gratis!"
                        ),
                        why_technical="Payment webhook handler lacks cryptographic signature verification (CWE-345).",
                        fix_recommendation="Hitung ulang signature key memakai server key di backend lalu bandingkan menggunakan `hash_equals()` sebelum mengubah status order.",
                    )
                )

        # --- DART / FLUTTER SECURITY CHECKS (STRICTLY gated to dart/flutter!) ---
        if ext == ".dart" and (active_stacks & {"dart", "flutter"}):
            m_sp = DART_SHARED_PREFS_SECRET_RE.search(txt)
            if m_sp and not _cap("DART-INSECURE-STORAGE", 2):
                ln = txt.count("\n", 0, m_sp.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="DART-INSECURE-STORAGE",
                        domain="security",
                        severity="High",
                        priority="P1",
                        confidence="High",
                        check_no=17,
                        owasp="A04:2025 Cryptographic Failures",
                        cwe="CWE-312",
                        title="Token/secret Flutter disimpan di SharedPreferences (plaintext tidak terenkripsi)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=(
                            "`SharedPreferences` menyimpan data sebagai file XML/plist biasa tanpa enkripsi. Di perangkat yang di-root "
                            "atau lewat backup, token login user bisa langsung dibaca."
                        ),
                        fix_recommendation="Gunakan paket `flutter_secure_storage` (Keychain iOS / Keystore Android) untuk menyimpan token & kredensial.",
                        fix_code="final storage = FlutterSecureStorage();\nawait storage.write(key: 'auth_token', value: token);",
                    )
                )

            m_http = DART_CLEARTEXT_HTTP_RE.search(txt)
            if m_http and not _cap("DART-CLEARTEXT-HTTP", 2):
                ln = txt.count("\n", 0, m_http.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="DART-CLEARTEXT-HTTP",
                        domain="security",
                        severity="Medium",
                        priority="P2",
                        confidence="Medium",
                        check_no=17,
                        owasp="A04:2025 Cryptographic Failures",
                        cwe="CWE-319",
                        title="Endpoint API Flutter/Dart memakai HTTP cleartext (tanpa HTTPS)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Koneksi HTTP tanpa enkripsi TLS mudah disadap di Wi-Fi publik (MITM) dan ditolak oleh App Store/Play Store secara default.",
                        fix_recommendation="Ubah semua endpoint produksi menjadi `https://`.",
                    )
                )

    return findings
