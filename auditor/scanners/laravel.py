"""Deep deterministic scanner v2 for Laravel / PHP codebases (with balanced parsers & FP guards)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..parsers.code_blocks import extract_call_args, parse_laravel_routes, surrounding_lines
from .common import extract_snippet, is_test_or_docs_path, iter_repo_files, make_finding, read_text_safe

BLADE_UNESCAPED_RE = re.compile(r"\{!!\s*(.+?)\s*!!\}")
RAW_SQL_CALL_RE = re.compile(r"\b(DB::raw|whereRaw|orWhereRaw|orderByRaw|havingRaw|selectRaw|DB::statement|DB::unprepared)\s*\(")
GUARDED_EMPTY_RE = re.compile(r"\$guarded\s*=\s*\[\s*\]|Model::unguard\s*\(")
CLOSURE_ROUTE_RE = re.compile(r"Route::(?:get|post|put|patch|delete|any|match)\s*\([^;]*function\s*\(")
MODEL_ALL_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]+)::all\s*\(\s*\)")

SAFE_BLADE_EXPR_RE = re.compile(
    r"(csrf_field\(\)|method_field\(\)|->links\(|Vite::|@vite|json_encode\s*\(|Js::from\s*\(|Illuminate\\Support\\Js::from)"
)
SAFE_SQL_INTERP_RE = re.compile(
    r"(array_fill\s*\(\s*0\s*,|implode\s*\(\s*['\"],\s*['\"]\s*,\s*array_fill|match\s*\(|DRIVER|placeholders?)"
)


def _is_raw_sql_safe(args_str: str, ctx_lines: str) -> tuple[bool, bool]:
    """
    Returns (is_vulnerable, is_low_confidence_candidate).
    Avoids false positives like Basoku's selectRaw("{$monthExpr} ...", $bindings) where $monthExpr comes from match($driver).
    """
    # Check if there is any PHP variable or request() inside the first SQL argument
    if not re.search(r"(\$[a-zA-Z_][a-zA-Z0-9_]*|->input\(|request\()", args_str):
        return False, False

    # Look at the first argument (before top-level comma)
    first_arg = args_str.split(",")[0]
    if not re.search(r"(\$[a-zA-Z_][a-zA-Z0-9_]*|->input\(|request\()", first_arg):
        # Variable is ONLY in the bindings array (2nd arg) — completely safe parameterized query!
        return False, False

    # If the interpolated variable is a static expression built via match($driver) or array_fill('?')
    vars_in_sql = re.findall(r"\$([a-zA-Z_][a-zA-Z0-9_]*)", first_arg)
    if vars_in_sql and all(
        re.search(rf"\${re.escape(v)}\s*=\s*(?:match\s*\(|implode\s*\(\s*['\"],|['\"][^'\"]*\?)", ctx_lines)
        for v in vars_in_sql
    ):
        return True, True  # Low-confidence candidate only (0 penalty!)

    if SAFE_SQL_INTERP_RE.search(first_arg) or SAFE_SQL_INTERP_RE.search(ctx_lines):
        return True, True

    return True, False


def scan_laravel(repo_root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        if not lower.endswith(".php") or is_test_or_docs_path(rel):
            continue
        text = read_text_safe(fpath)
        if not text:
            continue
        lines = text.splitlines()

        # 1. Blade XSS {!! ... !!} with smart FP guards (e(), json_encode, Js::from)
        if lower.endswith(".blade.php"):
            blade_hits = 0
            for m in BLADE_UNESCAPED_RE.finditer(text):
                expr = m.group(1).strip()
                if any(safe in expr for safe in ("csrf_field()", "method_field()", "->links(", "Vite::", "@vite")):
                    continue
                if blade_hits >= 4:
                    break
                line_no = text.count("\n", 0, m.start()) + 1
                ctx = surrounding_lines(lines, line_no, before=28, after=1)

                # FP Guard: json_encode / Js::from or e() sanitizer right above -> Low confidence candidate (0 score distortion)
                is_json_or_escaped = bool(
                    SAFE_BLADE_EXPR_RE.search(expr)
                    or re.search(r"\be\s*\(", expr)
                    or re.search(r"\b(?:e|htmlspecialchars|strip_tags|Purifier::clean)\s*\(", ctx)
                )
                blade_hits += 1
                findings.append(
                    make_finding(
                        rule_id="LARAVEL-BLADE-XSS",
                        domain="security",
                        severity="Low" if is_json_or_escaped else "High",
                        priority="P3" if is_json_or_escaped else "P0",
                        confidence="Low" if is_json_or_escaped else "High",
                        check_no=10,
                        owasp="A05:2025 Injection",
                        cwe="CWE-79",
                        title=(
                            "Penggunaan Blade {!! ... !!} (tampak sudah di-encode/escape — perlu verifikasi)"
                            if is_json_or_escaped
                            else "Penggunaan Blade {!! ... !!} tanpa escaping (rawan XSS)"
                        ),
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Tanda {!! ... !!} mencetak teks apa adanya sebagai HTML tanpa penyaringan. "
                            "Kalau isinya berasal dari input user (komentar, nama produk, profil), peretas bisa "
                            "menyelipkan <script> untuk mencuri cookie sesi admin yang membuka halaman ini (Cross-Site Scripting)."
                        ),
                        why_technical="Unescaped Blade echo directive {!! ... !!} bypasses htmlspecialchars (CWE-79).",
                        fix_recommendation=(
                            "Gunakan kurung kurawal ganda {{ ... }} agar Laravel otomatis mengamankan HTML. "
                            "Untuk data JS gunakan {{ Js::from($data) }}, dan untuk rich-text bersihkan dengan HTMLPurifier."
                        ),
                        fix_code=f"{{{{ {expr} }}}}",
                        anti_regression="Pastikan jika elemen ini memang merender markup aman, sanitasi dilakukan di server sebelum disimpan/ditampilkan.",
                    )
                )

            # Query inside Blade loop hint
            if "@foreach" in text and re.search(r"::(where|find|all|first)\s*\(", text):
                m_q = re.search(r"::(where|find|all|first)\s*\(", text)
                if m_q:
                    line_no = text.count("\n", 0, m_q.start()) + 1
                    findings.append(
                        make_finding(
                            rule_id="LARAVEL-BLADE-QUERY",
                            domain="database",
                            severity="Medium",
                            priority="P2",
                            confidence="High",
                            owasp="A06:2025 Insecure Design",
                            cwe="CWE-1049",
                            title="Query Eloquent dipanggil langsung di dalam view Blade",
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(lines, line_no),
                            why_it_matters=(
                                "Menjalankan query database di dalam file Blade — apalagi di dalam @foreach — "
                                "sering menyebabkan masalah N+1 query (ratusan query dalam 1 halaman) dan membuat halaman lemot."
                            ),
                            why_technical="Database query executed inside Blade view template (potential N+1 / MVC violation).",
                            fix_recommendation="Pindahkan pengambilan data ke Controller menggunakan Eager Loading ->with([...]) lalu kirim ke view.",
                        )
                    )

            # 6. Livewire wire:poll without .visible modifier
            m_poll = re.search(r"wire:poll(?:\.[0-9]+[sm]?)?(?!\.visible)\b", text)
            if m_poll and ".visible" not in m_poll.group(0):
                after_tok = text[m_poll.start() : m_poll.end() + 12]
                if ".visible" not in after_tok:
                    line_no = text.count("\n", 0, m_poll.start()) + 1
                    findings.append(
                        make_finding(
                            rule_id="PERF-WIRE-POLL-NO-VISIBLE",
                            domain="frontend",
                            severity="Medium",
                            priority="P2",
                            confidence="High",
                            title=f"Livewire {m_poll.group(0)} aktif tanpa modifier .visible",
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(lines, line_no),
                            why_it_matters=(
                                "Tanpa .visible, Livewire tetap menembak request AJAX ke server setiap beberapa detik "
                                "walaupun tab browser user sedang tidak dilihat / di background, memboroskan CPU & kuota server."
                            ),
                            fix_recommendation="Tambahkan modifier .visible agar polling berhenti otomatis saat tab tidak aktif.",
                            fix_code=f"{m_poll.group(0)}.visible",
                        )
                    )

            # 7. <video autoplay> without desktop lazy guard
            m_vid = re.search(r"<video\b[^>]*\bautoplay\b[^>]*>", text, re.IGNORECASE)
            if m_vid and "data-desktop-src" not in m_vid.group(0) and 'preload="none"' not in m_vid.group(0):
                line_no = text.count("\n", 0, m_vid.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="PERF-VIDEO-AUTOPLAY-MOBILE",
                        domain="frontend",
                        severity="Medium",
                        priority="P2",
                        confidence="High",
                        title="Tag <video autoplay> di-load langsung tanpa guard mobile/lazy-load",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Video autoplay langsung mengunduh file besar di HP user, memperlambat Largest Contentful Paint (LCP) "
                            "dan menghabiskan kuota seluler."
                        ),
                        fix_recommendation="Gunakan poster statis + preload=\"none\" atau muat src video hanya di layar desktop (data-desktop-src).",
                        fix_code='<video muted loop playsinline preload="none" poster="/images/hero-poster.webp" data-desktop-src="/videos/hero.mp4"></video>',
                    )
                )

            # 8. navigator.clipboard.writeText without non-HTTPS fallback
            m_clip = re.search(r"navigator\.clipboard\.writeText\s*\(", text)
            if m_clip and "execCommand" not in text and "isSecureContext" not in text:
                line_no = text.count("\n", 0, m_clip.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="UX-CLIPBOARD-NO-FALLBACK",
                        domain="frontend",
                        severity="Low",
                        priority="P3",
                        confidence="High",
                        title="navigator.clipboard.writeText() tanpa fallback non-HTTPS / browser lama",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "API navigator.clipboard hanya bekerja di HTTPS atau localhost. Di environment HTTP LAN/staging, "
                            "tombol Salin akan gagal diam-diam jika tidak ada try/catch + fallback."
                        ),
                        fix_recommendation="Bungkus dengan pengecekan window.isSecureContext dan fallback textarea + document.execCommand('copy').",
                        fix_code="if (navigator.clipboard && window.isSecureContext) {\n  await navigator.clipboard.writeText(text);\n} else { /* fallback textarea copy */ }",
                    )
                )

            # 9. External font CDN remaining alongside self-hosted fonts
            m_font_cdn = re.search(r"https?://fonts\.(?:bunny\.net|googleapis\.com)/[^\s\"'<>]+", text, re.IGNORECASE)
            if m_font_cdn and (repo_root / "public" / "fonts").exists():
                line_no = text.count("\n", 0, m_font_cdn.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="PERF-EXTERNAL-FONT-CDN",
                        domain="frontend",
                        severity="Low",
                        priority="P3",
                        confidence="High",
                        title="Masih ada link Font CDN eksternal padahal proyek sudah punya folder public/fonts",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters="Memuat font dari CDN eksternal menambah DNS lookup & potensi FOUT jika font lokal sebenarnya sudah tersedia.",
                        fix_recommendation="Hapus link CDN eksternal yang tidak terpakai dan konsisten gunakan font self-hosted.",
                        fix_code="<!-- Gunakan @font-face lokal dari /fonts/ -->",
                    )
                )
            continue

        # 2. Raw SQL with balanced argument parser + FP guard
        raw_hits = 0
        for m in RAW_SQL_CALL_RE.finditer(text):
            if raw_hits >= 3:
                break
            open_paren = m.end() - 1
            args_str, _ = extract_call_args(text, open_paren)
            line_no = text.count("\n", 0, m.start()) + 1
            ctx = surrounding_lines(lines, line_no, before=12, after=2)
            is_vuln, is_low_conf = _is_raw_sql_safe(args_str, ctx)
            if not is_vuln:
                continue
            raw_hits += 1
            findings.append(
                make_finding(
                    rule_id="LARAVEL-RAW-SQL",
                    domain="security",
                    severity="Low" if is_low_conf else "Critical",
                    priority="P3" if is_low_conf else "P0",
                    confidence="Low" if is_low_conf else "High",
                    check_no=9,
                    owasp="A05:2025 Injection",
                    cwe="CWE-89",
                    title=(
                        f"Raw SQL {m.group(1)}() memakai variabel lokal (tampak dari match/placeholder — perlu verifikasi)"
                        if is_low_conf
                        else f"Raw SQL ({m.group(1)}) dengan variabel langsung (rawan SQL Injection)"
                    ),
                    file=rel,
                    line=line_no,
                    snippet=extract_snippet(lines, line_no),
                    why_it_matters=(
                        "Memasukkan variabel PHP ($var) langsung ke dalam DB::raw() atau whereRaw() melewati proteksi "
                        "Eloquent dan membuka celah SQL Injection — peretas bisa membocorkan atau menghapus seluruh database."
                    ),
                    why_technical=f"Variable interpolated into {m.group(1)}() SQL fragment (CWE-89).",
                    fix_recommendation="Gunakan placeholder tanda tanya (?) dan kirim variabel sebagai array binding di argumen kedua.",
                    fix_code="// Aman:\nModel::whereRaw('status = ? AND total > ?', [$status, $minTotal])->get();",
                )
            )

        # 3. Mass Assignment ($guarded = [])
        if "models/" in lower or "extends model" in text.lower():
            m_g = GUARDED_EMPTY_RE.search(text)
            if m_g:
                line_no = text.count("\n", 0, m_g.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LARAVEL-MASS-ASSIGNMENT",
                        domain="security",
                        severity="Medium",
                        priority="P1",
                        confidence="High",
                        check_no=13,
                        owasp="A01:2025 Broken Access Control",
                        cwe="CWE-915",
                        title="Model memakai $guarded = [] (semua kolom bebas diisi mass-assignment)",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Jika controller memakai $request->all() ke model dengan $guarded = [], user iseng bisa "
                            "menambahkan field tersembunyi seperti role=admin atau is_paid=1 lewat Inspect Element."
                        ),
                        why_technical="Eloquent mass-assignment guard completely disabled via $guarded = [] (CWE-915).",
                        fix_recommendation=(
                            "Gunakan daftar eksplisit $fillable = [...] berisi kolom yang boleh diisi user, "
                            "dan di Controller selalu pakai $request->validated() bukan $request->all()."
                        ),
                        fix_code="protected $fillable = ['name', 'price', 'description'];",
                    )
                )

        # 4. Route checks using structural Route Group parser!
        if ("routes/" in lower) and (lower.endswith("routes/web.php") or lower.endswith("routes/api.php")):
            closure_hits = 0
            for m in CLOSURE_ROUTE_RE.finditer(text):
                if closure_hits >= 3:
                    break
                closure_hits += 1
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LARAVEL-CLOSURE-ROUTE",
                        domain="ops",
                        severity="Medium",
                        priority="P2",
                        confidence="High",
                        owasp="A02:2025 Security Misconfiguration",
                        cwe="CWE-1188",
                        title="Closure route ditemukan (membuat 'php artisan route:cache' gagal di produksi)",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Di server produksi, Laravel menyarankan menjalankan 'php artisan route:cache' agar routing cepat. "
                            "Adanya fungsi anonim (Closure) di file routes akan membuat perintah cache ini error dan gagal deploy."
                        ),
                        why_technical="Anonymous closure registered in Laravel route file blocks route serialization.",
                        fix_recommendation="Pindahkan logika Closure ke method di dalam Controller lalu daftarkan dengan [NamaController::class, 'method'].",
                        fix_code="Route::get('/dashboard', [DashboardController::class, 'index']);",
                        verify_cmd="php artisan route:cache && php artisan route:clear",
                    )
                )

            # Accurate per-route group middleware analysis (replaces broken file-level heuristic!)
            unprotected_hits = 0
            for r in parse_laravel_routes(text):
                if r["verb"] not in {"post", "put", "patch", "delete"}:
                    continue
                if r["has_auth"]:
                    continue
                uri = r["uri"].lower()
                if any(pub in uri for pub in ("login", "register", "logout", "password", "webhook", "callback", "contact", "forgot", "verify", "checkout")):
                    continue
                if unprotected_hits >= 3:
                    break
                unprotected_hits += 1
                findings.append(
                    make_finding(
                        rule_id="LARAVEL-UNPROTECTED-ROUTE",
                        domain="security",
                        severity="High",
                        priority="P0",
                        confidence="High",
                        check_no=11,
                        owasp="A01:2025 Broken Access Control",
                        cwe="CWE-306",
                        title=f"Route mutasi {r['verb'].upper()} '{r['uri']}' tidak berada di dalam middleware auth",
                        file=rel,
                        line=r["line"],
                        snippet=extract_snippet(lines, r["line"]),
                        why_it_matters=(
                            "Route POST/PUT/DELETE mengubah atau menghapus data di database. Karena route ini berada "
                            "di luar grup middleware auth, orang yang belum login bisa mengirim request langsung lewat Postman/cURL."
                        ),
                        why_technical=f"State-changing route {r['verb'].upper()} {r['uri']} lacks enclosing auth middleware (CWE-306).",
                        fix_recommendation="Bungkus route sensitif dengan Route::middleware(['auth'])->group(...) atau pasang middleware pada route.",
                        fix_code="Route::middleware(['auth'])->group(function () {\n    // taruh route POST/PUT/DELETE di sini\n});",
                    )
                )

        # 5. Controller / Livewire / Service Model::all() without pagination
        if any(seg in lower for seg in ("controller", "livewire", "service")):
            m_all = MODEL_ALL_RE.search(text)
            if m_all:
                line_no = text.count("\n", 0, m_all.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LARAVEL-UNBOUNDED-ALL",
                        domain="database",
                        severity="Low",
                        priority="P2",
                        confidence="High",
                        owasp="A06:2025 Insecure Design",
                        cwe="CWE-770",
                        title=f"Pemanggilan {m_all.group(1)}::all() memuat seluruh isi tabel sekaligus",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Saat data masih 10 baris memang terasa cepat. Tapi begitu tabel tumbuh jadi ribuan baris, "
                            "::all() akan menyedot RAM PHP dan membuat halaman sangat lambat atau Out-Of-Memory."
                        ),
                        why_technical="Unbounded SELECT * query without LIMIT/pagination (CWE-770).",
                        fix_recommendation="Gunakan ->paginate(15) untuk halaman daftar, atau pilih kolom seperlunya dengan ->select(...).",
                        fix_code=f"$items = {m_all.group(1)}::latest()->paginate(15);",
                    )
                )

        # 10. Route::redirect() (accepts all verbs + 302)
        if lower.startswith("routes/"):
            m_redir = re.search(r"\bRoute::redirect\s*\(", text)
            if m_redir:
                line_no = text.count("\n", 0, m_redir.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LARAVEL-ROUTE-REDIRECT-302",
                        domain="logic",
                        severity="Low",
                        priority="P3",
                        confidence="High",
                        title="Penggunaan Route::redirect() memakai status 302 & menerima semua HTTP method",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters="Route::redirect() default-nya mengembalikan 302 (temporary). Untuk redirect URL permanen, Route::permanentRedirect() (301) lebih ramah SEO.",
                        fix_recommendation="Gunakan Route::permanentRedirect() jika redirect bersifat permanen, atau Route::get() eksplisit.",
                        fix_code="Route::permanentRedirect('/lama', '/baru');",
                    )
                )

        # 11. Password validation max > 72 bytes (Bcrypt silent truncation)
        if "password" in lower or "auth" in lower or "register" in lower or "user" in lower or "controller" in lower or "livewire" in lower:
            m_pw_max = re.search(r"['\"]password['\"]\s*=>\s*[^;\n]*\bmax:(\d+)\b", text)
            if m_pw_max and int(m_pw_max.group(1)) > 72:
                max_len = int(m_pw_max.group(1))
                line_no = text.count("\n", 0, m_pw_max.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="AUTH-BCRYPT-MAX-72",
                        domain="security",
                        severity="Medium",
                        priority="P2",
                        confidence="High",
                        check_no=16,
                        owasp="A07:2025 Authentication Failures",
                        cwe="CWE-327",
                        title=f"Validasi password mengizinkan max:{max_len} karakter (melebihi batas 72 byte Bcrypt)",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Algoritma Bcrypt secara diam-diam memotong password setelah 72 byte. Mengizinkan max:128/255 "
                            "memberi rasa aman palsu karena karakter ke-73 ke atas tidak pernah di-hash."
                        ),
                        fix_recommendation="Sesuaikan aturan validasi menjadi max:72 (atau gunakan Argon2id di config/hashing.php).",
                        fix_code="'password' => ['required', 'string', 'min:8', 'max:72', 'confirmed'],",
                    )
                )

    # 12. config/app.php locale fallback mismatch with .env.example
    cfg_app = repo_root / "config" / "app.php"
    env_ex = repo_root / ".env.example"
    if cfg_app.exists() and env_ex.exists():
        cfg_txt = read_text_safe(cfg_app) or ""
        env_txt = read_text_safe(env_ex) or ""
        m_cfg_loc = re.search(r"['\"]locale['\"]\s*=>\s*env\(\s*['\"]APP_LOCALE['\"]\s*,\s*['\"]([a-zA-Z_]+)['\"]\s*\)", cfg_txt)
        m_env_loc = re.search(r"^APP_LOCALE=([a-zA-Z_]+)", env_txt, re.MULTILINE)
        if m_cfg_loc and m_env_loc and m_cfg_loc.group(1) != m_env_loc.group(1):
            line_no = cfg_txt.count("\n", 0, m_cfg_loc.start()) + 1
            findings.append(
                make_finding(
                    rule_id="OPS-ENV-LOCALE-MISMATCH",
                    domain="ops",
                    severity="Low",
                    priority="P3",
                    confidence="High",
                    title=f"Fallback locale di config/app.php ('{m_cfg_loc.group(1)}') berbeda dengan .env.example ('{m_env_loc.group(1)}')",
                    file="config/app.php",
                    line=line_no,
                    snippet=extract_snippet(cfg_txt.splitlines(), line_no),
                    why_it_matters="Jika environment production lupa mengisi APP_LOCALE, aplikasi akan diam-diam jatuh ke bahasa yang salah.",
                    fix_recommendation=f"Samakan fallback locale di config/app.php dengan .env.example ('{m_env_loc.group(1)}').",
                    fix_code=f"'locale' => env('APP_LOCALE', '{m_env_loc.group(1)}'),",
                )
            )

    return findings
