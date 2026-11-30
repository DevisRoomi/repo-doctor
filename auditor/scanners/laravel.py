"""Deep deterministic scanner for Laravel / PHP codebases."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .common import extract_snippet, iter_repo_files, make_finding, read_text_safe

BLADE_UNESCAPED_RE = re.compile(r"\{!!\s*(.+?)\s*!!\}")
RAW_SQL_VAR_RE = re.compile(
    r"\b(?:DB::raw|whereRaw|orWhereRaw|orderByRaw|havingRaw|selectRaw)\s*\([^)]*(?:\$[a-zA-Z_]|->input\(|request\()"
)
GUARDED_EMPTY_RE = re.compile(r"\$guarded\s*=\s*\[\s*\]|Model::unguard\s*\(")
CLOSURE_ROUTE_RE = re.compile(r"Route::(?:get|post|put|patch|delete|any|match)\s*\([^;]*function\s*\(")
MUTATION_ROUTE_RE = re.compile(r"Route::(post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
MODEL_ALL_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]+)::all\s*\(\s*\)")


def scan_laravel(repo_root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        if not lower.endswith(".php"):
            continue
        text = read_text_safe(fpath)
        if not text:
            continue
        lines = text.splitlines()

        # 1. Blade XSS {!! ... !!}
        if lower.endswith(".blade.php"):
            blade_hits = 0
            for m in BLADE_UNESCAPED_RE.finditer(text):
                expr = m.group(1).strip()
                # Skip common safe helpers like csrf_field, method_field, links()
                if any(safe in expr for safe in ("csrf_field()", "method_field(", "->links(", "Vite::", "@vite")):
                    continue
                if blade_hits >= 4:
                    break
                blade_hits += 1
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LARAVEL-BLADE-XSS",
                        domain="security",
                        severity="High",
                        priority="P0",
                        title="Penggunaan Blade {!! ... !!} tanpa escaping (rawan XSS)",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Tanda {!! ... !!} mencetak teks apa adanya sebagai HTML tanpa penyaringan. "
                            "Kalau isinya berasal dari input user (komentar, nama produk, profil), peretas bisa "
                            "menyelipkan <script> untuk mencuri cookie sesi admin yang membuka halaman ini (Cross-Site Scripting)."
                        ),
                        fix_recommendation=(
                            "Gunakan kurung kurawal ganda {{ ... }} agar Laravel otomatis mengamankan HTML. "
                            "Jika memang wajib menampilkan rich-text HTML, bersihkan dulu di backend dengan HTMLPurifier."
                        ),
                        fix_code=f"{{{{ {expr} }}}}",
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
                            title="Query Eloquent dipanggil langsung di dalam view Blade",
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(lines, line_no),
                            why_it_matters=(
                                "Menjalankan query database di dalam file Blade — apalagi di dalam @foreach — "
                                "sering menyebabkan masalah N+1 query (ratusan query dalam 1 halaman) dan membuat halaman lemot."
                            ),
                            fix_recommendation="Pindahkan pengambilan data ke Controller menggunakan Eager Loading ->with([...]) lalu kirim ke view.",
                        )
                    )
            continue

        # 2. Raw SQL with direct PHP variable interpolation
        raw_hits = 0
        for m in RAW_SQL_VAR_RE.finditer(text):
            if raw_hits >= 3:
                break
            raw_hits += 1
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(
                make_finding(
                    rule_id="LARAVEL-RAW-SQL",
                    domain="security",
                    severity="Critical",
                    priority="P0",
                    title="Raw SQL (DB::raw / whereRaw) dengan variabel langsung (rawan SQL Injection)",
                    file=rel,
                    line=line_no,
                    snippet=extract_snippet(lines, line_no),
                    why_it_matters=(
                        "Memasukkan variabel PHP ($var) langsung ke dalam DB::raw() atau whereRaw() melewati proteksi "
                        "Eloquent dan membuka celah SQL Injection — peretas bisa membocorkan atau menghapus seluruh database."
                    ),
                    fix_recommendation="Gunakan placeholder tanda tanya (?) dan kirim variabel sebagai array binding di argumen kedua.",
                    fix_code="// Aman:\nModel::whereRaw('status = ? AND total > ?', [$status, $minTotal])->get();",
                )
            )

        # 3. Mass Assignment ($guarded = [])
        if "app/models/" in lower or "extends model" in text.lower():
            m_g = GUARDED_EMPTY_RE.search(text)
            if m_g:
                line_no = text.count("\n", 0, m_g.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LARAVEL-MASS-ASSIGNMENT",
                        domain="security",
                        severity="Medium",
                        priority="P1",
                        title="Model memakai $guarded = [] (semua kolom bebas diisi mass-assignment)",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Jika controller memakai $request->all() ke model dengan $guarded = [], user iseng bisa "
                            "menambahkan field tersembunyi seperti role=admin atau is_paid=1 lewat Inspect Element."
                        ),
                        fix_recommendation=(
                            "Gunakan daftar eksplisit $fillable = [...] berisi kolom yang boleh diisi user, "
                            "dan di Controller selalu pakai $request->validated() bukan $request->all()."
                        ),
                        fix_code="protected $fillable = ['name', 'price', 'description'];",
                    )
                )

        # 4. Route checks (Closure route breaks route:cache + unauthenticated mutation hint)
        if lower.startswith("routes/") and lower in {"routes/web.php", "routes/api.php"}:
            closure_hits = 0
            for m in CLOSURE_ROUTE_RE.finditer(text):
                if closure_hits >= 3:
                    break
                closure_hits += 1
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LARAVEL-CLOSURE-ROUTE",
                        domain="frontend",
                        severity="Medium",
                        priority="P2",
                        title="Closure route ditemukan (membuat 'php artisan route:cache' gagal di produksi)",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Di server produksi, Laravel menyarankan menjalankan 'php artisan route:cache' agar routing cepat. "
                            "Adanya fungsi anonim (Closure) di file routes akan membuat perintah cache ini error dan gagal deploy."
                        ),
                        fix_recommendation="Pindahkan logika Closure ke method di dalam Controller lalu daftarkan dengan [NamaController::class, 'method'].",
                        fix_code="Route::get('/dashboard', [DashboardController::class, 'index']);",
                    )
                )

            # Check if file has mutation routes without any auth middleware mention nearby
            has_any_auth_group = bool(re.search(r"middleware\s*\([^)]*(auth|sanctum|verified|admin)", text))
            if not has_any_auth_group:
                for m in MUTATION_ROUTE_RE.finditer(text):
                    uri = m.group(2).lower()
                    if any(pub in uri for pub in ("login", "register", "logout", "password", "webhook", "callback", "contact")):
                        continue
                    line_no = text.count("\n", 0, m.start()) + 1
                    findings.append(
                        make_finding(
                            rule_id="LARAVEL-UNPROTECTED-ROUTE",
                            domain="security",
                            severity="High",
                            priority="P0",
                            title=f"Route mutasi {m.group(1).upper()} '{m.group(2)}' tampak tanpa middleware auth",
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(lines, line_no),
                            why_it_matters=(
                                "Route POST/PUT/DELETE mengubah atau menghapus data di database. Jika tidak dibungkus "
                                "middleware autentikasi, orang yang belum login bisa mengirim request langsung lewat Postman/cURL."
                            ),
                            fix_recommendation="Bungkus route sensitif dengan Route::middleware(['auth'])->group(...) atau verifikasi di Controller.",
                            fix_code="Route::middleware(['auth'])->group(function () {\n    // taruh route POST/PUT/DELETE di sini\n});",
                        )
                    )
                    break  # 1 representative alert per route file

        # 5. Controller Model::all() without pagination
        if "controller" in lower:
            m_all = MODEL_ALL_RE.search(text)
            if m_all:
                line_no = text.count("\n", 0, m_all.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LARAVEL-UNBOUNDED-ALL",
                        domain="database",
                        severity="Low",
                        priority="P2",
                        title=f"Pemanggilan {m_all.group(1)}::all() memuat seluruh isi tabel sekaligus",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Saat data masih 10 baris memang terasa cepat. Tapi begitu tabel tumbuh jadi ribuan baris, "
                            "::all() akan menyedot RAM PHP dan membuat halaman sangat lambat atau Out-Of-Memory."
                        ),
                        fix_recommendation="Gunakan ->paginate(15) untuk halaman daftar, atau pilih kolom seperlunya dengan ->select(...).",
                        fix_code=f"$items = {m_all.group(1)}::latest()->paginate(15);",
                    )
                )

    return findings
