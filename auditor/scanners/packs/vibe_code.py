"""Vibe-Coding & AI-Slop Detector + Deep Laravel/Livewire Pack (Anti-Ngawur Engine)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ...parsers.code_blocks import extract_php_methods
from ...parsers.env_files import analyze_env_drift
from ..common import (
    extract_snippet,
    is_generated_file,
    is_test_or_docs_path,
    iter_repo_files,
    make_finding,
    read_text_safe,
)

SILENT_CATCH_RE = re.compile(
    r"(catch\s*\([^)]*\)\s*\{\s*\}|catch\s*\{\s*\}|\.catch\s*\(\s*\(\s*\)\s*=>\s*\{\s*\}\s*\)|except(?:\s+[A-Za-z0-9_.,\s]+)?:\s*\n\s*pass\b)"
)
POTEMKIN_RE = re.compile(
    r"(onClick\s*=\s*\{\s*\(\s*\)\s*=>\s*\{\s*\}\s*\}|alert\s*\(\s*['\"](?:coming soon|belum tersedia|todo|not implemented)|//\s*TODO:?\s*(?:add auth|check role|verify payment|implement auth))",
    re.IGNORECASE,
)
MOCK_PROD_RE = re.compile(
    r"(?i)(const\s+(?:mockUsers|dummyUsers|mockProducts|fakeAuth|bypassPayment)\s*=|//\s*(?:bypass payment|fake payment|dummy auth)|isPaid\s*=\s*true\s*;\s*//\s*(?:demo|mock|temp))"
)
LOCALHOST_HARDCODED_RE = re.compile(r"""['"]https?://(?:localhost|127\.0\.0\.1)(?::\d+)?/[^'"]*['"]""")
LARAVEL_ENV_CALL_RE = re.compile(r"\benv\s*\(\s*['\"][A-Z0-9_]+['\"]")
LIVEWIRE_SENSITIVE_PROP_RE = re.compile(
    r"(?:^|\n)([ \t]*)public\s+(?:\??(?:int|string|float|bool|array)\s+)?\$([a-zA-Z0-9_]*(?:Id|Price|Total|Role|Admin|Status|OrderId|UserId))\b"
)
MIG_VARCHAR_RE = re.compile(r"\$table->string\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*,\s*(\d+)\s*\)")
VAL_MAX_RE = re.compile(r"['\"]([a-zA-Z0-9_]+)['\"]\s*=>\s*[^\n]*\bmax:(\d+)\b")


def scan_vibe_code_and_laravel_deep(repo_root: Path, active_stacks: set[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_rules: dict[str, int] = {}

    def _cap(rule_id: str, limit: int = 3) -> bool:
        cnt = seen_rules.get(rule_id, 0)
        if cnt >= limit:
            return True
        seen_rules[rule_id] = cnt + 1
        return False

    # Cross-file Laravel migration column max lengths (for VARCHAR(100) vs max:150 mismatch!)
    mig_col_lengths: dict[str, tuple[int, str]] = {}
    is_laravel = "laravel" in active_stacks
    is_livewire = "livewire" in active_stacks

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        ext = fpath.suffix.lower()
        if is_generated_file(rel) or is_test_or_docs_path(rel):
            continue
        if ext not in {".php", ".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".py", ".dart"}:
            continue

        txt = read_text_safe(fpath)
        if not txt:
            continue
        lines = txt.splitlines()

        if is_laravel and "migrations/" in lower and ext == ".php":
            for m in MIG_VARCHAR_RE.finditer(txt):
                col, length = m.group(1), int(m.group(2))
                mig_col_lengths[col] = (length, rel)

        # 1. Silent catch/except blocks (Check #6 + Vibe-Code)
        m_catch = SILENT_CATCH_RE.search(txt)
        if m_catch and not _cap("LOGIC-SILENT-CATCH", 3):
            ln = txt.count("\n", 0, m_catch.start()) + 1
            findings.append(
                make_finding(
                    rule_id="LOGIC-SILENT-CATCH",
                    domain="logic",
                    severity="Medium",
                    priority="P2",
                    confidence="Medium",
                    check_no=6,
                    owasp="A10:2025 Mishandling of Exceptional Conditions",
                    cwe="CWE-390",
                    pillar="vibe_code",
                    title="Blok catch / except kosong menelan error secara diam-diam",
                    file=rel,
                    line=ln,
                    snippet=extract_snippet(lines, ln),
                    why_it_matters=(
                        "Penyakit klasik hasil vibe-coding: error disembunyikan oleh `catch {}` kosong agar tidak crash di layar, "
                        "padahal data gagal tersimpan dan bug jadi mustahil dilacak."
                    ),
                    fix_recommendation="Catat error ke logger (`Log::error` / `console.error` / `logger.exception`) dan tampilkan feedback jelas ke user.",
                )
            )

        # 2. Potemkin UI / dead click handlers / TODO auth
        m_pot = POTEMKIN_RE.search(txt)
        if m_pot and not _cap("VIBE-POTEMKIN-HANDLER", 3):
            ln = txt.count("\n", 0, m_pot.start()) + 1
            findings.append(
                make_finding(
                    rule_id="VIBE-POTEMKIN-HANDLER",
                    domain="logic",
                    severity="Medium",
                    priority="P2",
                    confidence="Medium",
                    owasp="A06:2025 Insecure Design",
                    cwe="CWE-1059",
                    pillar="vibe_code",
                    title="Terdeteksi fitur/handler kosong atau TODO keamanan tertinggal (Potemkin UI)",
                    file=rel,
                    line=ln,
                    snippet=extract_snippet(lines, ln),
                    why_it_matters=(
                        "Tombol kosong `onClick={() => {}}` atau komentar `TODO: add auth` sering tertinggal saat coding cepat dengan AI "
                        "dan membuat fitur rusak atau bolong keamanan saat dipakai user nyata."
                    ),
                    fix_recommendation="Selesaikan implementasi handler/otorisasi atau hapus elemen UI yang belum siap sebelum launch.",
                )
            )

        # 3. Mock/dummy data or payment bypass in production code
        if "seed" not in lower and "mock" not in lower and "story" not in lower:
            m_mock = MOCK_PROD_RE.search(txt)
            if m_mock and not _cap("VIBE-MOCK-DATA-PROD", 2):
                ln = txt.count("\n", 0, m_mock.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="VIBE-MOCK-DATA-PROD",
                        domain="logic",
                        severity="High",
                        priority="P1",
                        confidence="Medium",
                        owasp="A06:2025 Insecure Design",
                        cwe="CWE-489",
                        pillar="vibe_code",
                        title="Data mock/dummy atau bypass logika tampak tertinggal di kode produksi",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Data palsu atau bypass pembayaran yang tertinggal membuat aplikasi tampak jalan di demo tapi fatal di dunia nyata.",
                        fix_recommendation="Ganti dengan data nyata dari API/database dan hapus seluruh bypass demo sebelum deploy.",
                    )
                )

        # 4. Hardcoded localhost / 127.0.0.1 URL in app code (skip config/vite/next.config)
        if not any(cfg in lower for cfg in ("config/", "vite.config", "next.config", "playwright", "jest", "vitest", "phpunit")):
            m_loc = LOCALHOST_HARDCODED_RE.search(txt)
            if m_loc and not any(env_h in lines[txt.count("\n", 0, m_loc.start())] for env_h in ("env(", "process.env", "import.meta.env", "||", "??", "os.getenv")):
                ln = txt.count("\n", 0, m_loc.start()) + 1
                if not _cap("VIBE-LOCALHOST-HARDCODED", 2):
                    findings.append(
                        make_finding(
                            rule_id="VIBE-LOCALHOST-HARDCODED",
                            domain="ops",
                            severity="Medium",
                            priority="P2",
                            confidence="Medium",
                            owasp="A02:2025 Security Misconfiguration",
                            cwe="CWE-1188",
                            pillar="vibe_code",
                            title="URL localhost / 127.0.0.1 tertulis hardcoded tanpa environment variable",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters="Begitu aplikasi di-deploy ke domain/hosting nyata, fitur yang memanggil `http://localhost:...` akan langsung gagal total.",
                            fix_recommendation="Pindahkan base URL ke environment variable (`APP_URL` / `NEXT_PUBLIC_API_URL` / `API_BASE_URL`).",
                        )
                    )

        # --- LARAVEL DEEP PACK (strictly gated!) ---
        if is_laravel and ext == ".php":
            # 5. env() called outside config/ (breaks on `php artisan config:cache`!)
            if ("app/" in lower or "routes/" in lower) and "config/" not in lower and not lower.endswith(".blade.php"):
                m_env = LARAVEL_ENV_CALL_RE.search(txt)
                if m_env and not _cap("VIBE-LARAVEL-ENV-OUTSIDE-CONFIG", 3):
                    ln = txt.count("\n", 0, m_env.start()) + 1
                    findings.append(
                        make_finding(
                            rule_id="VIBE-LARAVEL-ENV-OUTSIDE-CONFIG",
                            domain="ops",
                            severity="High",
                            priority="P1",
                            confidence="High",
                            owasp="A02:2025 Security Misconfiguration",
                            cwe="CWE-1188",
                            pillar="vibe_code",
                            title="Pemanggilan env() di luar folder config/ (akan jadi NULL saat config:cache!)",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters=(
                                "Di server produksi Laravel, menjalankan `php artisan optimize` / `config:cache` membuat semua panggilan "
                                "`env()` di luar `config/*.php` mengembalikan `null` — API key/fitur langsung mati total di produksi!"
                            ),
                            why_technical="Direct env() lookup outside config/ fails after Laravel configuration caching.",
                            fix_recommendation="Daftarkan nilainya di `config/services.php` (atau config khusus), lalu baca lewat `config('services.xxx')`.",
                            fix_code="// Di config/services.php:\n'api_key' => env('MY_API_KEY'),\n// Di kode aplikasi:\n$key = config('services.api_key');",
                        )
                    )

            # 6. Multiple ::create() / ->save() inside 1 method without DB::transaction
            if any(seg in lower for seg in ("controller", "service", "livewire", "action")):
                for meth in extract_php_methods(txt):
                    writes = len(re.findall(r"(?:::create\s*\(|->save\s*\(|::insert\s*\()", meth["body"]))
                    if writes >= 2 and "transaction(" not in meth["body"] and "beginTransaction" not in meth["body"]:
                        if not _cap("LARAVEL-MULTI-WRITE-NO-TX", 2):
                            findings.append(
                                make_finding(
                                    rule_id="LARAVEL-MULTI-WRITE-NO-TX",
                                    domain="logic",
                                    severity="Medium",
                                    priority="P2",
                                    confidence="Medium",
                                    owasp="A06:2025 Insecure Design",
                                    cwe="CWE-362",
                                    title=f"Method {meth['name']}() melakukan {writes} operasi tulis DB tanpa DB::transaction()",
                                    file=rel,
                                    line=meth["start_line"],
                                    snippet=extract_snippet(lines, meth["start_line"], radius=3),
                                    why_it_matters=(
                                        "Jika operasi tulis kedua gagal di tengah jalan (mis. order sudah terbuat tapi item/stok gagal disimpan), "
                                        "database akan berakhir dalam kondisi setengah jadi / korup."
                                    ),
                                    fix_recommendation="Bungkus seluruh rangkaian simpan multi-tabel dengan `DB::transaction(function () { ... })`.",
                                    fix_code="DB::transaction(function () use ($data) {\n    // semua ::create() & ->save() di sini\n});",
                                )
                            )

            # 7. Livewire unlocked sensitive public properties (Check #12)
            if is_livewire and ("livewire/" in lower or "extends component" in txt.lower()):
                for m_prop in LIVEWIRE_SENSITIVE_PROP_RE.finditer(txt):
                    ln = txt.count("\n", 0, m_prop.start()) + 1
                    prev_ctx = "\n".join(lines[max(0, ln - 4) : ln])
                    if "#[Locked]" not in prev_ctx and not _cap("LARAVEL-LIVEWIRE-UNLOCKED-ID", 2):
                        findings.append(
                            make_finding(
                                rule_id="LARAVEL-LIVEWIRE-UNLOCKED-ID",
                                domain="security",
                                severity="High",
                                priority="P1",
                                confidence="Medium",
                                check_no=12,
                                owasp="A01:2025 Broken Access Control",
                                cwe="CWE-639",
                                title=f"Properti Livewire publik '${m_prop.group(2)}' belum dikunci dengan #[Locked]",
                                file=rel,
                                line=ln,
                                snippet=extract_snippet(lines, ln),
                                why_it_matters=(
                                    "Properti publik Livewire bisa dimanipulasi dari DevTools browser oleh user. Tanpa `#[Locked]`, "
                                    "user bisa mengganti `$editingId`, `$totalPrice`, atau `$role` sebelum memanggil aksi simpan."
                                ),
                                fix_recommendation="Tambahkan atribut `#[Locked]` di atas deklarasi properti sensitif tersebut.",
                                fix_code="use Livewire\\Attributes\\Locked;\n\n#[Locked]\npublic ?int $" + m_prop.group(2) + " = null;",
                            )
                        )

            # 8. Livewire loop missing wire:key
            if is_livewire and lower.endswith(".blade.php"):
                if "@foreach" in txt and "<livewire:" in txt and "wire:key" not in txt and not _cap("LARAVEL-LIVEWIRE-MISSING-KEY", 2):
                    ln = next((i + 1 for i, l in enumerate(lines) if "<livewire:" in l), 1)
                    findings.append(
                        make_finding(
                            rule_id="LARAVEL-LIVEWIRE-MISSING-KEY",
                            domain="frontend",
                            severity="Medium",
                            priority="P2",
                            confidence="High",
                            title="Komponen <livewire:...> di dalam @foreach belum memakai :key / wire:key",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters="Tanpa `wire:key`, DOM diffing Livewire sering tertukar saat item ditambah/dihapus sehingga tombol salah target.",
                            fix_recommendation="Tambahkan `:key=\"'item-'.$item->id\"` pada komponen Livewire di dalam loop.",
                        )
                    )

    # 9. Cross-file Laravel Validation max:N > Migration VARCHAR(M) check!
    if is_laravel and mig_col_lengths:
        for fpath, rel in iter_repo_files(repo_root, include_assets=False):
            lower = rel.lower()
            if not lower.endswith(".php") or "migrations/" in lower or is_test_or_docs_path(rel):
                continue
            txt = read_text_safe(fpath)
            if not txt or "max:" not in txt:
                continue
            lines = txt.splitlines()
            for m in VAL_MAX_RE.finditer(txt):
                col, val_max = m.group(1), int(m.group(2))
                if col in mig_col_lengths:
                    db_len, mig_rel = mig_col_lengths[col]
                    if val_max > db_len and not _cap("LARAVEL-VALIDATION-COL-MISMATCH", 2):
                        ln = txt.count("\n", 0, m.start()) + 1
                        findings.append(
                            make_finding(
                                rule_id="LARAVEL-VALIDATION-COL-MISMATCH",
                                domain="database",
                                severity="High",
                                priority="P1",
                                confidence="High",
                                owasp="A10:2025 Mishandling of Exceptional Conditions",
                                cwe="CWE-20",
                                title=f"Validasi '{col}' (max:{val_max}) melebihi panjang kolom DB VARCHAR({db_len})",
                                file=rel,
                                line=ln,
                                snippet=extract_snippet(lines, ln),
                                why_it_matters=(
                                    f"Di SQLite lokal mungkin lolos, tetapi di MySQL strict mode produksi input sepanjang {db_len + 1}–{val_max} karakter "
                                    f"akan langsung meledak dengan `SQLSTATE[22001]: Data too long for column '{col}'` (migrasi: {mig_rel})."
                                ),
                                fix_recommendation=f"Samakan validasi menjadi `max:{db_len}` atau perlebar kolom `{col}` di migrasi menjadi `string('{col}', {val_max})`.",
                            )
                        )

    # 10. Cross-file .env Drift check (Universal!)
    drift = analyze_env_drift(repo_root)
    missing_env = drift.get("missing_in_example") or []
    if missing_env:
        sample_key = missing_env[0]
        sample_file, sample_line = drift["used_keys"][sample_key]
        findings.append(
            make_finding(
                rule_id="VIBE-ENV-DRIFT",
                domain="ops",
                severity="Low",
                priority="P3",
                confidence="High",
                owasp="A02:2025 Security Misconfiguration",
                cwe="CWE-1188",
                pillar="vibe_code",
                title=f"{len(missing_env)} variabel env dipakai di kode tapi hilang di .env.example ({', '.join(missing_env[:4])})",
                file=sample_file,
                line=sample_line,
                snippet=f"Missing in .env.example: {', '.join(missing_env[:8])}",
                why_it_matters=(
                    "Saat proyek di-deploy ke server baru atau dijalankan tim lain, variabel env yang tidak tercatat di `.env.example` "
                    "sering terlupa diisi sehingga fitur diam-diam error."
                ),
                fix_recommendation="Tambahkan daftar key tersebut (tanpa nilai rahasianya) ke file `.env.example`.",
                fix_code="\n".join(f"{k}=" for k in missing_env[:6]),
            )
        )

    return findings
