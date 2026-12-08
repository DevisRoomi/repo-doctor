# Rubrik Penilaian & Gaya Bahasa Audit Repo Doctor v2 (`repo-auditor`)

## 1. 5 Domain Berbobot (Total 100% — Redistribusi Otomatis Jika N/A)
1. **`security` (30%) — Keamanan & Akses**: 20 Launch Security Checks, OWASP Web 2025 / API 2023 / LLM 2025, XSS, SQLi, IDOR, auth/role, CSRF, secret, Git history, webhook signature, upload hardening.
2. **`logic` (20%) — Logika Bisnis & Vibe-Code Integrity**: Kalkulasi uang, race condition, state machine, Potemkin UI/dead wiring, mock data prod, silent catch, error handling.
3. **`database` (20%) — Database & Performa**: N+1 query, unbounded `::all()`, missing indexes, `float` uang, `VARCHAR` vs validasi mismatch, softDeletes, caching.
4. **`frontend` (15%) — Frontend, UI/UX & Mobile**: Aset jumbo web, WCAG a11y, SEO, PWA/SW, Livewire `wire:key`, Flutter/RN mobile UX & secure storage.
5. **`ops` (15%) — Produksi, Supply Chain & Ops**: CVE library, `.env` drift, `env()` di luar `config/`, Closure route, Docker/CI-CD, `localhost` hardcoded, test suite safety.

## 2. Severity, Confidence & Anti-Distorsi Skor
- **`Critical` (-18)** · **`High` (-10)** · **`Medium` (-4)** · **`Low` (-1)** · **`Info` (0)**
- **Confidence Multiplier:** `High` = 100%, `Medium` = 50%, `Low` ("Perlu Dicek") = 0% (tidak memotong skor sebelum diverifikasi).
- **Cap per `rule_id`:** Maksimal 3 kemunculan pertama yang mengurangi skor domain.

## 3. Gaya Bahasa Dual Mode
- **`why_it_matters` (Mode Santai / Vibe-Coder):** Bahasa Indonesia ramah, jelas, pakai dampak nyata (*"orang iseng bisa ubah harga di Inspect Element jadi Rp 1"*).
- **`why_technical` (Mode Senior Engineer):** Ringkas teknis + CWE/OWASP + mekanisme celah.
- Selalu lengkapi `fix_code`, `anti_regression`, dan `verify_cmd` agar tombol **🤖 Salin Prompt untuk AI** menghasilkan instruksi bedah yang akurat!
