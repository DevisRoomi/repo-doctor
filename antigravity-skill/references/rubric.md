# Rubrik Penilaian & Gaya Bahasa Audit (`repo-auditor`)

## 1. Domain & Bobot Penilaian (Total 100%)
1. **`security` (35%) — Keamanan & Autentikasi**: Celah XSS, SQL Injection, IDOR, broken auth/role, CSRF, secret bocor, CVE library, mass assignment, CORS.
2. **`logic` (25%) — Logika Bisnis & Kualitas Kode**: Bug kalkulasi/matematika (diskon, stok, saldo), race condition, validasi input bolong, penanganan error (try/catch), kode rapuh.
3. **`database` (20%) — Database & Performa**: N+1 query, query tanpa pagination (`::all()`), foreign key tanpa index, tipe `float` untuk uang, kurang `softDeletes` pada transaksi.
4. **`frontend` (20%) — Frontend, UX & Kesiapan Produksi**: Aset gambar/video jumbo, Closure route gagal `route:cache`, `.env` / `.gitignore` hygiene, aksesibilitas/SEO/responsif dasar.

## 2. Kriteria Severity & Penalti Skor Domain
- **`Critical` (-18 poin)**: Risiko langsung pembobolan data/server, kebocoran secret produksi, SQL Injection, auth bypass total, kehilangan uang/data.
- **`High` (-10 poin)**: XSS, IDOR, mutasi tanpa auth middleware, kesalahan tipe data uang (`float`), CVE High, aset > 2 MB.
- **`Medium` (-4 poin)**: Mass assignment `$guarded = []`, Closure route, FK tanpa index, `APP_DEBUG` default true, aset > 500 KB.
- **`Low` (-1 poin)**: Best practice, `::all()` di tabel kecil, `<img>` mentah, `console.log` tertinggal, missing `.env.example`.
- **`Info` (0 poin)**: Catatan informatif tanpa penalti skor.

## 3. Prioritas Tindakan (`P0`–`P3`)
- **`P0`**: Darurat — wajib diperbaiki sebelum deploy / rilis ke pengguna.
- **`P1`**: Penting — perbaiki dalam minggu ini.
- **`P2`**: Bertahap — tingkatkan kualitas & performa di iterasi berikutnya.
- **`P3`**: Opsional / Polish — kerapian kode & optimasi ringan.

## 4. Gaya Bahasa Laporan (Wajib Ramah & Edukatif)
- Gunakan **Bahasa Indonesia yang santai, jelas, dan mudah dicerna** oleh programmer junior maupun pemilik proyek.
- Di bagian `why_it_matters`, jelaskan **dampak nyatanya** (bukan sekadar jargon! Contoh: *"Kalau ini dibiarkan, orang iseng bisa mengubah harga di Inspect Element jadi Rp 1"*).
- Selalu berikan **kode perbaikan konkret (`fix_code`)** yang bisa langsung diadaptasi.
- Di `extra_manual_checks`, tuliskan skenario nyata yang **tidak bisa diuji secara statis** (alur login beda role, klik tombol bayar 2x cepat, upload file aneh, tampilan HP).
