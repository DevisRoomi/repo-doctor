# Repo Doctor

Alat audit repositori **Hybrid (Scanner Deterministik + Analisis AI Opsional)** lengkap dengan **Master Admin Dashboard Lokal**, **Laporan HTML Edukatif Bahasa Indonesia**, **Checklist Tes Mandiri (Manual QA)**, serta **Generator Portal Workspace Statis Ber-Password (AES-256-GCM)** yang bisa dideploy 24 jam secara gratis!

---

## Fitur Utama

1. **Scanner Deterministik Multi-Stack (0 Halusinasi, Tanpa `pip install`)**
   - Deteksi otomatis **Laravel/PHP**, **Next.js / React / Vue / Express (JS/TS)**, **Python**, **Prisma**, dll.
   - Mendeteksi celah keamanan (secret bocor, Blade `{!! !!}` XSS, `DB::raw` SQLi, `$guarded = []`, Closure route, `dangerouslySetInnerHTML`, kebocoran `NEXT_PUBLIC_*`), masalah DB (`float` untuk uang, FK tanpa index), aset media raksasa, `.env` ter-track Git, serta CVE lewat `composer audit` & `npm audit`.
2. **Laporan HTML Mandiri & Ramah Dipahami**
   - Skor `/100`, Grade `A`–`F`, 4 skor domain, prioritas `P0`–`P3`, penjelasan *"Kenapa Ini Bahaya?"*, potongan kode + nomor baris, tombol salin solusi, mode Gelap/Terang, dan siap cetak PDF.
3. **Batas Deteksi & Checklist Tes Mandiri (Manual QA)**
   - Secara jujur menampilkan apa saja yang **belum bisa dilacak alat otomatis**, lalu otomatis membuatkan **checklist interaktif** sesuai fitur di repo target (Auth/IDOR, Pembayaran/Checkout, Upload File, Form HP) yang bisa dicentang langsung di browser.
4. **Master Admin Dashboard Lokal (`http://127.0.0.1:8765`)**
   - **1 Kolom Input**: tempel URL GitHub (otomatis *shallow clone* lalu **otomatis dihapus 0 byte tersisa**) atau path folder lokal.
   - **Gembok Dinamis Per Folder**: bebas atur tiap folder mau **Terkunci (Password)** atau **Terbuka (Publik)**.
   - **Master Password Vault**: lihat, salin, atau acak password semua folder dalam 1 layar (khusus lokal, tidak pernah bocor ke publik).
   - **Hapus Proyek & Laporan**: bersihkan proyek usang 1 klik (+ otomatis `VACUUM` SQLite).
5. **Portal Workspace Publik 24 Jam (Siap Deploy Gratis)**
   - Jalankan `Build Portal` untuk menghasilkan folder `dist_portal/` yang bisa di-deploy gratis ke **Vercel / Netlify / GitHub Pages**.
   - Folder terkunci dienkripsi sungguhan menggunakan **AES-256-GCM + PBKDF2-SHA256 (200.000 iterasi)** sehingga tidak bisa dibaca lewat *Inspect Element* tanpa password.
6. **Super Hemat Memori & Storage (0% Idle RAM)**
   - Tidak butuh MySQL/XAMPP/Docker! Memakai **SQLite + kompresi `zlib`** (~15–25 KB per laporan) dan **0% RAM** saat terminal ditutup.
   - Tersedia fitur opsional **Supabase Cloud Sync** (`supabase_schema.sql`) jika ingin memindahkan data ke cloud database gratis.

---

## Persyaratan (Yang Perlu Di-download)

Tidak perlu `pip install` atau `npm install` sama sekali! Cukup pastikan di komputermu sudah terpasang:
1. **[Python 3.10+](https://www.python.org/downloads/)** *(Wajib)*
2. **[Git](https://git-scm.com/downloads)** *(Wajib jika ingin audit langsung dari URL GitHub)*
3. **[Node.js 18+](https://nodejs.org/)** *(Opsional — hanya diperlukan jika ingin mengaktifkan enkripsi password AES-256-GCM pada folder di Portal Publik)*

---

## Cara Pakai Cepat (Untuk Siapa Saja)

### 1. Clone Repositori Ini
```bash
git clone https://github.com/DevisRoomi/repo-doctor.git
cd repo-doctor
```

### 2. Jalankan Master Admin Dashboard Lokal
- **Cara termudah (Windows):** Cukup **klik 2x file `start.bat`** — dashboard langsung terbuka otomatis di browser!
- **Via Terminal (Windows / macOS / Linux):**
```bash
python audit.py serve
```
Buka browser ke **`http://127.0.0.1:8765`**:
- Tempel URL GitHub (misal `https://github.com/user/proyek`) atau path folder di laptopmu, lalu klik **Audit Sekarang**.
- Atur warna folder, status **Terkunci / Terbuka**, dan password di modal folder atau tab **Master Password Vault**.
- Klik **Build Portal Publik** lalu cek hasilnya di tombol **Preview Portal**.
- Tekan `Ctrl+C` di terminal saat selesai — RAM langsung kembali ke 0 MB.

### 3. Mode Analisis AI Mendalam (Opsional)
Kamu punya **3 pilihan mode**:
1. **Quick Scan Lokal (Gratis 100%, Tanpa AI / Tanpa API Key)**: langsung jalan dari dashboard atau CLI.
2. **BYOK — Bring Your Own Key (Gemini / OpenAI)**: buka tab *Publish, Storage & Cloud Sync* di dashboard lalu masukkan API key Gemini/OpenAI milikmu sendiri (atau lewat env `GEMINI_API_KEY` / `OPENAI_API_KEY`).
3. **Gratis via Antigravity Multi-Agent Skill** *(khusus pengguna Google Antigravity)*:
   Salin folder `antigravity-skill/` ke `~/.gemini/config/skills/repo-auditor/`, lalu cukup ketik di chat Antigravity:
   > *"Audit repo https://github.com/user/proyek pakai repo-auditor"*

---

## Cara Deploy Portal Workspace 24 Jam (Auto-Deploy 1-Klik!)

Kamu bisa langsung menerbitkan `dist_portal/` ke link HTTPS 24 jam **tanpa drag & drop berulang kali**:
1. Buka Master Admin Dashboard → tab **Publish, Storage & Cloud Sync** → pilih metode auto-deploy:
   - **Netlify API Langsung (Paling cepat, ~3 detik, tanpa install CLI):** isi domain situs Netlify-mu (mis. `nama-portal.netlify.app`) dan **Personal Access Token** dari [Netlify Applications](https://app.netlify.com/user/applications#personal-access-tokens).
   - **Vercel CLI:** otomatis menjalankan `npx vercel dist_portal --prod`.
   - **Git Push ke Repo Portal Terpisah:** otomatis push isi `dist_portal/` ke repo Git khusus portal (terpisah dari `repo-doctor`).
2. Klik **Simpan Konfigurasi Deploy**, lalu klik **Build & Deploy Live** (atau jalankan `python audit.py publish --deploy` di terminal)!
3. Selesai! Link portal Workspace-mu aktif **24 jam** walau laptop dimatikan, dan folder yang kamu kunci tetap aman terenkripsi AES-256-GCM.

---

## Perintah CLI Lengkap

```bash
# Menyalakan Master Admin Dashboard lokal
python audit.py serve --port 8765

# Audit cepat langsung dari terminal (URL GitHub atau path lokal)
python audit.py run --target https://github.com/user/repo --project NamaProyek

# Audit dengan AI (BYOK Gemini) + langsung kunci folder
python audit.py run --target C:\path\ke\repo --ai-provider gemini --lock --password rahasia123

# Tahap 1 saja (JSON fakta deterministik)
python audit.py scan --target C:\path\ke\repo --out audit_facts.json

# Tahap 3 saja (gabung fakta + temuan AI -> HTML + simpan ke Workspace DB)
python audit.py render --facts audit_facts.json --findings ai_findings.json --out laporan.html --save-workspace

# Build static portal siap deploy
python audit.py publish --out dist_portal

# Opsional: Sync ke Supabase Cloud DB
python audit.py sync --direction push
python audit.py sync --direction pull
```

---

## Opsional: Cloud Database Gratis (Supabase)

Jika tidak ingin menyimpan riwayat laporan di disk laptop:
1. Buat proyek gratis di [Supabase](https://supabase.com/).
2. Buka **SQL Editor** di Supabase, tempel dan jalankan isi file [`supabase_schema.sql`](./supabase_schema.sql).
3. Di Dashboard Master Admin → tab **Publish, Storage & Cloud Sync**, masukkan **Project URL** dan **Service Role Key** Supabase.
4. Klik **Push ke Supabase Cloud**. Setelah berhasil, kamu bebas klik **Kosongkan Semua Isi Laporan Lokal** untuk mengosongkan penyimpanan lokal!

---

## Menjalankan Unit Tests

```bash
python -m unittest discover -s tests -v
```
