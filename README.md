# Repo Doctor v4.2.0 (Master Final LTS)

Alat audit repositori **Hybrid (Zero-Waste Deterministic Scanner + Analisis AI Opsional + Zero-Hallucination Evidence Verifier)** lengkap dengan **Master Admin Dashboard Lokal (Session-Protected)**, **Laporan HTML Edukatif Bahasa Indonesia (Retro Arcade / Clean / Dark)**, **20 Launch Security Checks + OWASP 2025**, **Critical Real-World Stress-Test Q&A**, serta **Generator Portal Workspace Statis Ber-Password (AES-256-GCM)** yang bisa dideploy 24 jam secara gratis.

> **Prinsip Privasi:** Repo Doctor **tidak pernah** meminta kamu meng-upload `.env` asli berisi kredensial rahasia. Sebaliknya, file `.env` yang ter-track di Git langsung ditandai sebagai **P0 Critical (`GIT-ENV-TRACKED`)**. Yang diaudit hanyalah template kosong `.env.example` untuk mendeteksi default berbahaya.

---

## Fitur Utama (v4.2.0 Master Final)

1. **Zero-Waste Monorepo Stack Profiler & Strict Stack-Gating (Tanpa `pip install`)**
   - Mendeteksi otomatis monorepo multi-folder & multi-stack lalu **hanya menjalankan pack yang cocok** (0% temuan lintas bahasa yang tidak relevan).
   - **Deep Packs aktif:**
     - **Laravel / PHP**: XSS Blade `{!! !!}`, SQLi `DB::raw`, `$guarded = []`, Closure route, `SoftDeletes` + SQL `UNIQUE` trap (`DB-SOFTDELETE-UNIQUE-CONFLICT`), `wire:poll` tanpa `.visible`, autoplay video mobile, clipboard fallback, bcrypt 72-byte limit, `locale`/`timezone` mismatch, dll.
     - **JS / TS / Next.js / React / Vue / Express**: `dangerouslySetInnerHTML`, kebocoran `NEXT_PUBLIC_*`, `eval`/`new Function`, Express `cors("*")` + `credentials`, SSRF, missing Helmet/rate-limit, Vibe-Code Detector.
     - **Dart / Flutter**: hardcoded API keys, HTTP cleartext, insecure `SharedPreferences` untuk token, `WebView` JS unrestricted.
     - **Python / AI / LLM (OWASP LLM Top 10 2025)**: `pickle`/`yaml.load`/`subprocess(shell=True)`, prompt injection sink, unvalidated LLM output execution, unbounded token/cost loops.
   - **Universal & Database Scanners**: secret scan (kode + Git history), `float` untuk uang, FK tanpa index, migration `down()` tidak lengkap, aset media raksasa, `.env` ter-track Git, serta CVE via `composer audit` & `npm audit`.
2. **Architecture, Maintainability & Zero-Token Auto-Inventory**
   - Mendeteksi *God Files* (`>600` LOC kode / `>800` LOC template), blok kode duplikat lintas file (`ARCH-DUPLICATE-BLOCK`), regex berat di dalam loop Blade, sekaligus memberi skor Maintainability & daftar file terbesar.
   - Mengekstrak otomatis peta **Routes**, **Database Schema** (Laravel migrations & Prisma), dan konsistensi `.env.example` vs `README.md` (`DOC-ENV-PROD-TRAP`).
3. **Critical Real-World Stress-Test & Resilience Q&A**
   - Otomatis menjawab 7 pertanyaan kritis berbasis bukti kode nyata di repo:
     - **Offline / Internet Mati / CDN Down** (`CRIT-OFFLINE`)
     - **Layanan Pihak Ketiga / API Timeout** (`CRIT-THIRD-PARTY`)
     - **Race Condition / Concurrency** (`CRIT-CONCURRENCY`)
     - **HP Kentang & Jaringan 3G** (`CRIT-LOW-END-3G`)
     - **Skala 10.000+ Data / User** (`CRIT-SCALE-10K`)
     - **Disaster Recovery & Rollback** (`CRIT-DISASTER-RECOVERY`)
     - **Keamanan & Privasi `.env`** (`CRIT-ENV-PRIVACY`)
4. **20 Launch Security Checks + OWASP 2025 + Coverage-Aware Scoring**
   - Skor `/100`, Grade `A`–`F`, Launch Gate (`READY` / `FIX FIRST` / `BLOCK`), dan **5 Domain Berbobot** (`Security 30%`, `Logic 20%`, `Database 20%`, `Frontend 15%`, `Ops 15%`).
   - **Jujur soal Cakupan**: Jika browser live belum diuji, skor otomatis menampilkan persentase cakupan (`75% Static Only`) dan badge **`STATIC ONLY · Browser Belum Diuji`** di domain Frontend, lengkap dengan **Checklist Manual QA** interaktif.
5. **Zero-Hallucination Disk Evidence Verifier, Audit Diff & Export Siap Eksekusi**
   - Setiap temuan AI diverifikasi langsung terhadap file & baris aktual di disk sebelum masuk laporan (mengurangi halusinasi menjadi 0).
   - **Audit Diff**: membandingkan hasil audit sekarang dengan audit sebelumnya (temuan baru, selesai diperbaiki, dan tren skor).
   - **Output Lengkap**: Laporan HTML mandiri (**Retro Arcade / Clean / Dark**), **`AI_REMEDIATION_PACK.md`** (prompt perbaikan siap pakai), dan ekspor standar **`SARIF 2.1.0`** untuk GitHub Code Scanning.
   - Mendukung file pengecualian **`.repodoctorignore`**, bridge opsional (`--enable-external-tools`: `gitleaks`, `semgrep`, `trivy`), passive HTTP header probe (`--live-url`), dan CI Gate (`--fail-on P0 --min-score 75`).
6. **Master Admin Dashboard Lokal & Portal Workspace Publik 24 Jam (AES-256-GCM)**
   - **1 Kolom Input**: tempel URL GitHub (*shallow clone* otomatis dihapus **0 byte tersisa**, termasuk pembersihan otomatis sisa clone crash di `%TEMP%`).
   - **Session Token Acak & Fallback Environment Variable**: `audit.py serve` melindungi Master Password Vault dengan token sesi acak (`HttpOnly; SameSite=Strict`), dan mendukung pembacaan token dari env (`NETLIFY_AUTH_TOKEN`, `GEMINI_API_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, dll.) tanpa harus menyimpan plaintext di SQLite.
   - **SQLite WAL + Auto-Prune + Single-Pass Scan Cache**: tahan akses paralel tanpa `database is locked`, otomatis merapikan riwayat lama (default 15 laporan terakhir/proyek), dan membaca file 1x per scan (64 MB cap, langsung 0 MB saat selesai).
   - **Gembok Dinamis Per Folder**: folder terkunci dienkripsi sungguhan dengan **AES-256-GCM + PBKDF2-SHA256 (200.000 iterasi)** sehingga tidak bisa dibaca lewat *Inspect Element*.
   - **0% Idle RAM**: memakai **SQLite + kompresi `zlib`** (~15–25 KB/laporan), opsional **Supabase Cloud Sync**, dan auto-deploy 1-klik ke **Netlify / Vercel / Git**.
   - **Template CI/CD Siap Pakai**: salin [`examples/github-actions-repo-doctor.yml`](./examples/github-actions-repo-doctor.yml) ke `.github/workflows/repo-doctor.yml` di repo target untuk audit gate otomatis di setiap PR.

---

## Persyaratan

Tidak perlu `pip install` atau `npm install` sama sekali! Cukup pastikan sudah terpasang:
1. **[Python 3.10+](https://www.python.org/downloads/)** *(Wajib)*
2. **[Git](https://git-scm.com/downloads)** *(Wajib untuk audit langsung dari URL GitHub)*
3. **[Node.js 18+](https://nodejs.org/)** *(Opsional — untuk enkripsi password AES-256-GCM pada Portal Publik & deploy Vercel)*

---

## Cara Pakai Cepat

### 1. Clone Repositori
```bash
git clone https://github.com/DevisRoomi/repo-doctor.git
cd repo-doctor
```

### 2. Jalankan Master Admin Dashboard Lokal
- **Windows:** Klik 2x **`start.bat`** — dashboard langsung terbuka otomatis di browser.
- **Terminal (Windows / macOS / Linux):**
```bash
python audit.py serve
```
Buka **`http://127.0.0.1:8765`**:
- Tempel URL GitHub (mis. `https://github.com/user/proyek`) atau path folder lokal, lalu klik **Audit Sekarang**.
- Atur warna folder, status **Terkunci / Terbuka**, dan password di modal folder atau tab **Master Password Vault**.
- Klik **Build Portal Publik** atau **Build & Deploy Live**.
- Tekan `Ctrl+C` saat selesai — RAM langsung kembali ke 0 MB.

### 3. Mode Analisis AI Mendalam (Opsional)
1. **Quick Scan Lokal (Gratis 100%, Tanpa AI / Tanpa API Key)**: langsung jalan dari dashboard atau CLI.
2. **BYOK — Bring Your Own Key**: mendukung **5 provider** (`gemini`, `openai`, `claude`, `openrouter`, `ollama`) lewat Dashboard atau flag `--ai-provider`.
3. **Antigravity Multi-Agent Skill** *(khusus pengguna Google Antigravity)*:
   Jalankan script paket single-source-of-truth untuk menyinkronkan skill lokal sekaligus membuat paket zip distribusi:
   ```bash
   python scripts/build_skill_package.py
   ```
   Lalu cukup ketik di chat Antigravity:
   > *"Audit repo https://github.com/user/proyek pakai repo-auditor"*

---

## Cara Deploy Portal Workspace 24 Jam (Auto-Deploy 1-Klik)

1. Buka Master Admin Dashboard → tab **Publish, Storage & Cloud Sync** → pilih metode auto-deploy:
   - **Netlify API Langsung (~3 detik, tanpa install CLI):** isi domain situs Netlify (mis. `nama-portal.netlify.app`) dan **Personal Access Token** dari [Netlify Applications](https://app.netlify.com/user/applications#personal-access-tokens).
   - **Vercel CLI:** otomatis menjalankan `npx vercel dist_portal --prod`.
   - **Git Push ke Repo Portal Terpisah:** otomatis push isi `dist_portal/` ke repo Git khusus portal.
2. Klik **Simpan Konfigurasi Deploy**, lalu klik **Build & Deploy Live** (atau `python audit.py publish --deploy`).
3. Portal aktif **24 jam** walau laptop dimatikan, dan folder terkunci tetap aman terenkripsi AES-256-GCM.

---

## Perintah CLI Lengkap

```bash
# Menyalakan Master Admin Dashboard lokal (otomatis buka browser dengan session token)
python audit.py serve --port 8765 --open

# Audit penuh (URL GitHub atau path lokal) + simpan ke Workspace DB
python audit.py run --target https://github.com/user/repo --project NamaProyek

# Audit penuh + tema Clean + Passive Live Probe + AI Remediation Pack + SARIF + CI Gate
python audit.py run --target C:\path\ke\repo --out laporan.html --theme clean \
  --live-url https://domain-kamu.com \
  --emit-remediation AI_REMEDIATION_PACK.md \
  --sarif audit.sarif \
  --fail-on P0 --min-score 75

# Audit dengan AI BYOK (gemini | openai | claude | openrouter | ollama) + kunci folder
python audit.py run --target C:\path\ke\repo --ai-provider gemini --lock --password rahasia123

# Tahap 1 saja: Scanner deterministik + Profiler + Inventory + Resilience -> JSON fakta
python audit.py scan --target C:\path\ke\repo --out audit_facts.json --enable-external-tools

# Tahap 3 saja: Verifikasi Disk + Skor + HTML + Remediation/SARIF + simpan Workspace
python audit.py render --facts audit_facts.json --findings ai_findings.json \
  --repo-root C:\path\ke\repo --out laporan.html --theme retro \
  --emit-remediation AI_REMEDIATION_PACK.md --sarif audit.sarif --save-workspace

# Build Static Workspace Portal (+ opsional langsung deploy live)
python audit.py publish --out dist_portal --deploy

# Opsional: Sync ke Supabase Cloud DB
python audit.py sync --direction push
python audit.py sync --direction pull
```

---

## Pengecualian Kustom (`.repodoctorignore`)

Letakkan file `.repodoctorignore` di root repo target jika ingin mengabaikan folder/file atau rule tertentu:
```gitignore
# Abaikan semua temuan pada path tertentu (format glob)
path:legacy_vendor/**
docs/sample_dump.sql

# Abaikan rule ID tertentu di seluruh repo atau khusus path tertentu
rule:ASSET-LARGE-FILE
rule:ARCH-GOD-FILE path:resources/views/*
```

---

## Opsional: Cloud Database Gratis (Supabase)

1. Buat proyek gratis di [Supabase](https://supabase.com/).
2. Buka **SQL Editor** di Supabase, tempel dan jalankan isi file [`supabase_schema.sql`](./supabase_schema.sql).
3. Di Dashboard Master Admin → tab **Publish, Storage & Cloud Sync**, masukkan **Project URL** dan **Service Role Key** Supabase.
4. Klik **Push ke Supabase Cloud**. Setelah berhasil, kamu bebas mengosongkan penyimpanan laporan lokal.

---

## Pengujian & Packaging Skill

```bash
# Jalankan seluruh unit test (24+ test suite)
python -m unittest discover -s tests -v

# Sync lokal Antigravity skill & build paket zip agensi (0% drift)
python scripts/build_skill_package.py
```
