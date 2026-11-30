"""Detects features in the repo to produce transparent Audit Limitations & repo-specific Manual QA Checklist."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .common import iter_repo_files, read_text_safe

AUDIT_LIMITATIONS = [
    {
        "title": "Interaksi UI Nyata & Responsif Lintas Perangkat",
        "detail": (
            "Scanner membaca kode sumber, bukan merender tampilan di HP/browser asli. Bug seperti tombol ketutup "
            "header di layar 360px, modal macet di Safari iOS, atau animasi patah-patah wajib dicek manual di browser."
        ),
    },
    {
        "title": "Integrasi Pihak Ketiga Live (Payment Gateway, Email, WhatsApp, OAuth)",
        "detail": (
            "Alat tidak mengirim transaksi sungguhan ke Midtrans/Xendit/Stripe, server SMTP, atau Google Login. "
            "Kegagalan webhook, salah URL callback produksi, atau API key expired baru ketahuan saat dites live/sandbox."
        ),
    },
    {
        "title": "Aturan Bisnis Unik & Rumus Perhitungan Khusus Milik Pemilik Repo",
        "detail": (
            "Hanya pemilik proyek yang tahu persis aturan diskon khusus, pajak, ongkir bertingkat, atau alur persetujuan "
            "(approval) spesifik. Alat bisa menemukan bug teknis, tapi kesesuaian rumus bisnis tetap perlu dicocokkan manual."
        ),
    },
    {
        "title": "Race Condition & Beban Trafik Tinggi (Concurrency / Load)",
        "detail": (
            "Bug seperti dua pembeli checkout 1 stok terakhir di detik yang sama atau server melambat saat 500 user "
            "login bersamaan tidak bisa dipastikan 100% hanya dari pembacaan kode statis."
        ),
    },
    {
        "title": "Konfigurasi Server Produksi, DNS, SSL & Firewall",
        "detail": (
            "Pengaturan di luar repositori (permission folder server, cron job aktif/tidak, backup otomatis DB, "
            "rate-limit Cloudflare/Nginx) berada di luar jangkauan file kode."
        ),
    },
]

FEATURE_DETECTORS = [
    {
        "key": "auth_roles",
        "label": "Autentikasi, Login & Hak Akses Role",
        "pattern": re.compile(r"(?i)\b(Auth::|middleware\s*\(\s*['\"]auth|NextAuth|useSession|jwt\.verify|bcrypt|Hash::check|hasRole|is_admin|role\s*===)\b"),
        "checks": [
            {
                "id": "QA-AUTH-IDOR",
                "category": "Keamanan Akses (IDOR)",
                "title": "Uji coba intip/ubah data milik akun lain lewat URL",
                "steps": "Login sebagai User A, catat URL detail/edit data (misal /orders/10). Login sebagai User B, lalu buka /orders/10 langsung di address bar.",
                "expected": "Sistem WAJIB menolak (403 Forbidden / 404), bukan menampilkan data milik User A.",
            },
            {
                "id": "QA-AUTH-ROLE",
                "category": "Hak Akses Admin",
                "title": "Uji coba buka halaman Admin menggunakan akun User biasa",
                "steps": "Login sebagai akun pelanggan/user biasa, lalu ketik langsung URL panel admin (misal /admin atau /dashboard/users).",
                "expected": "Otomatis ditolak atau diarahkan keluar — tidak boleh sekadar menyembunyikan tombol menu di tampilan.",
            },
        ],
    },
    {
        "key": "payment_checkout",
        "label": "Pembayaran, Keranjang & Transaksi",
        "pattern": re.compile(r"(?i)\b(midtrans|xendit|stripe|snap_token|checkout|payment|invoice|cart|keranjang|pembayaran)\b"),
        "checks": [
            {
                "id": "QA-PAY-DOUBLE",
                "category": "Transaksi & Pembayaran",
                "title": "Tes klik tombol 'Bayar / Checkout' berkali-kali dengan cepat",
                "steps": "Buka halaman checkout, lalu klik tombol submit/bayar 3x berturut-turut secepat mungkin (atau simulasi internet lambat di DevTools).",
                "expected": "Hanya terbuat 1 transaksi & stok hanya berkurang 1x (tombol otomatis loading/disabled saat diproses).",
            },
            {
                "id": "QA-PAY-EXPIRE",
                "category": "Webhook & Status Bayar",
                "title": "Simulasi pembayaran gagal, dibatalkan, atau kadaluarsa (sandbox)",
                "steps": "Lakukan pembayaran di mode Sandbox lalu batalkan/biarkan expired. Cek apakah status order & stok produk kembali normal.",
                "expected": "Status pesanan berubah jadi Dibatalkan/Expired dan stok yang sempat ditahan kembali seperti semula.",
            },
            {
                "id": "QA-PAY-TAMPER",
                "category": "Integritas Harga",
                "title": "Cek manipulasi harga/jumlah negatif lewat Inspect Element",
                "steps": "Coba ubah qty menjadi -5 atau 0, atau ubah input harga tersembunyi (jika ada) di form keranjang/checkout.",
                "expected": "Backend menolak angka negatif/nol dan selalu menghitung total harga dari database, bukan dari input browser.",
            },
        ],
    },
    {
        "key": "file_upload",
        "label": "Upload File / Gambar",
        "pattern": re.compile(r"(?i)(->store\(|->storeAs\(|move_uploaded_file|multer|type=['\"]file['\"]|FormData|upload)"),
        "checks": [
            {
                "id": "QA-UP-MALICIOUS",
                "category": "Upload File",
                "title": "Coba upload file bukan gambar (.php / .html / .exe) dan file ukuran besar (>10MB)",
                "steps": "Pada form upload foto/dokumen, coba ganti ekstensi atau unggah file .php / video 20MB.",
                "expected": "Aplikasi menolak dengan pesan error yang ramah dan tidak menyimpan file ke folder publik.",
            },
        ],
    },
    {
        "key": "external_comms",
        "label": "Email / Notifikasi / API Eksternal",
        "pattern": re.compile(r"(?i)\b(Mail::to|Notification::send|nodemailer|resend|fonnte|wablas|Http::post|axios\.post|fetch\()\b"),
        "checks": [
            {
                "id": "QA-EXT-FAIL",
                "category": "Integrasi Eksternal",
                "title": "Tes kondisi saat layanan eksternal (Email/WA/API) sedang lambat atau mati",
                "steps": "Uji fitur pengiriman notifikasi/email dengan kredensial salah sementara atau koneksi terputus.",
                "expected": "Aplikasi tidak langsung crash layar putih (500), melainkan menampilkan pesan jelas atau mencatat error dengan aman.",
            },
        ],
    },
    {
        "key": "forms_ui",
        "label": "Form Input & Tampilan Antarmuka",
        "pattern": re.compile(r"(?i)(<form\b|onSubmit|wire:submit|handleSubmit|@csrf)"),
        "checks": [
            {
                "id": "QA-UI-MOBILE",
                "category": "Tampilan & Responsif HP",
                "title": "Cek seluruh halaman utama di mode HP (lebar 360px - 390px)",
                "steps": "Buka DevTools -> Toggle Device Toolbar (iPhone SE / Android), lalu gulir setiap halaman, buka menu navbar, modal, dan tabel.",
                "expected": "Tidak ada teks terpotong, tidak ada scroll horizontal aneh, dan semua tombol mudah ditekan jempol.",
            },
            {
                "id": "QA-UI-EMPTY",
                "category": "Validasi Form & Edge Case",
                "title": "Submit form kosong, teks sangat panjang (500 huruf), dan karakter emoji/simbol",
                "steps": "Coba kirim form tanpa mengisi apa-apa, atau isi nama dengan teks sangat panjang serta simbol <script>alert(1)</script>.",
                "expected": "Muncul pesan validasi Bahasa Indonesia yang rapi, layout tidak jebol, dan tag <script> tidak tereksekusi.",
            },
        ],
    },
]


def scan_manual_qa(repo_root: Path) -> dict[str, Any]:
    detected_features: list[dict[str, Any]] = []
    checklist: list[dict[str, Any]] = []
    evidence_map: dict[str, list[str]] = {d["key"]: [] for d in FEATURE_DETECTORS}

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        if fpath.suffix.lower() not in {".php", ".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".py"} and rel.lower() not in {"composer.json", "package.json"}:
            continue
        text = read_text_safe(fpath)
        if not text:
            continue
        for det in FEATURE_DETECTORS:
            key = det["key"]
            if len(evidence_map[key]) >= 3:
                continue
            if det["pattern"].search(text):
                evidence_map[key].append(rel)

    for det in FEATURE_DETECTORS:
        files = evidence_map[det["key"]]
        if files:
            detected_features.append({"feature": det["label"], "sample_files": files})
            for chk in det["checks"]:
                item = dict(chk)
                item["triggered_by"] = files
                item["source"] = "auto"
                checklist.append(item)

    # Always include at least the baseline UX & Edge-Case check if no form detected
    if not any(c["id"] == "QA-UI-MOBILE" for c in checklist):
        checklist.append(
            {
                "id": "QA-BASELINE-FLOW",
                "category": "Alur Utama (Happy & Sad Path)",
                "title": "Jalankan seluruh alur fitur utama dari awal sampai akhir di browser nyata",
                "steps": "Uji setiap fitur utama menggunakan data normal, data kosong, dan data tidak valid di browser Chrome/HP.",
                "expected": "Tidak ada error di tab Console/Network DevTools dan semua pesan error mudah dipahami pengguna.",
                "triggered_by": ["(Pengecekan dasar untuk semua aplikasi)"],
                "source": "auto",
            }
        )

    return {
        "limitations": AUDIT_LIMITATIONS,
        "detected_features": detected_features,
        "checklist": checklist,
    }
