"""File upload restriction & Upload Hardening Level 0-5 scanner pack (Checks #19 & #20)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..common import extract_snippet, is_test_or_docs_path, iter_repo_files, make_finding, read_text_safe

UPLOAD_TRIGGERS = re.compile(
    r"(->store(?:As|Publicly|PubliclyAs)?\s*\(|->move\s*\(|->file\s*\(|multer\s*\(|UploadFile\b|request\.files|MultipartFile)"
)
ORIG_NAME_RE = re.compile(r"(getClientOriginalName\s*\(\)|file\.originalname|filename\s*=\s*file\.filename)")


def scan_uploads(repo_root: Path, active_stacks: set[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    upload_files: list[str] = []
    hardening_signals = {
        "mime_or_ext_limit": False,
        "size_limit": False,
        "random_filename": False,
        "private_storage": False,
        "reencode_or_sanitize": False,
    }
    first_upload_sample: tuple[str, int, str] | None = None
    unrestricted_reported = False

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        ext = fpath.suffix.lower()
        if is_test_or_docs_path(rel) or ext not in {".php", ".js", ".ts", ".py", ".dart"}:
            continue
        txt = read_text_safe(fpath)
        if not txt or not UPLOAD_TRIGGERS.search(txt):
            continue
        lines = txt.splitlines()
        upload_files.append(rel)
        m_up = UPLOAD_TRIGGERS.search(txt)
        ln = txt.count("\n", 0, m_up.start()) + 1 if m_up else 1
        if first_upload_sample is None:
            first_upload_sample = (rel, ln, extract_snippet(lines, ln))

        low = txt.lower()
        has_mime = bool(re.search(r"(mimes:|mimetypes:|image\b|allowed_?extensions|filefilter|content_type|accept=)", low))
        has_size = bool(re.search(r"(max:\d+|filesize|limits\s*:\s*\{|max_?file_?size|content_length)", low))
        uses_orig_name = bool(ORIG_NAME_RE.search(txt))
        has_random = (not uses_orig_name) and bool(re.search(r"(->store\(|uuid|str::random|hashname|randombytes|secrets\.token)", low))
        has_private = bool(re.search(r"(['\"]local['\"]|['\"]private['\"]|storage_path|s3|signedurl)", low)) and "public_path(" not in low
        has_reencode = bool(re.search(r"(imagecreatefrom|intervention\\image|sharp\(|pillow|pil\.image|clamav|virustotal|dompurify|svg)", low))

        hardening_signals["mime_or_ext_limit"] |= has_mime
        hardening_signals["size_limit"] |= has_size
        hardening_signals["random_filename"] |= has_random
        hardening_signals["private_storage"] |= has_private
        hardening_signals["reencode_or_sanitize"] |= has_reencode

        # Check #19: Unrestricted upload or raw client filename
        if (uses_orig_name or (not has_mime and not has_size)) and not unrestricted_reported:
            unrestricted_reported = True
            reason = (
                "memakai nama file asli dari user (`getClientOriginalName`/`originalname`)"
                if uses_orig_name
                else "belum terlihat validasi batas ukuran (`max:`) dan tipe MIME (`mimes:`)"
            )
            findings.append(
                make_finding(
                    rule_id="SEC-UPLOAD-UNRESTRICTED",
                    domain="security",
                    severity="High",
                    priority="P1",
                    confidence="High",
                    check_no=19,
                    owasp="A06:2025 Insecure Design",
                    cwe="CWE-434",
                    title=f"Upload file berisiko: {reason}",
                    file=rel,
                    line=ln,
                    snippet=extract_snippet(lines, ln),
                    why_it_matters=(
                        "Tanpa pembatasan tipe MIME, ukuran file, dan penggantian nama acak, penyerang bisa mengunggah "
                        "file skrip berbahaya (.php/.svg/.html) atau memenuhi harddisk server dengan file raksasa."
                    ),
                    why_technical="Unrestricted file upload or user-controlled filename persistence (CWE-434).",
                    fix_recommendation="Batasi ekstensi & MIME asli (mis. `image|mimes:jpg,png,webp|max:2048`) dan selalu simpan dengan nama acak (UUID/hashName).",
                    fix_code="$request->validate([\n    'proof' => ['required', 'file', 'mimes:jpg,jpeg,png,webp', 'max:2048'],\n]);\n$path = $request->file('proof')->store('proofs', 'local');",
                )
            )

    level = sum(1 for v in hardening_signals.values() if v)
    # Check #20: Upload Hardening Level 0-5 (if repo accepts uploads and hardening < 3/5)
    if upload_files and level < 3 and first_upload_sample:
        rel, ln, snip = first_upload_sample
        missing = [k for k, v in hardening_signals.items() if not v]
        findings.append(
            make_finding(
                rule_id="SEC-UPLOAD-NO-HARDENING",
                domain="security",
                severity="Medium",
                priority="P2",
                confidence="Medium",
                check_no=20,
                owasp="A06:2025 Insecure Design",
                cwe="CWE-434",
                title=f"Hardening upload file masih Level {level}/5 (belum lengkap: {', '.join(missing[:3])})",
                file=rel,
                line=ln,
                snippet=snip,
                why_it_matters=(
                    "Penyerang sering menyamarkan skrip jahat atau malware di dalam ekstensi gambar/SVG. "
                    "Hardening berlapis (validasi MIME asli, nama acak, disk privat, re-encode gambar) mencegah file upload dieksekusi di server."
                ),
                why_technical=f"Upload hardening score {level}/5; missing controls: {', '.join(missing)} (CWE-434).",
                fix_recommendation=(
                    "Lengkapi mitigasi upload: simpan di disk privat (bukan public/), pakai nama acak, validasi MIME + ukuran, "
                    "dan re-encode gambar dengan Intervention/Sharp/Pillow (bonus: scan ClamAV untuk dokumen publik)."
                ),
            )
        )

    meta = {
        "has_uploads": bool(upload_files),
        "upload_files": upload_files[:10],
        "hardening_level": level if upload_files else None,
        "hardening_signals": hardening_signals,
    }
    return findings, meta
