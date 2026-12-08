"""Deep deterministic scanner v2 for JavaScript / TypeScript / Next.js / React / Vue / Svelte codebases."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .common import extract_snippet, is_generated_file, is_test_or_docs_path, iter_repo_files, make_finding, read_text_safe

DANGEROUS_HTML_RE = re.compile(
    r"(\bdangerouslySetInnerHTML\b|\binnerHTML\s*=|\bdocument\.write\s*\(|\binsertAdjacentHTML\s*\(|\bv-html\s*=|\{@html\b)"
)
PUBLIC_SECRET_RE = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD|SERVICE_ROLE|API_SECRET|DB_PASS|TOKEN)[A-Z0-9_]*\b"
)
PRISMA_RAW_UNSAFE_RE = re.compile(r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(")
CONSOLE_LOG_RE = re.compile(r"\bconsole\.log\s*\(")
RAW_IMG_RE = re.compile(r"<img\s+[^>]*src=")


def scan_jsts(repo_root: Path, is_nextjs: bool = False) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    console_total = 0
    console_sample: tuple[str, int, str] | None = None
    raw_img_hits = 0

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        ext = fpath.suffix.lower()
        lower = rel.lower()
        if is_generated_file(rel):
            continue
        if ext not in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".env", ".example"}:
            continue

        text = read_text_safe(fpath)
        if not text:
            continue
        lines = text.splitlines()

        # 1. Public env prefix leaking secret name (Check #1)
        for m in PUBLIC_SECRET_RE.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(
                make_finding(
                    rule_id="JSTS-PUBLIC-SECRET-ENV",
                    domain="security",
                    severity="Critical",
                    priority="P0",
                    confidence="High",
                    check_no=1,
                    owasp="A02:2025 Security Misconfiguration",
                    cwe="CWE-200",
                    title=f"Variabel sensitif '{m.group(0)}' memakai prefix publik (terbuka di browser!)",
                    file=rel,
                    line=line_no,
                    snippet=extract_snippet(lines, line_no),
                    why_it_matters=(
                        "Semua environment variable berawalan NEXT_PUBLIC_, VITE_, atau REACT_APP_ otomatis dibungkus "
                        "ke file JavaScript browser. Siapa pun tinggal klik kanan -> View Source untuk mencuri kunci ini."
                    ),
                    why_technical=f"Client-bundled public env prefix used for secret variable {m.group(0)} (CWE-200).",
                    fix_recommendation=(
                        "Hapus prefix NEXT_PUBLIC_/VITE_ dari variabel rahasia dan panggil API sensitif hanya dari "
                        "Server Component / API Route backend."
                    ),
                )
            )
            break

        if ext in {".env", ".example"} or is_test_or_docs_path(rel):
            continue

        # 2. XSS dangerouslySetInnerHTML / innerHTML / v-html / {@html} (Check #10)
        xss_hits = 0
        for m in DANGEROUS_HTML_RE.finditer(text):
            if xss_hits >= 3:
                break
            line_no = text.count("\n", 0, m.start()) + 1
            line_s = lines[line_no - 1]
            sanitized = "DOMPurify" in line_s or "sanitizeHtml" in line_s or "sanitize(" in line_s
            xss_hits += 1
            findings.append(
                make_finding(
                    rule_id="JSTS-DOM-XSS",
                    domain="security",
                    severity="Low" if sanitized else "High",
                    priority="P3" if sanitized else "P0",
                    confidence="Low" if sanitized else "High",
                    check_no=10,
                    owasp="A05:2025 Injection",
                    cwe="CWE-79",
                    title=(
                        f"Penggunaan {m.group(1).strip()} (terdeteksi sanitizer — perlu verifikasi)"
                        if sanitized
                        else f"Penggunaan {m.group(1).strip()} berisiko Cross-Site Scripting (XSS)"
                    ),
                    file=rel,
                    line=line_no,
                    snippet=extract_snippet(lines, line_no),
                    why_it_matters=(
                        "Menyuntikkan HTML mentah langsung ke DOM memungkinkan skrip jahat berjalan di browser pengguna "
                        "(bisa mencuri token login di localStorage/cookie)."
                    ),
                    why_technical=f"Raw HTML injection sink '{m.group(1).strip()}' (CWE-79).",
                    fix_recommendation=(
                        "Render teks biasa tanpa raw HTML. Jika wajib HTML dinamis, sanitasi dulu menggunakan DOMPurify."
                    ),
                    fix_code="import DOMPurify from 'dompurify';\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />",
                )
            )

        # 3. Prisma $queryRawUnsafe / $executeRawUnsafe (Check #9)
        for m in PRISMA_RAW_UNSAFE_RE.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(
                make_finding(
                    rule_id="SEC-PRISMA-RAW-UNSAFE",
                    domain="security",
                    severity="Critical",
                    priority="P0",
                    confidence="High",
                    check_no=9,
                    owasp="A05:2025 Injection",
                    cwe="CWE-89",
                    title="Penggunaan Prisma $queryRawUnsafe / $executeRawUnsafe (rawan SQL Injection)",
                    file=rel,
                    line=line_no,
                    snippet=extract_snippet(lines, line_no),
                    why_it_matters=(
                        "Method Unsafe pada Prisma menerima string SQL mentah tanpa parameterized tagged template, "
                        "sehingga sangat rentan terhadap SQL Injection jika menerima input user."
                    ),
                    why_technical="Prisma raw unsafe SQL execution API invoked (CWE-89).",
                    fix_recommendation="Ganti dengan tagged template prisma.$queryRaw`SELECT ... WHERE id = ${id}` yang otomatis aman.",
                    fix_code="const rows = await prisma.$queryRaw`SELECT * FROM users WHERE id = ${userId}`;",
                )
            )
            break

        # 4. Excessive console.log counter
        c_matches = list(CONSOLE_LOG_RE.finditer(text))
        if c_matches:
            console_total += len(c_matches)
            if console_sample is None:
                ln = text.count("\n", 0, c_matches[0].start()) + 1
                console_sample = (rel, ln, extract_snippet(lines, ln))

        # 5. Next.js raw <img> hint
        if is_nextjs and ext in {".tsx", ".jsx"} and raw_img_hits < 2:
            m_img = RAW_IMG_RE.search(text)
            if m_img:
                raw_img_hits += 1
                line_no = text.count("\n", 0, m_img.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="NEXT-RAW-IMG",
                        domain="frontend",
                        severity="Low",
                        priority="P3",
                        confidence="High",
                        title="Menggunakan tag <img> mentah alih-alih next/image (<Image>)",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Tag <img> biasa tidak otomatis mengompres ukuran gambar ke WebP/AVIF atau lazy-loading, "
                            "sehingga performa LCP (kecepatan muat halaman) kurang maksimal."
                        ),
                        fix_recommendation="Ganti dengan komponen <Image> dari 'next/image' untuk optimasi otomatis.",
                        fix_code="import Image from 'next/image';\n<Image src=\"/hero.png\" alt=\"Hero\" width={800} height={500} />",
                    )
                )

    if console_total >= 15 and console_sample:
        rel, ln, snip = console_sample
        findings.append(
            make_finding(
                rule_id="JSTS-CONSOLE-FLOOD",
                domain="logic",
                severity="Low",
                priority="P3",
                confidence="High",
                title=f"Terdapat {console_total} pemanggilan console.log() tertinggal di kode",
                file=rel,
                line=ln,
                snippet=snip,
                why_it_matters=(
                    "Banyaknya console.log di produksi mengotori DevTools browser dan kadang tidak sengaja "
                    "mencetak data sensitif user atau respons API internal ke layar."
                ),
                fix_recommendation="Bersihkan console.log debugging sebelum deploy produksi atau gunakan logger terstruktur.",
            )
        )

    return findings
