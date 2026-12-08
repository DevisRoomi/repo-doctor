"""Deep pack for TypeScript, Next.js (App Router / Server Actions), Express, NestJS, and Tailwind hygiene (strictly gated)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..common import (
    extract_snippet,
    is_generated_file,
    is_test_or_docs_path,
    iter_repo_files,
    make_finding,
    read_text_safe,
)

TS_ANY_RE = re.compile(r"(?::\s*any\b|\bas\s+any\b|<any>)")
TS_IGNORE_RE = re.compile(r"@ts-(?:ignore|nocheck)\b")
NEXT_SERVER_ACTION_RE = re.compile(r"""['"]use server['"]""")
NEXT_ROUTE_MUTATION_RE = re.compile(r"export\s+async\s+function\s+(POST|PUT|PATCH|DELETE)\s*\(")
EXPRESS_APP_RE = re.compile(r"\bexpress\s*\(\s*\)")
AUTH_HINT_RE = re.compile(r"(?i)(getServerSession|auth\(|currentUser|getSession|verifyToken|requireAuth|jwt\.verify|supabase\.auth\.getUser|cookies\(\)|headers\(\))")
TAILWIND_XS_USAGE_RE = re.compile(r"\bxs:[a-zA-Z0-9\[\]_-]+")


def scan_node_next_express(repo_root: Path, active_stacks: set[str]) -> list[dict[str, Any]]:
    """Deep TypeScript / Next.js / Express scanner. Runs ONLY when JS/TS/Node stacks are active."""
    if not (active_stacks & {"typescript", "javascript", "nodejs", "nextjs", "react", "express", "nestjs"}):
        return []

    findings: list[dict[str, Any]] = []
    seen_rules: dict[str, int] = {}

    def _cap(rule_id: str, limit: int = 3) -> bool:
        cnt = seen_rules.get(rule_id, 0)
        if cnt >= limit:
            return True
        seen_rules[rule_id] = cnt + 1
        return False

    ts_any_count = 0
    ts_any_sample: tuple[str, int, str] | None = None
    xs_usage_count = 0
    xs_sample: tuple[str, int, str] | None = None
    tailwind_cfg_has_xs = False
    has_tailwind_cfg = False

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        name = fpath.name.lower()
        ext = fpath.suffix.lower()
        if is_generated_file(rel) or is_test_or_docs_path(rel):
            continue

        if name.startswith("tailwind.config."):
            has_tailwind_cfg = True
            cfg_txt = read_text_safe(fpath) or ""
            if re.search(r"""['"]?xs['"]?\s*:""", cfg_txt):
                tailwind_cfg_has_xs = True
            continue

        if ext not in {".ts", ".tsx", ".js", ".jsx", ".mjs"}:
            continue
        txt = read_text_safe(fpath)
        if not txt:
            continue
        lines = txt.splitlines()

        # 1. Next.js Server Actions / App Router Route Handlers missing auth check (Check #11)
        if "nextjs" in active_stacks:
            is_action = bool(NEXT_SERVER_ACTION_RE.search(txt))
            m_route = NEXT_ROUTE_MUTATION_RE.search(txt) if "/api/" in lower else None
            if (is_action or m_route) and not AUTH_HINT_RE.search(txt):
                # Skip public auth/webhook endpoints
                if not any(pub in lower for pub in ("login", "register", "signup", "webhook", "callback", "contact", "auth/")):
                    ln = txt.count("\n", 0, m_route.start()) + 1 if m_route else 1
                    if not _cap("NEXT-ACTION-NO-AUTH", 3):
                        kind = f"Route Handler {m_route.group(1)}" if m_route else "Server Action ('use server')"
                        findings.append(
                            make_finding(
                                rule_id="NEXT-ACTION-NO-AUTH",
                                domain="security",
                                severity="High",
                                priority="P1",
                                confidence="Medium",
                                check_no=11,
                                owasp="A01:2025 Broken Access Control",
                                cwe="CWE-306",
                                title=f"Next.js {kind} tidak terlihat memverifikasi sesi/autentikasi user",
                                file=rel,
                                line=ln,
                                snippet=extract_snippet(lines, ln, radius=3),
                                why_it_matters=(
                                    "Server Actions dan API Route Next.js adalah endpoint HTTP publik yang bisa dipanggil langsung lewat cURL/Postman "
                                    "tanpa lewat tombol UI. Wajib selalu cek sesi user di sisi server."
                                ),
                                why_technical=f"Next.js {kind} lacks visible server-side session/auth verification (CWE-306).",
                                fix_recommendation="Panggil `const session = await auth()` (atau `supabase.auth.getUser()`) di awal fungsi dan tolak jika null.",
                                fix_code="const session = await auth();\nif (!session?.user) throw new Error('Unauthorized');",
                            )
                        )

        # 2. Express app missing helmet() security headers & rate limiter
        if "express" in active_stacks and EXPRESS_APP_RE.search(txt):
            low_t = txt.lower()
            if "helmet" not in low_t and not _cap("EXPRESS-NO-HELMET", 1):
                m_ex = EXPRESS_APP_RE.search(txt)
                ln = txt.count("\n", 0, m_ex.start()) + 1 if m_ex else 1
                findings.append(
                    make_finding(
                        rule_id="EXPRESS-NO-HELMET",
                        domain="security",
                        severity="Medium",
                        priority="P2",
                        confidence="High",
                        check_no=5,
                        owasp="A02:2025 Security Misconfiguration",
                        cwe="CWE-693",
                        title="Server Express belum memasang middleware helmet() untuk HTTP Security Headers",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=(
                            "Tanpa `helmet()`, Express membocorkan header `X-Powered-By: Express` dan tidak menyetel proteksi dasar "
                            "terhadap clickjacking, MIME sniffing, dan XSS."
                        ),
                        fix_recommendation="Instal dan pasang `app.use(helmet())` serta `express-rate-limit` pada endpoint login/API.",
                        fix_code="import helmet from 'helmet';\napp.use(helmet());",
                    )
                )

        # 3. TypeScript type-safety erosion: @ts-ignore / @ts-nocheck and excessive `any`
        if ext in {".ts", ".tsx"} and "typescript" in active_stacks:
            m_ign = TS_IGNORE_RE.search(txt)
            if m_ign and not _cap("TS-IGNORE-ABUSE", 2):
                ln = txt.count("\n", 0, m_ign.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="TS-IGNORE-ABUSE",
                        domain="logic",
                        severity="Low",
                        priority="P3",
                        confidence="High",
                        pillar="vibe_code",
                        title=f"Penggunaan {m_ign.group(0)} mematikan pemeriksaan tipe TypeScript",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Menyembunyikan error TypeScript dengan `@ts-ignore` / `@ts-nocheck` sering membuat bug `undefined is not a function` baru meledak di produksi.",
                        fix_recommendation="Perbaiki definisi tipe atau gunakan `@ts-expect-error` disertai alasan jelas.",
                    )
                )
            anys = list(TS_ANY_RE.finditer(txt))
            if anys:
                ts_any_count += len(anys)
                if ts_any_sample is None:
                    ln = txt.count("\n", 0, anys[0].start()) + 1
                    ts_any_sample = (rel, ln, extract_snippet(lines, ln))

        # 4. Tailwind undefined `xs:` breakpoint trap (learned directly from real-world portfolio audit!)
        if ext in {".tsx", ".jsx", ".vue", ".svelte"}:
            xs_hits = list(TAILWIND_XS_USAGE_RE.finditer(txt))
            if xs_hits:
                xs_usage_count += len(xs_hits)
                if xs_sample is None:
                    ln = txt.count("\n", 0, xs_hits[0].start()) + 1
                    xs_sample = (rel, ln, extract_snippet(lines, ln))

    if ts_any_count >= 15 and ts_any_sample:
        rel, ln, snip = ts_any_sample
        findings.append(
            make_finding(
                rule_id="TS-ANY-FLOOD",
                domain="logic",
                severity="Low",
                priority="P3",
                confidence="High",
                pillar="vibe_code",
                title=f"Terdapat {ts_any_count} pemakaian tipe 'any' di TypeScript (type-safety melemah)",
                file=rel,
                line=ln,
                snippet=snip,
                why_it_matters="Terlalu banyak `any` menghilangkan manfaat utama TypeScript untuk mencegah bug null/undefined sebelum deploy.",
                fix_recommendation="Ganti `any` secara bertahap dengan `unknown` + type guard atau interface/type eksplisit.",
            )
        )

    if has_tailwind_cfg and not tailwind_cfg_has_xs and xs_usage_count >= 3 and xs_sample:
        rel, ln, snip = xs_sample
        findings.append(
            make_finding(
                rule_id="VIBE-TAILWIND-UNDEFINED-XS",
                domain="frontend",
                severity="High",
                priority="P1",
                confidence="High",
                pillar="vibe_code",
                title=f"Class breakpoint 'xs:' dipakai {xs_usage_count}x tapi belum didefinisikan di tailwind.config!",
                file=rel,
                line=ln,
                snippet=snip,
                why_it_matters=(
                    "Tailwind CSS v3 default dimulai dari `sm:` (640px). Tanpa `screens: { xs: '420px' }` di `tailwind.config`, "
                    "seluruh elemen `hidden xs:flex` / `hidden xs:inline-flex` akan tersembunyi PERMANEN di semua ukuran layar!"
                ),
                fix_recommendation="Tambahkan `screens: { xs: '420px' }` di dalam `theme.extend` pada `tailwind.config`.",
                fix_code="theme: {\n  extend: {\n    screens: { xs: '420px' },\n  },\n}",
            )
        )

    return findings
