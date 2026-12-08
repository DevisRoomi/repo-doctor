"""Stage 1 Deterministic Resilience & Critical Stress-Test Signal Collector (Repo Doctor v4.1)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .scanners.common import is_test_or_docs_path, iter_repo_files, read_text_safe

EXTERNAL_CDN_RE = re.compile(
    r"https?://(?:cdn\.tailwindcss\.com|unpkg\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com|"
    r"fonts\.googleapis\.com|fonts\.bunny\.net|kit\.fontawesome\.com|ajax\.googleapis\.com)(?:/[^\s\"'<>]*)?",
    re.IGNORECASE,
)
PWA_SW_RE = re.compile(r"(serviceWorker\.register|vite-plugin-pwa|workbox|next-pwa|navigator\.onLine)", re.IGNORECASE)
OUTBOUND_HTTP_RE = re.compile(
    r"\b(?:Http::(?:get|post|put|patch|delete|withHeaders|withToken)\b|fetch\s*\(|axios\.(?:get|post|put|delete)\s*\(|"
    r"curl_exec\s*\(|requests\.(?:get|post)\s*\(|httpx\.(?:get|post|AsyncClient)\b)"
)
HTTP_TIMEOUT_RE = re.compile(r"\b(?:timeout\s*\(|timeout\s*[=:]|AbortController\b|signal\s*:|retry\s*\(|CURLOPT_TIMEOUT\b)", re.IGNORECASE)
CONCURRENCY_GUARD_RE = re.compile(r"(?:\bDB::transaction\b|\blockForUpdate\b|\bsharedLock\b|\$transaction\b|\bSELECT[\s\S]{0,40}FOR\s+UPDATE\b|\bidempotency\b)", re.IGNORECASE)
TRANSACTIONAL_CODE_RE = re.compile(r"\b(checkout|payment|pembayaran|saldo|balance|stock|stok|wallet|order|pesanan)\b", re.IGNORECASE)
RATE_LIMIT_RE = re.compile(r"(?:\bthrottle:|\bRateLimiter::for\b|\bexpress-rate-limit\b|\brateLimit\s*\(|@limiter\.limit\b|\bslowapi\b|\bThrottleRequests\b)", re.IGNORECASE)
LAZY_LOADING_RE = re.compile(r"(loading\s*=\s*['\"]lazy['\"]|React\.lazy\s*\(|next/dynamic|defineAsyncComponent)", re.IGNORECASE)
PAGINATION_RE = re.compile(r"(->paginate\s*\(|->simplePaginate\s*\(|->cursorPaginate\s*\(|\blimit\s*\(|\btake\s*\()", re.IGNORECASE)

SCAN_EXTS = {
    ".php", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte", ".astro",
    ".html", ".htm", ".py", ".dart", ".go", ".json", ".css",
}


def scan_resilience_signals(repo_root: Path, active_stacks: set[str]) -> dict[str, Any]:
    """Collects factual code signals to answer critical real-world stress-test questions."""
    external_cdns: list[str] = []
    cdn_files: set[str] = set()
    has_service_worker = False
    has_pwa_manifest = False

    outbound_http_files: set[str] = set()
    outbound_with_timeout = False

    transactional_files: set[str] = set()
    has_concurrency_guard = False

    has_rate_limit = False
    has_lazy_loading = False
    has_pagination = False

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        if is_test_or_docs_path(rel):
            continue
        name_low = fpath.name.lower()
        if name_low in {"manifest.webmanifest", "site.webmanifest"} or (name_low == "manifest.json" and "public" in lower):
            has_pwa_manifest = True
        if name_low in {"sw.js", "service-worker.js", "serviceworker.js"}:
            has_service_worker = True

        ext = fpath.suffix.lower()
        if ext not in SCAN_EXTS and not lower.endswith(".blade.php"):
            continue
        text = read_text_safe(fpath)
        if not text:
            continue

        # 1. Offline / External CDN dependency
        if ext in {".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte", ".astro", ".css"} or lower.endswith(".blade.php"):
            for m in EXTERNAL_CDN_RE.finditer(text):
                url = m.group(0)
                if url not in external_cdns and len(external_cdns) < 15:
                    external_cdns.append(url)
                cdn_files.add(rel)

        if not has_service_worker and PWA_SW_RE.search(text):
            has_service_worker = True

        # 2. Outbound HTTP calls & timeout/fallback protection
        if ext in {".php", ".js", ".jsx", ".ts", ".tsx", ".py", ".dart", ".go"} and not lower.endswith(".blade.php"):
            if OUTBOUND_HTTP_RE.search(text):
                outbound_http_files.add(rel)
                if HTTP_TIMEOUT_RE.search(text):
                    outbound_with_timeout = True

        # 3. Concurrency / Transaction safety
        if ext in {".php", ".ts", ".js", ".py", ".go"} and not lower.endswith(".blade.php"):
            if TRANSACTIONAL_CODE_RE.search(lower) or TRANSACTIONAL_CODE_RE.search(text[:2000]):
                if len(transactional_files) < 15:
                    transactional_files.add(rel)
            if CONCURRENCY_GUARD_RE.search(text):
                has_concurrency_guard = True

        # 4. Rate limiting, lazy loading, pagination
        if not has_rate_limit and RATE_LIMIT_RE.search(text):
            has_rate_limit = True
        if not has_lazy_loading and LAZY_LOADING_RE.search(text):
            has_lazy_loading = True
        if not has_pagination and PAGINATION_RE.search(text):
            has_pagination = True

    is_web_app = bool(
        active_stacks
        & {"laravel", "php", "nextjs", "react", "vue", "svelte", "astro", "javascript", "typescript", "nodejs", "express", "python"}
    ) or bool(cdn_files)

    return {
        "is_web_app": is_web_app,
        "has_service_worker": has_service_worker,
        "has_pwa_manifest": has_pwa_manifest,
        "external_cdn_count": len(external_cdns),
        "external_cdns": external_cdns[:8],
        "cdn_files": sorted(cdn_files)[:6],
        "outbound_http_count": len(outbound_http_files),
        "outbound_http_files": sorted(outbound_http_files)[:6],
        "outbound_with_timeout": outbound_with_timeout,
        "transactional_files_count": len(transactional_files),
        "has_concurrency_guard": has_concurrency_guard,
        "has_rate_limit": has_rate_limit,
        "has_lazy_loading": has_lazy_loading,
        "has_pagination": has_pagination,
    }
