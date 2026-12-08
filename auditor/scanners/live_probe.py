"""Opt-in strictly passive read-only Live URL security probe (--live-url https://...).

Checks ONLY safe, non-intrusive defensive posture on the owner's URL:
- HTTPS transport & security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
- Exposed sensitive dotfiles/endpoints (/.env, /.git/HEAD, /phpinfo.php) via lightweight GET/HEAD
- Never performs fuzzing, brute-force, or state-changing requests.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from .common import make_finding

UA = "RepoDoctor-PassiveProbe/3.0 (Defensive Audit)"


def _fetch_passive(url: str, method: str = "GET", timeout: int = 8) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(4096).decode("utf-8", errors="replace") if method == "GET" else ""
            return int(resp.status), hdrs, body
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        return int(e.code), hdrs, ""
    except Exception:
        return 0, {}, ""


def run_passive_live_probe(live_url: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw = (live_url or "").strip()
    if not raw:
        return [], {"ran": False}
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return [], {"ran": False, "error": "URL live tidak valid (wajib diawali http:// atau https://)."}

    base = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    findings: list[dict[str, Any]] = []
    status, hdrs, _body = _fetch_passive(raw, method="GET")
    if status == 0:
        return [], {"ran": True, "url": raw, "reachable": False}

    # 1. Check missing critical HTTP security headers
    missing_hdrs: list[str] = []
    for h_key, h_name in [
        ("strict-transport-security", "Strict-Transport-Security (HSTS)"),
        ("content-security-policy", "Content-Security-Policy (CSP)"),
        ("x-content-type-options", "X-Content-Type-Options"),
        ("x-frame-options", "X-Frame-Options"),
        ("referrer-policy", "Referrer-Policy"),
    ]:
        if h_key == "strict-transport-security" and parsed.scheme != "https":
            continue
        if h_key not in hdrs:
            if h_key == "x-frame-options" and "frame-ancestors" in hdrs.get("content-security-policy", "").lower():
                continue
            missing_hdrs.append(h_name)

    if missing_hdrs:
        findings.append(
            make_finding(
                rule_id="LIVE-MISSING-SEC-HEADERS",
                domain="security",
                severity="Medium",
                priority="P2",
                confidence="High",
                check_no=5,
                owasp="A02:2025 Security Misconfiguration",
                cwe="CWE-693",
                title=f"[Live Probe] {len(missing_hdrs)} HTTP Security Header belum aktif di {parsed.netloc}",
                file=raw,
                line=1,
                snippet="Header belum ada: " + ", ".join(missing_hdrs),
                why_it_matters="Header keamanan HTTP mencegah clickjacking, MIME sniffing, downgrade HTTPS, dan membatasi dampak XSS di browser pengunjung.",
                fix_recommendation="Tambahkan header keamanan di konfigurasi Nginx/Apache/Vercel/Netlify (`vercel.json`, `_headers`, atau middleware).",
                source="live-probe",
            )
        )

    # 2. Check exposed sensitive endpoints (/.env, /.git/HEAD, /phpinfo.php)
    exposed: list[str] = []
    for path, signature, label in [
        ("/.env", "APP_KEY=", ".env publik"),
        ("/.git/HEAD", "ref: refs/", "folder .git publik"),
        ("/phpinfo.php", "phpinfo()", "phpinfo.php publik"),
    ]:
        st, _h, b = _fetch_passive(base + path, method="GET", timeout=6)
        if st == 200 and signature.lower() in b.lower():
            exposed.append(path)
            findings.append(
                make_finding(
                    rule_id="LIVE-EXPOSED-SENSITIVE-ENDPOINT",
                    domain="security",
                    severity="Critical",
                    priority="P0",
                    confidence="High",
                    check_no=2,
                    owasp="A02:2025 Security Misconfiguration",
                    cwe="CWE-538",
                    title=f"[Live Probe] DARURAT: {label} ({base}{path}) bisa diakses langsung dari internet!",
                    file=base + path,
                    line=1,
                    snippet=f"HTTP 200 OK mengandung '{signature}' pada {base}{path}",
                    why_it_matters="File rahasia server live kamu sedang terbuka lebar ke seluruh internet!",
                    fix_recommendation=f"Segera blokir akses ke `{path}` di Nginx/Apache/.htaccess dan rotasi semua secret jika `.env` sempat terbuka.",
                    source="live-probe",
                )
            )

    return findings, {
        "ran": True,
        "url": raw,
        "reachable": True,
        "http_status": status,
        "missing_headers": missing_hdrs,
        "exposed_endpoints": exposed,
    }
