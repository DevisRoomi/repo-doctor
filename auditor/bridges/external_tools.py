"""Optional zero-lock-in bridges to gitleaks, semgrep, and trivy (used ONLY if installed on PATH and enabled)."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from ..scanners.common import make_finding, mask_secret


def detect_available_external_tools() -> dict[str, bool]:
    return {
        "gitleaks": bool(shutil.which("gitleaks")),
        "semgrep": bool(shutil.which("semgrep")),
        "trivy": bool(shutil.which("trivy")),
    }


def _run_gitleaks(repo_root: Path) -> list[dict[str, Any]]:
    if not shutil.which("gitleaks"):
        return []
    out: list[dict[str, Any]] = []
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        rep_path = Path(tf.name)
    try:
        subprocess.run(
            ["gitleaks", "detect", "--source", str(repo_root), "--report-format", "json", "--report-path", str(rep_path), "--no-banner"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if rep_path.exists():
            raw = rep_path.read_text(encoding="utf-8", errors="replace").strip()
            items = json.loads(raw) if raw else []
            for item in items[:15]:
                secret_val = str(item.get("Secret") or "")
                out.append(
                    make_finding(
                        rule_id=f"EXT-GITLEAKS-{str(item.get('RuleID') or 'SECRET').upper()}",
                        domain="security",
                        severity="Critical",
                        priority="P0",
                        confidence="High",
                        check_no=4,
                        owasp="A04:2025 Cryptographic Failures",
                        cwe="CWE-798",
                        title=f"[Gitleaks] Secret terdeteksi: {item.get('Description') or item.get('RuleID')}",
                        file=str(item.get("File") or "(git)"),
                        line=int(item.get("StartLine") or 1),
                        snippet=f"Match: {mask_secret(secret_val)} (commit: {str(item.get('Commit') or '')[:8]})",
                        why_it_matters="Gitleaks mendeteksi kredensial/secret yang terekspos di file atau riwayat Git.",
                        fix_recommendation="Segera cabut (revoke) secret yang bocor, rotasi kunci baru, dan bersihkan dari riwayat Git.",
                        source="external-gitleaks",
                    )
                )
    except Exception:
        pass
    finally:
        try:
            rep_path.unlink(missing_ok=True)
        except OSError:
            pass
    return out


def _run_semgrep(repo_root: Path) -> list[dict[str, Any]]:
    if not shutil.which("semgrep"):
        return []
    out: list[dict[str, Any]] = []
    sev_map = {"ERROR": ("High", "P1"), "WARNING": ("Medium", "P2"), "INFO": ("Low", "P3")}
    try:
        res = subprocess.run(
            ["semgrep", "scan", "--config", "auto", "--json", "--quiet", str(repo_root)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        data = json.loads(res.stdout or "{}")
        for r in (data.get("results") or [])[:25]:
            extra = r.get("extra") or {}
            sev, prio = sev_map.get(str(extra.get("severity", "WARNING")).upper(), ("Medium", "P2"))
            rel = str(r.get("path") or "").replace("\\", "/")
            try:
                rel = Path(rel).resolve().relative_to(repo_root.resolve()).as_posix()
            except Exception:
                pass
            out.append(
                make_finding(
                    rule_id=f"EXT-SEMGREP-{str(r.get('check_id') or 'RULE').split('.')[-1].upper()}",
                    domain="security",
                    severity=sev,
                    priority=prio,
                    confidence="Medium",
                    title=f"[Semgrep] {str(extra.get('message') or r.get('check_id') or 'Temuan Semgrep')[:120]}",
                    file=rel or "(repo)",
                    line=int((r.get("start") or {}).get("line") or 1),
                    snippet=str(extra.get("lines") or ""),
                    why_it_matters=str(extra.get("message") or "Temuan analisis AST Semgrep."),
                    fix_recommendation="Tinjau pola kode yang ditandai Semgrep dan terapkan praktik aman sesuai rule terkait.",
                    source="external-semgrep",
                )
            )
    except Exception:
        pass
    return out


def _run_trivy(repo_root: Path) -> list[dict[str, Any]]:
    if not shutil.which("trivy"):
        return []
    out: list[dict[str, Any]] = []
    sev_map = {"CRITICAL": ("Critical", "P0"), "HIGH": ("High", "P1"), "MEDIUM": ("Medium", "P2"), "LOW": ("Low", "P3")}
    try:
        res = subprocess.run(
            ["trivy", "fs", "--scanners", "vuln,misconfig", "--format", "json", "--quiet", str(repo_root)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        data = json.loads(res.stdout or "{}")
        for target_block in data.get("Results") or []:
            target_file = str(target_block.get("Target") or "(deps)")
            for v in (target_block.get("Vulnerabilities") or [])[:15]:
                sev, prio = sev_map.get(str(v.get("Severity", "MEDIUM")).upper(), ("Medium", "P2"))
                if sev in {"Low", "Info"}:
                    continue
                out.append(
                    make_finding(
                        rule_id=f"EXT-TRIVY-{v.get('VulnerabilityID', 'CVE')}",
                        domain="ops",
                        severity=sev,
                        priority=prio,
                        confidence="High",
                        owasp="A03:2025 Software Supply Chain Failures",
                        title=f"[Trivy] {v.get('PkgName')} ({v.get('InstalledVersion')}) rentan {v.get('VulnerabilityID')}",
                        file=target_file,
                        line=1,
                        snippet=f"{v.get('PkgName')} {v.get('InstalledVersion')} -> Fix: {v.get('FixedVersion') or 'cek advisory'}",
                        why_it_matters=str(v.get("Title") or "Kerentanan CVE terdeteksi pada library pihak ketiga."),
                        fix_recommendation=f"Upgrade paket `{v.get('PkgName')}` ke versi `{v.get('FixedVersion') or 'terbaru'}`.",
                        source="external-trivy",
                    )
                )
    except Exception:
        pass
    return out


def run_external_bridges(repo_root: Path, enabled: bool = False) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    avail = detect_available_external_tools()
    if not enabled:
        return [], {"enabled": False, "available": avail, "ran": []}
    findings: list[dict[str, Any]] = []
    ran: list[str] = []
    if avail["gitleaks"]:
        ran.append("gitleaks")
        findings.extend(_run_gitleaks(repo_root))
    if avail["semgrep"]:
        ran.append("semgrep")
        findings.extend(_run_semgrep(repo_root))
    if avail["trivy"]:
        ran.append("trivy")
        findings.extend(_run_trivy(repo_root))
    return findings, {"enabled": True, "available": avail, "ran": ran}
