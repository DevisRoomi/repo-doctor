"""Dependency parser & read-only vulnerability auditor (composer audit / npm audit)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .common import make_finding


def _run_json_cmd(cmd: list[str], cwd: Path, timeout: int = 30) -> dict[str, Any] | None:
    try:
        res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
        out = (res.stdout or "").strip()
        if not out:
            return None
        return json.loads(out)
    except Exception:
        return None


def scan_dependencies(repo_root: Path) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    vulnerabilities: list[dict[str, Any]] = []
    summary: dict[str, Any] = {
        "composer_packages": 0,
        "npm_packages": 0,
        "composer_audit_ran": False,
        "npm_audit_ran": False,
    }

    composer_json = repo_root / "composer.json"
    if composer_json.exists():
        try:
            data = json.loads(composer_json.read_text(encoding="utf-8", errors="replace"))
            summary["composer_packages"] = len(data.get("require", {})) + len(data.get("require-dev", {}))
        except json.JSONDecodeError:
            pass

        if (repo_root / "composer.lock").exists() and shutil.which("composer"):
            summary["composer_audit_ran"] = True
            audit = _run_json_cmd(["composer", "audit", "--format=json", "--no-interaction"], repo_root)
            if audit and isinstance(audit.get("advisories"), dict):
                for pkg, advs in audit["advisories"].items():
                    for adv in advs:
                        sev_raw = str(adv.get("severity", "high")).capitalize()
                        sev = sev_raw if sev_raw in {"Critical", "High", "Medium", "Low"} else "High"
                        vulnerabilities.append(
                            {
                                "ecosystem": "Composer (PHP)",
                                "package": pkg,
                                "severity": sev,
                                "title": adv.get("title", "Security Advisory"),
                                "cve": adv.get("cve") or adv.get("advisoryId", ""),
                            }
                        )

    package_json = repo_root / "package.json"
    if package_json.exists():
        try:
            data = json.loads(package_json.read_text(encoding="utf-8", errors="replace"))
            summary["npm_packages"] = len(data.get("dependencies", {})) + len(data.get("devDependencies", {}))
        except json.JSONDecodeError:
            pass

        if (repo_root / "package-lock.json").exists() and shutil.which("npm"):
            summary["npm_audit_ran"] = True
            audit = _run_json_cmd(["npm", "audit", "--json"], repo_root)
            if audit and isinstance(audit.get("vulnerabilities"), dict):
                for pkg, info in audit["vulnerabilities"].items():
                    sev_raw = str(info.get("severity", "moderate")).lower()
                    sev_map = {"critical": "Critical", "high": "High", "moderate": "Medium", "low": "Low"}
                    sev = sev_map.get(sev_raw, "Medium")
                    via_list = info.get("via", [])
                    title = pkg
                    for v in via_list:
                        if isinstance(v, dict) and v.get("title"):
                            title = v["title"]
                            break
                    vulnerabilities.append(
                        {
                            "ecosystem": "npm (JS/TS)",
                            "package": pkg,
                            "severity": sev,
                            "title": title,
                            "cve": "",
                        }
                    )

    # Group severe vulns into actionable findings (cap to avoid noisy spam)
    crit_high = [v for v in vulnerabilities if v["severity"] in {"Critical", "High"}]
    if crit_high:
        sample = ", ".join(f"{v['package']} ({v['severity']})" for v in crit_high[:6])
        top_sev = "Critical" if any(v["severity"] == "Critical" for v in crit_high) else "High"
        findings.append(
            make_finding(
                rule_id="DEP-KNOWN-VULN",
                domain="security",
                severity=top_sev,
                priority="P0" if top_sev == "Critical" else "P1",
                title=f"Ditemukan {len(crit_high)} library dengan celah keamanan Critical/High",
                file="composer.lock / package-lock.json",
                line=1,
                snippet=f"Paket terdampak: {sample}",
                why_it_matters=(
                    "Library pihak ketiga yang sudah diketahui punya celah keamanan (CVE) adalah pintu masuk favorit "
                    "bot peretas otomatis di internet — mereka tidak perlu tahu kode aslimu untuk menyerang."
                ),
                fix_recommendation=(
                    "Perbarui paket yang terdampak ke versi aman terbaru menggunakan composer update atau npm audit fix, "
                    "lalu pastikan fitur aplikasi tetap berjalan normal."
                ),
                fix_code="# Untuk PHP/Laravel:\ncomposer update --with-all-dependencies\n# Untuk Node.js:\nnpm audit fix",
            )
        )

    return {
        "summary": summary,
        "vulnerabilities": vulnerabilities[:30],
        "findings": findings,
    }
