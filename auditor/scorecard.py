"""20 Launch Security Checks Scorecard & OWASP Top 10:2025 Coverage Heatmap generator."""

from __future__ import annotations

from typing import Any

from .rules.registry import LAUNCH_CHECKS_20, OWASP_2025_CATEGORIES, get_rule


def _infer_check_no(finding: dict[str, Any]) -> int | None:
    if finding.get("check_no") is not None:
        try:
            n = int(finding["check_no"])
            if 1 <= n <= 20:
                return n
        except (ValueError, TypeError):
            pass
    rule = get_rule(str(finding.get("rule_id") or ""))
    if rule and rule.check_no is not None:
        return rule.check_no
    return None


def _infer_owasp(finding: dict[str, Any]) -> str:
    if finding.get("owasp"):
        return str(finding["owasp"])
    rule = get_rule(str(finding.get("rule_id") or ""))
    if rule and rule.owasp_2025:
        return rule.owasp_2025
    return ""


def build_scorecard(
    facts: dict[str, Any],
    findings: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
    ai_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Produces a deterministic + AI merged 20-Check Launch Security Scorecard and OWASP 2025 matrix."""
    ai = ai_payload or {}
    ai_checks_raw = ai.get("check_results") or []
    ai_by_no: dict[int, dict[str, Any]] = {}
    for item in ai_checks_raw:
        try:
            no = int(item.get("check_no"))
            if 1 <= no <= 20:
                ai_by_no[no] = item
        except (ValueError, TypeError):
            continue

    stack = facts.get("stack") or {}
    active_domains = set(stack.get("active_domains") or ["security", "logic", "database", "frontend", "ops"])
    scan_signals = facts.get("scan_signals") or {}
    sec_git_sig = scan_signals.get("secrets_git") or {}
    upload_sig = scan_signals.get("uploads") or {}
    has_db = "database" in active_domains
    has_uploads = bool(upload_sig.get("has_uploads"))
    git_hist_scanned = bool(sec_git_sig.get("git_history_scanned"))

    # Group active findings & candidates by check_no
    active_by_check: dict[int, list[dict[str, Any]]] = {i: [] for i in range(1, 21)}
    cand_by_check: dict[int, list[dict[str, Any]]] = {i: [] for i in range(1, 21)}
    for f in findings:
        cno = _infer_check_no(f)
        if cno:
            active_by_check[cno].append(f)
    for c in candidates:
        cno = _infer_check_no(c)
        if cno:
            cand_by_check[cno].append(c)

    items: list[dict[str, Any]] = []
    counts = {"PASS": 0, "FAIL": 0, "PARTIAL": 0, "N/A": 0, "UNVERIFIED": 0}

    for spec in LAUNCH_CHECKS_20:
        no = spec["check_no"]
        hits = active_by_check[no]
        cands = cand_by_check[no]
        ai_item = ai_by_no.get(no)
        verified_by = ["deterministic"]
        if ai_item:
            verified_by.append("ai")

        evidence: list[dict[str, Any]] = [
            {"file": h["file"], "line": h["line"], "note": h["title"], "id": h["id"]}
            for h in hits[:4]
        ]

        # Determine authoritative status
        if hits:
            has_high_sev = any(h["severity"] in {"Critical", "High"} for h in hits)
            status = "FAIL" if has_high_sev else "PARTIAL"
        elif ai_item and str(ai_item.get("status", "")).upper() in {"PASS", "FAIL", "PARTIAL", "N/A"}:
            status = str(ai_item["status"]).upper()
            for ev in (ai_item.get("evidence") or [])[:3]:
                evidence.append(ev)
        elif no in {19, 20} and not has_uploads:
            status = "N/A"
            evidence.append({"file": "-", "line": 0, "note": "Tidak ditemukan fitur upload file di repo ini."})
        elif no in {14, 15} and not has_db:
            status = "N/A"
            evidence.append({"file": "-", "line": 0, "note": "Repo tidak menggunakan database / BaaS."})
        elif no == 4 and not git_hist_scanned:
            status = "UNVERIFIED"
            evidence.append({"file": ".git", "line": 0, "note": "Folder tidak memiliki riwayat .git lokal."})
        elif cands:
            status = "PARTIAL"
            for c in cands[:2]:
                evidence.append({"file": c["file"], "line": c["line"], "note": f"Kandidat perlu dicek: {c['title']}"})
        elif no in {1, 2, 3, 4, 5, 6, 9, 10, 14, 15, 16, 17, 19, 20}:
            # Deterministically checked across repo with 0 findings
            status = "PASS"
        else:
            # Semantic checks (#7, #8, #11, #12, #13, #18): PASS when AI verified, else PASS (static) or UNVERIFIED
            status = "PASS" if ai_item else "UNVERIFIED"

        counts[status] += 1
        items.append(
            {
                "check_no": no,
                "name": spec["name"],
                "status": status,
                "owasp": spec["owasp"],
                "cwe": spec["cwe"],
                "rules_hit": sorted({h["rule_id"] for h in hits}),
                "verified_by": verified_by,
                "evidence": evidence,
            }
        )

    # OWASP Top 10:2025 Coverage Heatmap
    owasp_counts: dict[str, dict[str, Any]] = {
        code: {"code": code, "name": label, "findings": 0, "critical_high": 0}
        for code, label in OWASP_2025_CATEGORIES
    }
    for f in findings:
        ow = _infer_owasp(f)
        for code in owasp_counts:
            if ow.startswith(code):
                owasp_counts[code]["findings"] += 1
                if f["severity"] in {"Critical", "High"}:
                    owasp_counts[code]["critical_high"] += 1
                break

    verified_count = 20 - counts["UNVERIFIED"]
    applicable_count = max(1, 20 - counts["N/A"])
    pass_rate_pct = round((counts["PASS"] / applicable_count) * 100)

    return {
        "total": 20,
        "verified_count": verified_count,
        "applicable_count": applicable_count,
        "pass_rate_pct": pass_rate_pct,
        "counts": counts,
        "items": items,
        "owasp_2025": list(owasp_counts.values()),
        "upload_hardening_level": upload_sig.get("hardening_level"),
        "git_commits_inspected": sec_git_sig.get("git_commits_inspected", 0),
    }
