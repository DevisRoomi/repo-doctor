"""Objective scoring engine, AI+deterministic finding merger, and executive summary generator."""

from __future__ import annotations

from typing import Any

from .config import (
    DOMAIN_LABELS,
    DOMAIN_WEIGHTS,
    PRIORITY_ORDER,
    SEVERITY_ORDER,
    SEVERITY_PENALTIES,
    grade_from_score,
)


def _normalize_domain(raw: str) -> str:
    val = (raw or "").strip().lower()
    if val in DOMAIN_WEIGHTS:
        return val
    if "sec" in val or "auth" in val:
        return "security"
    if "db" in val or "data" in val or "perf" in val:
        return "database"
    if "front" in val or "ui" in val or "ux" in val or "ops" in val or "prod" in val:
        return "frontend"
    return "logic"


def _normalize_severity(raw: str) -> str:
    mapping = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "moderate": "Medium",
        "low": "Low",
        "info": "Info",
    }
    return mapping.get((raw or "").strip().lower(), "Medium")


def _normalize_priority(raw: str, severity: str) -> str:
    val = (raw or "").strip().upper()
    if val in PRIORITY_ORDER:
        return val
    fallback = {"Critical": "P0", "High": "P1", "Medium": "P2", "Low": "P3", "Info": "P3"}
    return fallback.get(severity, "P2")


def merge_and_score(
    facts: dict[str, Any],
    ai_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Merges deterministic findings with optional AI findings, filters false positives, and calculates scores."""
    ai = ai_payload or {}
    dismissed = set(ai.get("dismissed_deterministic_ids") or [])

    merged: list[dict[str, Any]] = []
    seen_loc_keys: set[tuple[str, int, str]] = set()

    # 1. Include AI findings first (higher fidelity & richer explanation)
    for idx, item in enumerate(ai.get("findings") or []):
        sev = _normalize_severity(item.get("severity", "Medium"))
        dom = _normalize_domain(item.get("domain", "logic"))
        prio = _normalize_priority(item.get("priority", ""), sev)
        fpath = str(item.get("file", "")).strip() or "(umum)"
        line_no = int(item.get("line") or 1)
        rule_id = str(item.get("rule_id") or f"AI-{idx + 1:03d}")
        fid = str(item.get("id") or f"AI-{idx + 1:03d}")
        loc_key = (fpath.lower(), line_no, dom)
        seen_loc_keys.add(loc_key)
        merged.append(
            {
                "id": fid,
                "rule_id": rule_id,
                "domain": dom,
                "severity": sev,
                "priority": prio,
                "title": str(item.get("title", "Temuan Audit")),
                "file": fpath,
                "line": line_no,
                "snippet": str(item.get("snippet") or item.get("evidence_snippet") or ""),
                "why_it_matters": str(item.get("why_it_matters", "")),
                "fix_recommendation": str(item.get("fix_recommendation", "")),
                "fix_code": str(item.get("fix_code", "")),
                "source": "ai",
            }
        )

    # 2. Append deterministic findings unless dismissed or duplicated at same file:line:domain
    for det in facts.get("deterministic_findings") or []:
        if det.get("id") in dismissed:
            continue
        dom = _normalize_domain(det.get("domain", "logic"))
        loc_key = (str(det.get("file", "")).lower(), int(det.get("line") or 1), dom)
        if loc_key in seen_loc_keys:
            continue
        seen_loc_keys.add(loc_key)
        sev = _normalize_severity(det.get("severity", "Medium"))
        merged.append(
            {
                **det,
                "domain": dom,
                "severity": sev,
                "priority": _normalize_priority(det.get("priority", ""), sev),
                "source": det.get("source", "deterministic"),
            }
        )

    # Sort by Priority (P0->P3) then Severity (Critical->Info)
    merged.sort(key=lambda x: (PRIORITY_ORDER.get(x["priority"], 9), SEVERITY_ORDER.get(x["severity"], 9), x["file"]))

    # Domain scoring
    domain_scores: dict[str, dict[str, Any]] = {}
    for dom, weight in DOMAIN_WEIGHTS.items():
        dom_findings = [f for f in merged if f["domain"] == dom]
        penalty = sum(SEVERITY_PENALTIES.get(f["severity"], 0) for f in dom_findings)
        score = max(0, 100 - penalty)
        domain_scores[dom] = {
            "key": dom,
            "label": DOMAIN_LABELS[dom],
            "weight_pct": int(weight * 100),
            "score": score,
            "grade": grade_from_score(score),
            "count": len(dom_findings),
        }

    overall_score = round(sum(domain_scores[d]["score"] * w for d, w in DOMAIN_WEIGHTS.items()))
    overall_grade = grade_from_score(overall_score)

    severity_counts = {k: 0 for k in ("Critical", "High", "Medium", "Low", "Info")}
    priority_counts = {k: 0 for k in ("P0", "P1", "P2", "P3")}
    for f in merged:
        severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1
        priority_counts[f["priority"]] = priority_counts.get(f["priority"], 0) + 1

    # Merge Manual QA checklist (auto + AI-enriched extra checks)
    manual_qa = dict(facts.get("manual_qa") or {})
    base_checklist = list(manual_qa.get("checklist") or [])
    extra_checks = ai.get("extra_manual_checks") or []
    for idx, chk in enumerate(extra_checks):
        base_checklist.append(
            {
                "id": str(chk.get("id") or f"QA-AI-{idx + 1:02d}"),
                "category": str(chk.get("category", "Skenario Khusus Repo (AI)")),
                "title": str(chk.get("title", "Uji manual skenario khusus")),
                "steps": str(chk.get("steps", "")),
                "expected": str(chk.get("expected", "")),
                "triggered_by": chk.get("triggered_by") or ["Analisis mendalam AI"],
                "source": "ai",
            }
        )
    manual_qa["checklist"] = base_checklist

    # Executive Summary (use AI custom summary if provided, else friendly auto-Indonesian summary)
    exec_summary = str(ai.get("executive_summary") or "").strip()
    if not exec_summary:
        p0 = priority_counts["P0"]
        p1 = priority_counts["P1"]
        if overall_score >= 90 and p0 == 0:
            exec_summary = (
                f"Kondisi kode sangat sehat (Skor {overall_score}/100, Grade {overall_grade}). "
                "Tidak ditemukan isu darurat P0 dari pemindaian otomatis. Tetap selesaikan checklist tes mandiri "
                "di bagian bawah sebelum rilis produksi."
            )
        elif p0 > 0:
            exec_summary = (
                f"Skor kesehatan repo saat ini {overall_score}/100 (Grade {overall_grade}). "
                f"Ada {p0} temuan darurat (P0) dan {p1} temuan penting (P1) yang sebaiknya dibereskan lebih dulu "
                "sebelum dipakai pengguna nyata. Mulai dari kartu berlabel merah (P0) di bawah."
            )
        else:
            exec_summary = (
                f"Skor kesehatan repo saat ini {overall_score}/100 (Grade {overall_grade}) dengan {len(merged)} catatan perbaikan. "
                "Tidak ada isu darurat P0, namun merapikan temuan P1–P2 akan membuat aplikasi jauh lebih aman dan cepat."
            )

    strengths = list(ai.get("strengths") or [])
    if not strengths:
        env_st = (facts.get("structure") or {}).get("env_status") or {}
        if env_st.get("has_gitignore"):
            strengths.append("Sudah memiliki file .gitignore untuk melindungi file lokal & sensitif.")
        if env_st.get("has_env_example"):
            strengths.append("Tersedia .env.example yang memudahkan setup di komputer lain.")
        if not env_st.get("env_tracked_in_git"):
            strengths.append("File .env rahasia tidak ikut ter-track di Git.")
        if severity_counts["Critical"] == 0:
            strengths.append("Tidak terdeteksi celah Critical dari pemindaian pola statis.")

    return {
        "overall_score": overall_score,
        "overall_grade": overall_grade,
        "domain_scores": domain_scores,
        "severity_counts": severity_counts,
        "priority_counts": priority_counts,
        "executive_summary": exec_summary,
        "strengths": strengths,
        "findings": merged,
        "dismissed_count": len(dismissed),
        "manual_qa": manual_qa,
        "audit_mode": str(ai.get("audit_mode") or ("ai" if ai_payload else "quick")),
    }
