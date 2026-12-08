"""Audit Diff Engine: compares current findings against the previous report snapshot (v1 -> v2 -> v3)."""

from __future__ import annotations

import re
from typing import Any


def _finding_fingerprint(f: dict[str, Any]) -> str:
    """Stable finding fingerprint tolerant to small line-number shifts after code edits."""
    rule = str(f.get("rule_id") or "").strip().upper()
    fpath = str(f.get("file") or "").strip().lower().replace("\\", "/")
    title_norm = re.sub(r"[^a-z0-9]+", " ", str(f.get("title") or "").lower()).strip()[:48]
    if rule and not rule.startswith("AI-"):
        return f"{rule}|{fpath}"
    return f"{fpath}|{f.get('domain', '')}|{title_norm}"


def compute_audit_diff(
    current_findings: list[dict[str, Any]],
    current_score: int,
    current_grade: str,
    previous_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not previous_snapshot:
        return {
            "has_previous": False,
            "prev_title": "",
            "prev_score": None,
            "prev_grade": "",
            "prev_commit": "",
            "score_delta": 0,
            "fixed": [],
            "new_or_regressed": [],
            "still_open": [],
            "counts": {"fixed": 0, "new": 0, "still_open": len(current_findings)},
        }

    prev_findings = previous_snapshot.get("findings") or []
    prev_map: dict[str, dict[str, Any]] = {}
    for pf in prev_findings:
        fp = _finding_fingerprint(pf)
        if fp not in prev_map:
            prev_map[fp] = pf

    cur_map: dict[str, dict[str, Any]] = {}
    for cf in current_findings:
        fp = _finding_fingerprint(cf)
        if fp not in cur_map:
            cur_map[fp] = cf

    fixed = [
        {"title": pf.get("title", ""), "file": pf.get("file", ""), "priority": pf.get("priority", ""), "domain": pf.get("domain", "")}
        for fp, pf in prev_map.items()
        if fp not in cur_map
    ]
    new_items = [
        {"title": cf.get("title", ""), "file": cf.get("file", ""), "priority": cf.get("priority", ""), "domain": cf.get("domain", ""), "id": cf.get("id", "")}
        for fp, cf in cur_map.items()
        if fp not in prev_map
    ]
    still_open = [
        {"title": cf.get("title", ""), "file": cf.get("file", ""), "priority": cf.get("priority", ""), "domain": cf.get("domain", ""), "id": cf.get("id", "")}
        for fp, cf in cur_map.items()
        if fp in prev_map
    ]

    prev_score = int(previous_snapshot.get("score") or 0)
    return {
        "has_previous": True,
        "prev_title": previous_snapshot.get("title", ""),
        "prev_score": prev_score,
        "prev_grade": previous_snapshot.get("grade", ""),
        "prev_commit": previous_snapshot.get("commit_sha", ""),
        "prev_created_at": previous_snapshot.get("created_at", ""),
        "score_delta": int(current_score) - prev_score,
        "fixed": fixed[:20],
        "new_or_regressed": new_items[:20],
        "still_open": still_open[:20],
        "counts": {
            "fixed": len(fixed),
            "new": len(new_items),
            "still_open": len(still_open),
        },
    }
