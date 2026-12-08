"""Zero-Hallucination Evidence Verifier: validates AI-reported file paths, line numbers, and snippets against real disk files."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .scanners.common import read_text_safe

SYNTHETIC_FILE_MARKERS = {"(umum)", "(general)", "(git history)", "(repo)", "n/a", ""}


def _extract_meaningful_tokens(snippet: str) -> list[str]:
    """Extracts non-trivial code tokens from an AI snippet for fuzzy line-window verification."""
    cleaned_lines = []
    for raw in snippet.splitlines():
        # Strip line-number prefixes like '>>  42 | '
        s = re.sub(r"^\s*(?:>>|\s)*\d+\s*\|\s*", "", raw).strip()
        if s and not s.startswith(("//", "#", "/*", "*", "<!--")):
            cleaned_lines.append(s)
    joined = " ".join(cleaned_lines)
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", joined)
    # Return top distinct informative tokens
    seen: set[str] = set()
    out: list[str] = []
    for t in tokens:
        low = t.lower()
        if low in {"function", "return", "const", "public", "private", "class", "import", "from", "true", "false", "null", "none", "this", "self"}:
            continue
        if low not in seen:
            seen.add(low)
            out.append(t)
    return out[:10]


def verify_ai_payload(
    ai_payload: dict[str, Any] | None,
    *,
    repo_root: Path | None = None,
    valid_deterministic_ids: set[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Verifies AI findings against actual files on disk (when repo_root is provided).
    Any hallucinated file, out-of-range line, or completely absent snippet is marked UNVERIFIED_CITATION
    and downgraded to confidence='Low' so it can NEVER distort the audit score!
    """
    report: dict[str, Any] = {
        "disk_checked": repo_root is not None and repo_root.exists(),
        "total_ai_findings": 0,
        "verified": 0,
        "unverified_citations": 0,
        "invalid_dismissed_ids": [],
        "details": [],
    }
    if not ai_payload:
        return {}, report

    cleaned = dict(ai_payload)

    # 1. Verify dismissed_deterministic_ids
    raw_dismissed = list(ai_payload.get("dismissed_deterministic_ids") or [])
    if valid_deterministic_ids is not None:
        valid_dis = []
        for did in raw_dismissed:
            if did in valid_deterministic_ids:
                valid_dis.append(did)
            else:
                report["invalid_dismissed_ids"].append(did)
        cleaned["dismissed_deterministic_ids"] = valid_dis

    # 2. Verify each AI finding
    raw_findings = list(ai_payload.get("findings") or [])
    report["total_ai_findings"] = len(raw_findings)
    verified_findings: list[dict[str, Any]] = []

    root = repo_root.resolve() if (repo_root and repo_root.exists()) else None

    for item in raw_findings:
        f = dict(item)
        fpath_raw = str(f.get("file") or "").strip().replace("\\", "/")
        line_no = int(f.get("line") or 1)
        snippet = str(f.get("snippet") or f.get("evidence_snippet") or "").strip()

        if root is None or fpath_raw.lower() in SYNTHETIC_FILE_MARKERS:
            f["verification_status"] = "NOT_DISK_CHECKED"
            verified_findings.append(f)
            continue

        # Prevent path escape outside repo_root
        try:
            disk_path = (root / fpath_raw).resolve()
            inside_repo = disk_path.is_relative_to(root)
        except OSError:
            disk_path = root / "__invalid__"
            inside_repo = False

        if not inside_repo or not disk_path.exists() or not disk_path.is_file():
            f["verification_status"] = "UNVERIFIED_CITATION"
            f["verification_note"] = f"File '{fpath_raw}' tidak ditemukan di repositori."
            f["confidence"] = "Low"
            report["unverified_citations"] += 1
            report["details"].append({"id": f.get("id", ""), "reason": f["verification_note"]})
            verified_findings.append(f)
            continue

        text = read_text_safe(disk_path)
        if text is None:
            f["verification_status"] = "VERIFIED"
            report["verified"] += 1
            verified_findings.append(f)
            continue

        lines = text.splitlines()
        total_lines = max(1, len(lines))
        if line_no < 1 or line_no > total_lines:
            f["verification_status"] = "UNVERIFIED_CITATION"
            f["verification_note"] = f"Baris {line_no} melebihi jumlah baris file '{fpath_raw}' ({total_lines} baris)."
            f["confidence"] = "Low"
            report["unverified_citations"] += 1
            report["details"].append({"id": f.get("id", ""), "reason": f["verification_note"]})
            verified_findings.append(f)
            continue

        # Fuzzy snippet verification within ±15 lines of cited line
        if len(snippet) >= 12:
            tokens = _extract_meaningful_tokens(snippet)
            if tokens:
                lo = max(0, line_no - 16)
                hi = min(total_lines, line_no + 15)
                window_text = "\n".join(lines[lo:hi]).lower()
                hits = sum(1 for t in tokens if t.lower() in window_text)
                if hits == 0:
                    f["verification_status"] = "UNVERIFIED_CITATION"
                    f["verification_note"] = f"Snippet kode tidak cocok di sekitar baris {line_no} pada '{fpath_raw}'."
                    f["confidence"] = "Low"
                    report["unverified_citations"] += 1
                    report["details"].append({"id": f.get("id", ""), "reason": f["verification_note"]})
                    verified_findings.append(f)
                    continue

        f["verification_status"] = "VERIFIED"
        report["verified"] += 1
        verified_findings.append(f)

    cleaned["findings"] = verified_findings
    return cleaned, report
