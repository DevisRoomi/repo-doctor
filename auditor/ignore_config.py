"""Support for .repodoctorignore suppression rules (path globs & rule IDs with optional reason)."""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Any


def load_ignore_rules(repo_root: Path) -> dict[str, Any]:
    """
    Reads optional `.repodoctorignore` from repo root.
    Format (one per line):
      # comments ignored
      rule:ASSET-LARGE-FILE                   # ignore rule everywhere
      rule:VIBE-ENV-DRIFT path:config/*       # ignore rule on matching path glob
      path:legacy/**                          # ignore all findings under path glob
    """
    ignore_file = repo_root / ".repodoctorignore"
    rules: list[dict[str, str]] = []
    if not ignore_file.exists():
        return {"has_file": False, "rules": rules}

    try:
        for raw in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            entry: dict[str, str] = {"rule": "*", "path": "*"}
            parts = line.split()
            for part in parts:
                if part.startswith("rule:"):
                    entry["rule"] = part[5:].strip().upper()
                elif part.startswith("path:"):
                    entry["path"] = part[5:].strip().replace("\\", "/")
                elif ":" not in part:
                    # Plain glob treated as path ignore
                    entry["path"] = part.replace("\\", "/")
            rules.append(entry)
    except OSError:
        pass

    return {"has_file": True, "rules": rules}


def apply_ignore_rules(
    findings: list[dict[str, Any]],
    ignore_cfg: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Splits findings into (kept_findings, suppressed_findings) according to .repodoctorignore."""
    rules = ignore_cfg.get("rules") or []
    if not rules:
        return findings, []

    kept: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    for f in findings:
        rid = str(f.get("rule_id") or "").upper()
        fpath = str(f.get("file") or "").replace("\\", "/")
        matched = False
        for r in rules:
            r_ok = r["rule"] == "*" or fnmatch.fnmatch(rid, r["rule"])
            p_ok = r["path"] == "*" or fnmatch.fnmatch(fpath, r["path"])
            if r_ok and p_ok:
                matched = True
                break
        if matched:
            suppressed.append(f)
        else:
            kept.append(f)
    return kept, suppressed
