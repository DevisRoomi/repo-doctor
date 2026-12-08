"""Shared file traversal, safe text reading, path classification, and finding builder utilities."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
from pathlib import Path
from typing import Any, Iterator

from ..config import IGNORE_DIRS, IGNORE_EXTENSIONS, MAX_SCAN_FILE_BYTES

GENERATED_SUFFIXES = (
    ".g.dart",
    ".freezed.dart",
    ".gr.dart",
    ".mocks.dart",
    ".pb.go",
    ".pb.ts",
    ".generated.ts",
    ".generated.js",
    ".d.ts",
    ".min.js",
    ".min.css",
)


def safe_rmtree(path: Path | str) -> None:
    """Windows-safe rmtree that clears read-only flags (e.g. inside .git/objects)."""

    def _on_exc(func: Any, p: str, _exc: Any) -> None:
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except Exception:
            pass

    if Path(path).exists():
        shutil.rmtree(path, onerror=_on_exc)


def should_ignore_dir(rel_parts: tuple[str, ...]) -> bool:
    joined = "/".join(rel_parts)
    for part in rel_parts:
        if part in IGNORE_DIRS:
            return True
    for ign in IGNORE_DIRS:
        if "/" in ign and (joined == ign or joined.startswith(ign + "/")):
            return True
    return False


def is_generated_file(rel_posix: str) -> bool:
    lower = rel_posix.lower()
    return lower.endswith(GENERATED_SUFFIXES)


def is_test_or_docs_path(rel_posix: str) -> bool:
    lower = rel_posix.lower()
    parts = lower.split("/")
    if any(p in {"tests", "test", "__tests__", "spec", "specs", "fixtures", "fixture", "docs", "doc", "screenshots", ".github"} for p in parts[:-1]):
        return True
    fname = parts[-1]
    if any(fname.endswith(s) for s in ("_test.dart", "_test.go", "_test.py", ".test.ts", ".test.tsx", ".test.js", ".spec.ts", ".spec.js", "test.php")):
        return True
    return False


def iter_repo_files(repo_root: Path, include_assets: bool = False) -> Iterator[tuple[Path, str]]:
    """Yield (absolute_path, posix_relative_path) skipping ignored build/vendor dirs."""
    root = repo_root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).resolve().relative_to(root)
        rel_parts = () if str(rel_dir) == "." else rel_dir.parts
        dirnames[:] = sorted(
            d for d in dirnames
            if not should_ignore_dir(rel_parts + (d,))
        )
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel_posix = fpath.resolve().relative_to(root).as_posix()
            ext = fpath.suffix.lower()
            if not include_assets and ext in IGNORE_EXTENSIONS:
                continue
            yield fpath, rel_posix


def read_text_safe(path: Path, max_bytes: int = MAX_SCAN_FILE_BYTES) -> str | None:
    try:
        if path.stat().st_size > max_bytes:
            return None
        raw = path.read_bytes()
        if b"\x00" in raw[:4096]:
            return None  # binary file
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def extract_snippet(lines: list[str], line_no: int, radius: int = 2) -> str:
    idx = max(0, line_no - 1)
    start = max(0, idx - radius)
    end = min(len(lines), idx + radius + 1)
    out = []
    for i in range(start, end):
        marker = ">>" if i == idx else "  "
        out.append(f"{marker} {i + 1:4d} | {lines[i].rstrip()}")
    return "\n".join(out)


def mask_secret(val: str, keep: int = 6) -> str:
    if len(val) <= keep:
        return "***REDACTED***"
    return val[:keep] + "***REDACTED***"


def estimate_effort(severity: str, priority: str) -> str:
    if priority == "P0" or severity == "Critical":
        return "~15–30 menit"
    if priority == "P1" or severity == "High":
        return "~15 menit"
    if priority == "P2" or severity == "Medium":
        return "~10 menit"
    return "~5 menit"


def make_finding(
    *,
    rule_id: str,
    domain: str,
    severity: str,
    priority: str,
    title: str,
    file: str,
    line: int,
    snippet: str,
    why_it_matters: str,
    fix_recommendation: str,
    fix_code: str = "",
    source: str = "deterministic",
    confidence: str = "High",
    check_no: int | None = None,
    owasp: str = "",
    cwe: str = "",
    pillar: str = "",
    why_technical: str = "",
    effort: str = "",
    anti_regression: str = "",
    verify_cmd: str = "",
) -> dict[str, Any]:
    raw_key = f"{rule_id}:{file}:{line}:{title}"
    fid = f"DET-{hashlib.sha1(raw_key.encode('utf-8')).hexdigest()[:8].upper()}"
    return {
        "id": fid,
        "rule_id": rule_id,
        "domain": domain,
        "severity": severity,
        "priority": priority,
        "confidence": confidence if confidence in {"High", "Medium", "Low"} else "High",
        "check_no": check_no,
        "owasp": owasp,
        "cwe": cwe,
        "pillar": pillar or domain,
        "title": title,
        "file": file,
        "line": max(1, int(line)),
        "snippet": snippet,
        "why_it_matters": why_it_matters,
        "why_technical": why_technical,
        "fix_recommendation": fix_recommendation,
        "fix_code": fix_code,
        "effort": effort or estimate_effort(severity, priority),
        "anti_regression": anti_regression,
        "verify_cmd": verify_cmd,
        "source": source,
    }
