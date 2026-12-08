"""Architecture, God-File, Code Duplication & Maintainability Scanner (Repo Doctor v4.0.0)."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from ..config import grade_from_score
from .common import extract_snippet, is_test_or_docs_path, iter_repo_files, make_finding, read_text_safe

CODE_EXTS = {".php", ".ts", ".tsx", ".js", ".jsx", ".py", ".dart", ".go", ".rb", ".java", ".kt", ".cs"}
TEMPLATE_EXTS = {".vue", ".svelte", ".astro"}
FOREACH_BLOCK_RE = re.compile(r"@foreach\s*\([^\n]+\)([\s\S]{1,1800}?)(?:@endforeach|$)", re.IGNORECASE)
HEAVY_LOOP_OP_RE = re.compile(r"\b(preg_replace|preg_match_all|Str::markdown|Parsedown|new\s+RegExp)\b")


def _is_template_file(rel_lower: str, ext: str) -> bool:
    return rel_lower.endswith(".blade.php") or ext in TEMPLATE_EXTS


def _is_code_file(rel_lower: str, ext: str) -> bool:
    return (ext in CODE_EXTS) and not rel_lower.endswith(".blade.php")


def _normalize_line(line: str) -> str:
    s = line.strip()
    if not s or s.startswith(("//", "#", "/*", "*", "*/", "import ", "use ", "namespace ", "package ")):
        return ""
    if s in {"{", "}", "};", ");", "<?php", "?>", "else {", "} else {"}:
        return ""
    return re.sub(r"\s+", " ", s)


def scan_architecture(repo_root: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Detects God Files, cross-file duplicated logic blocks, and heavy loop rendering."""
    findings: list[dict[str, Any]] = []
    file_stats: list[dict[str, Any]] = []
    god_files: list[dict[str, Any]] = []
    block_occurrences: dict[str, list[tuple[str, int, str]]] = defaultdict(list)

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        if is_test_or_docs_path(rel):
            continue
        if any(seg in lower for seg in ("/migrations/", "database/seeders/", "config/", ".d.ts")):
            continue
        ext = fpath.suffix.lower()
        is_tpl = _is_template_file(lower, ext)
        is_code = _is_code_file(lower, ext)
        if not (is_tpl or is_code):
            continue

        text = read_text_safe(fpath)
        if not text:
            continue
        lines = text.splitlines()
        loc = len(lines)

        warn_limit = 800 if is_tpl else 600
        high_limit = 1200 if is_tpl else 1000
        status = "CRITICAL_GOD" if loc > high_limit else ("WARN_LARGE" if loc > warn_limit else "OK")
        file_stats.append({"file": rel, "loc": loc, "type": "template" if is_tpl else "code", "status": status})

        if loc > warn_limit:
            sev = "High" if loc > high_limit else "Medium"
            prio = "P1" if loc > high_limit else "P2"
            dom = "frontend" if is_tpl else "logic"
            god_files.append({"file": rel, "loc": loc, "severity": sev})
            findings.append(
                make_finding(
                    rule_id="ARCH-GOD-FILE",
                    domain=dom,
                    severity=sev,
                    priority=prio,
                    confidence="High",
                    pillar="architecture",
                    title=f"God File / Komponen Terlalu Gemuk ({loc:,} baris): {Path(rel).name}",
                    file=rel,
                    line=1,
                    snippet=f"Total baris: {loc:,} LOC (batas anjuran: {warn_limit} LOC)",
                    why_it_matters=(
                        f"File dengan {loc:,} baris menyatukan terlalu banyak tanggung jawab sekaligus (UI, validasi, query, dan bisnis logika). "
                        "Akibatnya sulit dirawat, rawan regression saat diedit AI atau tim, dan susah di-unit-test."
                    ),
                    why_technical=f"Monolithic source file exceeds {warn_limit} LOC maintainability threshold ({loc} LOC).",
                    fix_recommendation=(
                        "Pecah menjadi service/helper/trait atau sub-komponen kecil dengan satu tanggung jawab (Single Responsibility Principle)."
                    ),
                    fix_code="// Ekstrak bagian logika ke Service / Trait / Partial Component terpisah (<300 LOC per file).",
                )
            )

        # Blade @foreach inline regex / markdown parsing check
        if lower.endswith(".blade.php"):
            for m in FOREACH_BLOCK_RE.finditer(text):
                block = m.group(1)
                op_m = HEAVY_LOOP_OP_RE.search(block)
                if op_m:
                    line_no = text.count("\n", 0, m.start() + op_m.start()) + 1
                    findings.append(
                        make_finding(
                            rule_id="ARCH-INLINE-FOREACH-REGEX",
                            domain="logic",
                            severity="Medium",
                            priority="P2",
                            confidence="High",
                            pillar="architecture",
                            title=f"Operasi berat '{op_m.group(1)}' di dalam loop @foreach Blade",
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(lines, line_no),
                            why_it_matters=(
                                "Menjalankan regex atau parsing Markdown berulang kali di dalam loop view Blade memperlambat rendering HTML "
                                "dan mencampur logika presentasi ke template."
                            ),
                            fix_recommendation="Pindahkan parsing/formatting ke Accessor Model, ViewModel, atau Helper/Component terpisah.",
                            fix_code="// Di Model/Presenter:\npublic function getFormattedBodyAttribute(): string { ... }",
                        )
                    )
                    break

        # Cross-file duplicate block detection on code files (10-line normalized sliding window)
        if is_code and loc >= 12:
            norm_items: list[tuple[int, str]] = []
            for idx, ln in enumerate(lines, start=1):
                n = _normalize_line(ln)
                if len(n) >= 12:
                    norm_items.append((idx, n))
            seen_in_this_file: set[str] = set()
            window = 10
            for i in range(0, max(0, len(norm_items) - window + 1), 3):
                chunk = norm_items[i : i + window]
                joined = "\n".join(c[1] for c in chunk)
                digest = hashlib.sha1(joined.encode("utf-8")).hexdigest()[:12]
                if digest in seen_in_this_file:
                    continue
                seen_in_this_file.add(digest)
                if len(block_occurrences[digest]) < 8:
                    block_occurrences[digest].append((rel, chunk[0][0], "\n".join(lines[chunk[0][0] - 1 : chunk[0][0] + 5])))

    # Flag blocks duplicated across >= 3 distinct files
    dup_hits: list[dict[str, Any]] = []
    for digest, occs in block_occurrences.items():
        distinct_files = []
        seen_f = set()
        for f_rel, l_no, snip in occs:
            if f_rel not in seen_f:
                seen_f.add(f_rel)
                distinct_files.append((f_rel, l_no, snip))
        if len(distinct_files) >= 3:
            dup_hits.append({"digest": digest, "files": distinct_files})

    dup_hits.sort(key=lambda d: len(d["files"]), reverse=True)
    for dup in dup_hits[:3]:
        first_file, first_line, first_snip = dup["files"][0]
        other_list = ", ".join(f"{f}:{ln}" for f, ln, _ in dup["files"][1:5])
        findings.append(
            make_finding(
                rule_id="ARCH-DUPLICATE-BLOCK",
                domain="logic",
                severity="Medium",
                priority="P2",
                confidence="High",
                pillar="architecture",
                title=f"Duplikasi blok logika identik di {len(dup['files'])} file berbeda",
                file=first_file,
                line=first_line,
                snippet=first_snip,
                why_it_matters=(
                    f"Pola kode yang sama persis muncul berulang di {len(dup['files'])} file ({other_list}). "
                    "Jika suatu saat ada perbaikan bug, sangat rawan hanya satu file yang diperbaiki sementara file lain terlupa."
                ),
                why_technical=f"DRY violation: 10+ normalized statements duplicated across {len(dup['files'])} files.",
                fix_recommendation="Ekstrak blok yang berulang ke Trait, Base Class, Middleware, atau Helper function bersama.",
                fix_code="// Gunakan Trait / shared helper function agar cukup dirawat di 1 tempat.",
            )
        )

    file_stats.sort(key=lambda x: x["loc"], reverse=True)
    total_loc = sum(x["loc"] for x in file_stats)
    avg_loc = round(total_loc / len(file_stats)) if file_stats else 0
    max_loc = file_stats[0]["loc"] if file_stats else 0

    penalty = (
        sum(12 if g["severity"] == "High" else 5 for g in god_files[:4])
        + min(18, len(dup_hits) * 6)
    )
    maint_score = max(0, round(100 - penalty))

    arch_meta = {
        "score": maint_score,
        "grade": grade_from_score(maint_score),
        "analyzed_files": len(file_stats),
        "avg_loc": avg_loc,
        "max_loc": max_loc,
        "god_files_count": len(god_files),
        "duplication_count": len(dup_hits),
        "largest_files": file_stats[:8],
    }
    return findings, arch_meta
