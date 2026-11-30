"""Stage 1 Orchestrator: runs all deterministic scanners and emits audit_facts JSON."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import DEFAULT_ASSET_HIGH_KB, DEFAULT_ASSET_WARN_KB
from .detector import detect_stack, infer_project_name, is_git_url, resolve_target
from .scanners.database import scan_database
from .scanners.dependencies import scan_dependencies
from .scanners.jsts import scan_jsts
from .scanners.laravel import scan_laravel
from .scanners.manual_qa import scan_manual_qa
from .scanners.security import scan_security
from .scanners.structure import scan_structure
from .scanners.tests_runner import run_repo_tests


def run_deterministic_scan(
    target: str,
    *,
    run_tests: bool = False,
    warn_asset_kb: int = DEFAULT_ASSET_WARN_KB,
    high_asset_kb: int = DEFAULT_ASSET_HIGH_KB,
    project_name: str | None = None,
) -> dict[str, Any]:
    """Executes Stage 1 deterministic scan; auto-clones and auto-deletes if target is a Git URL."""
    inferred_name = project_name or infer_project_name(target)
    repo_url = target.strip() if is_git_url(target) else ""

    with resolve_target(target) as (repo_root, was_cloned):
        stack_info = detect_stack(repo_root)
        stacks = set(stack_info["stacks"])

        structure_info = scan_structure(repo_root, warn_kb=warn_asset_kb, high_kb=high_asset_kb)
        deps_info = scan_dependencies(repo_root)
        sec_findings = scan_security(repo_root)

        laravel_findings = scan_laravel(repo_root) if ("laravel" in stacks or "php" in stacks) else []
        jsts_findings = (
            scan_jsts(repo_root, is_nextjs=("nextjs" in stacks))
            if (stacks & {"nodejs", "nextjs", "react", "vue", "express", "nestjs"})
            else []
        )
        db_findings = scan_database(repo_root)
        manual_qa_info = scan_manual_qa(repo_root)
        tests_info = run_repo_tests(repo_root) if run_tests else {
            "ran": False,
            "runner": "Tidak dijalankan (gunakan --run-tests untuk mengaktifkan)",
            "passed": None,
            "duration_sec": 0.0,
            "output_tail": "",
        }

        all_findings = (
            structure_info.pop("findings")
            + deps_info.pop("findings")
            + sec_findings
            + laravel_findings
            + jsts_findings
            + db_findings
        )

        # Deduplicate identical deterministic IDs
        deduped: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for f in all_findings:
            if f["id"] not in seen_ids:
                seen_ids.add(f["id"])
                deduped.append(f)

        return {
            "meta": {
                "project_name": inferred_name,
                "target_input": target,
                "repo_url": repo_url,
                "was_temp_cloned_and_cleaned": was_cloned,
                "scanned_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            },
            "stack": stack_info,
            "structure": structure_info,
            "dependencies": deps_info,
            "tests": tests_info,
            "manual_qa": manual_qa_info,
            "deterministic_findings": deduped,
        }
