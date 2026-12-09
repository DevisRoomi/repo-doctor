"""Stage 1 Orchestrator v3: Zero-Token Monorepo Stack Profiler + Strict Stack-Gated Packs + Optional Bridges & Live Probe."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .bridges.external_tools import run_external_bridges
from .config import DEFAULT_ASSET_HIGH_KB, DEFAULT_ASSET_WARN_KB, DEFAULT_HISTORY_DEPTH, RULESET_VERSION
from .detector import detect_stack, infer_project_name, is_git_url, resolve_target
from .ignore_config import apply_ignore_rules, load_ignore_rules
from .inventory import build_project_inventory
from .resilience import scan_resilience_signals
from .scanners.architecture import scan_architecture
from .scanners.common import repo_scan_cache
from .scanners.database import scan_database
from .scanners.dependencies import scan_dependencies
from .scanners.jsts import scan_jsts
from .scanners.laravel import scan_laravel
from .scanners.live_probe import run_passive_live_probe
from .scanners.manual_qa import scan_manual_qa
from .scanners.packs.auth_access import scan_auth_and_access
from .scanners.packs.config_db_ops import scan_config_db_ops
from .scanners.packs.dart_flutter import scan_dart_flutter
from .scanners.packs.input_injection import scan_input_and_injection
from .scanners.packs.node_next_express import scan_node_next_express
from .scanners.packs.python_ai_llm import scan_python_and_ai_llm
from .scanners.packs.secrets_git import scan_secrets_and_git
from .scanners.packs.uploads import scan_uploads
from .scanners.packs.vibe_code import scan_vibe_code_and_laravel_deep
from .scanners.security import scan_security
from .scanners.structure import scan_structure
from .scanners.tests_runner import run_repo_tests


def run_deterministic_scan(
    target: str,
    *,
    run_tests: bool = False,
    warn_asset_kb: int = DEFAULT_ASSET_WARN_KB,
    high_asset_kb: int = DEFAULT_ASSET_HIGH_KB,
    history_depth: int = DEFAULT_HISTORY_DEPTH,
    enable_external_tools: bool = False,
    live_url: str = "",
    project_name: str | None = None,
) -> dict[str, Any]:
    """Executes Stage 1 deterministic scan v3 with Strict Stack Gating; auto-clones & cleans temp Git repos."""
    inferred_name = project_name or infer_project_name(target)
    repo_url = target.strip() if is_git_url(target) else ""

    with resolve_target(target, history_depth=history_depth) as (repo_root, was_cloned), repo_scan_cache(repo_root):
        stack_info = detect_stack(repo_root)
        active_stacks = set(stack_info["active_stacks"])
        ignore_cfg = load_ignore_rules(repo_root)

        scanners_executed: list[str] = [
            "structure", "dependencies", "security", "secrets_git",
            "config_db_ops", "input_injection", "auth_access", "uploads", "vibe_code",
        ]
        scanners_skipped: list[str] = []

        # Universal scanners (100% repos)
        structure_info = scan_structure(repo_root, warn_kb=warn_asset_kb, high_kb=high_asset_kb)
        deps_info = scan_dependencies(repo_root)
        sec_findings = scan_security(repo_root)
        secrets_findings, secrets_meta = scan_secrets_and_git(repo_root, active_stacks, history_depth=history_depth)
        cfg_findings = scan_config_db_ops(repo_root, active_stacks)
        inp_findings = scan_input_and_injection(repo_root, active_stacks)
        auth_findings = scan_auth_and_access(repo_root, active_stacks)
        upload_findings, upload_meta = scan_uploads(repo_root, active_stacks)
        vibe_findings = scan_vibe_code_and_laravel_deep(repo_root, active_stacks)

        # Strict Stack-Gated Framework & Ecosystem Packs (0% wasted checks on absent stacks!)
        if active_stacks & {"laravel", "php"}:
            laravel_findings = scan_laravel(repo_root)
            scanners_executed.append("laravel")
        else:
            laravel_findings = []
            scanners_skipped.append("laravel")

        if active_stacks & {"nodejs", "javascript", "typescript", "nextjs", "react", "vue", "svelte", "astro", "express", "nestjs"}:
            jsts_findings = scan_jsts(repo_root, is_nextjs=("nextjs" in active_stacks))
            node_deep_findings = scan_node_next_express(repo_root, active_stacks)
            scanners_executed.extend(["jsts", "node_next_express"])
        else:
            jsts_findings = []
            node_deep_findings = []
            scanners_skipped.append("jsts")

        if active_stacks & {"dart", "flutter"}:
            dart_findings = scan_dart_flutter(repo_root, active_stacks)
            scanners_executed.append("dart_flutter")
        else:
            dart_findings = []
            scanners_skipped.append("dart_flutter")

        if active_stacks & {"python", "ai_llm"}:
            py_llm_findings = scan_python_and_ai_llm(repo_root, active_stacks)
            scanners_executed.append("python_ai_llm")
        else:
            py_llm_findings = []
            scanners_skipped.append("python_ai_llm")

        if "database" in (stack_info.get("active_domains") or []):
            db_findings = scan_database(repo_root)
            scanners_executed.append("database")
        else:
            db_findings = []
            scanners_skipped.append("database")

        # Optional opt-in External Tool Bridges (gitleaks / semgrep / trivy)
        ext_findings, ext_meta = run_external_bridges(repo_root, enabled=enable_external_tools)
        if ext_meta.get("ran"):
            scanners_executed.extend([f"ext:{t}" for t in ext_meta["ran"]])

        # Optional opt-in Passive Live URL Probe
        live_findings, live_meta = run_passive_live_probe(live_url) if live_url else ([], {"ran": False})
        if live_meta.get("ran"):
            scanners_executed.append("live_probe")

        manual_qa_info = scan_manual_qa(repo_root)
        tests_info = (
            run_repo_tests(repo_root)
            if run_tests
            else {
                "ran": False,
                "runner": "Tidak dijalankan (gunakan --run-tests untuk mengaktifkan)",
                "passed": None,
                "duration_sec": 0.0,
                "output_tail": "",
            }
        )
        arch_findings, arch_meta = scan_architecture(repo_root)
        inventory_info, doc_findings = build_project_inventory(repo_root, active_stacks, tests_info)
        resilience_info = scan_resilience_signals(repo_root, active_stacks)
        scanners_executed.extend(["architecture", "inventory", "resilience"])

        all_findings = (
            structure_info.pop("findings")
            + deps_info.pop("findings")
            + sec_findings
            + secrets_findings
            + cfg_findings
            + inp_findings
            + auth_findings
            + upload_findings
            + vibe_findings
            + arch_findings
            + doc_findings
            + laravel_findings
            + jsts_findings
            + node_deep_findings
            + dart_findings
            + py_llm_findings
            + db_findings
            + ext_findings
            + live_findings
        )

        # Deduplicate identical deterministic IDs & same (rule_id, file, line)
        deduped: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        seen_loc: set[tuple[str, str, int]] = set()
        for f in all_findings:
            loc_key = (f["rule_id"], f["file"].lower(), int(f["line"]))
            if f["id"] in seen_ids or loc_key in seen_loc:
                continue
            seen_ids.add(f["id"])
            seen_loc.add(loc_key)
            deduped.append(f)

        # Apply optional .repodoctorignore suppressions
        kept_findings, suppressed_findings = apply_ignore_rules(deduped, ignore_cfg)

        return {
            "meta": {
                "project_name": inferred_name,
                "target_input": target,
                "repo_url": repo_url,
                "was_temp_cloned_and_cleaned": was_cloned,
                "ruleset_version": RULESET_VERSION,
                "history_depth": history_depth,
                "commit_sha": (stack_info.get("git") or {}).get("commit_sha", ""),
                "scanners_executed": scanners_executed,
                "scanners_skipped": scanners_skipped,
                "suppressed_by_ignore": len(suppressed_findings),
                "scanned_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            },
            "stack": stack_info,
            "structure": structure_info,
            "dependencies": deps_info,
            "scan_signals": {
                "secrets_git": secrets_meta,
                "uploads": upload_meta,
                "external_tools": ext_meta,
                "live_probe": live_meta,
                "ignore_file": ignore_cfg.get("has_file", False),
            },
            "tests": tests_info,
            "architecture": arch_meta,
            "inventory": inventory_info,
            "resilience": resilience_info,
            "manual_qa": manual_qa_info,
            "deterministic_findings": kept_findings,
        }
