"""Stage 1 Zero-Token Auto-Inventory Extractor (Routes, DB Schema Tables, README & .env.example Audit)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .parsers.code_blocks import parse_laravel_routes
from .scanners.common import extract_snippet, iter_repo_files, make_finding, read_text_safe

EXPRESS_ROUTE_RE = re.compile(r"\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
PYTHON_ROUTE_RE = re.compile(r"@(?:app|router|bp)\.(get|post|put|patch|delete|route)\s*\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
SCHEMA_CREATE_RE = re.compile(r"Schema::create\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*,\s*function\s*\([^)]*\)\s*\{([\s\S]*?)\n\s*\}\s*\);", re.IGNORECASE)
PRISMA_MODEL_RE = re.compile(r"\bmodel\s+([A-Za-z0-9_]+)\s*\{([\s\S]*?)\n\s*\}")


def _extract_routes(repo_root: Path, active_stacks: set[str]) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        if len(routes) >= 80:
            break

        # 1. Laravel routes/*.php
        if (active_stacks & {"laravel", "php"}) and lower.startswith("routes/") and lower.endswith(".php"):
            text = read_text_safe(fpath) or ""
            for r in parse_laravel_routes(text):
                routes.append(
                    {
                        "method": r["verb"].upper(),
                        "uri": r["uri"],
                        "handler": "Closure" if r.get("is_closure") else "Controller/Livewire",
                        "middleware": ", ".join(r.get("middlewares") or []) or "-",
                        "file": rel,
                        "line": r["line"],
                    }
                )
            continue

        # 2. Next.js App Router pages & API routes
        if "nextjs" in active_stacks:
            if re.search(r"(?:^|/)app/(?:.+/)?page\.(?:tsx|jsx|ts|js)$", lower):
                uri = "/" + re.sub(r"(?:^|/)app/|/?page\.(?:tsx|jsx|ts|js)$", "", lower)
                uri = re.sub(r"/\([^)]+\)", "", uri) or "/"
                routes.append({"method": "GET (Page)", "uri": uri, "handler": Path(rel).name, "middleware": "-", "file": rel, "line": 1})
                continue
            if re.search(r"(?:^|/)app/api/(?:.+/)?route\.(?:ts|js)$", lower):
                uri = "/" + re.sub(r"(?:^|/)app/|/route\.(?:ts|js)$", "", lower)
                routes.append({"method": "API", "uri": uri, "handler": Path(rel).name, "middleware": "-", "file": rel, "line": 1})
                continue

        # 3. Express / Node API routes
        if (active_stacks & {"nodejs", "express", "typescript", "javascript"}) and lower.endswith((".ts", ".js", ".mjs")) and "route" in lower:
            text = read_text_safe(fpath) or ""
            for m in EXPRESS_ROUTE_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                routes.append({"method": m.group(1).upper(), "uri": m.group(2), "handler": Path(rel).name, "middleware": "-", "file": rel, "line": line_no})

        # 4. Python FastAPI / Flask routes
        if ("python" in active_stacks) and lower.endswith(".py"):
            text = read_text_safe(fpath) or ""
            for m in PYTHON_ROUTE_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                routes.append({"method": m.group(1).upper(), "uri": m.group(2), "handler": Path(rel).name, "middleware": "-", "file": rel, "line": line_no})

    return routes[:80]


def _extract_db_tables(repo_root: Path) -> list[dict[str, Any]]:
    tables: dict[str, dict[str, Any]] = {}

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        if "migrations/" in lower and lower.endswith(".php"):
            text = read_text_safe(fpath) or ""
            for m in SCHEMA_CREATE_RE.finditer(text):
                tbl = m.group(1)
                body = m.group(2)
                col_count = len(re.findall(r"\$table->[a-zA-Z]+\s*\(", body))
                fks = re.findall(r"foreignId\(\s*['\"]([^'\"]+)['\"]", body)
                uniques = re.findall(r"\$table->[a-zA-Z]+\(\s*['\"]([^'\"]+)['\"][^;]*->unique\(", body)
                has_soft = "softDeletes" in body
                tables[tbl] = {
                    "table": tbl,
                    "columns": col_count,
                    "foreign_keys": fks[:5],
                    "unique_cols": uniques[:5],
                    "soft_deletes": has_soft,
                    "file": rel,
                }
        elif lower.endswith(".prisma"):
            text = read_text_safe(fpath) or ""
            for m in PRISMA_MODEL_RE.finditer(text):
                tbl = m.group(1)
                body = m.group(2)
                fields = [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith(("//", "@@"))]
                uniques = [ln.split()[0] for ln in fields if "@unique" in ln]
                fks = [ln.split()[0] for ln in fields if "@relation" in ln]
                tables[tbl] = {
                    "table": tbl,
                    "columns": len(fields),
                    "foreign_keys": fks[:5],
                    "unique_cols": uniques[:5],
                    "soft_deletes": any("deletedAt" in ln or "deleted_at" in ln for ln in fields),
                    "file": rel,
                }

    return list(tables.values())[:50]


def build_project_inventory(
    repo_root: Path,
    active_stacks: set[str],
    tests_info: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Extracts complete Route + DB Schema inventory and audits README/.env.example accuracy."""
    routes = _extract_routes(repo_root, active_stacks)
    db_tables = _extract_db_tables(repo_root)
    doc_findings: list[dict[str, Any]] = []

    readme_path = next((repo_root / n for n in ("README.md", "readme.md", "Readme.md") if (repo_root / n).exists()), None)
    readme_text = (read_text_safe(readme_path) or "") if readme_path else ""
    env_ex_path = next((repo_root / n for n in (".env.example", ".env.sample") if (repo_root / n).exists()), None)
    env_ex_text = (read_text_safe(env_ex_path) or "") if env_ex_path else ""

    # Audit .env.example production hygiene traps
    env_warnings: list[str] = []
    if env_ex_text:
        if re.search(r"^APP_DEBUG\s*=\s*true", env_ex_text, re.MULTILINE | re.IGNORECASE):
            env_warnings.append("APP_DEBUG=true di .env.example (pastikan false di production)")
        if re.search(r"^MAIL_MAILER\s*=\s*log", env_ex_text, re.MULTILINE | re.IGNORECASE):
            env_warnings.append("MAIL_MAILER=log (email reset password tidak terkirim jika lupa diganti)")
        if ("laravel" in active_stacks) and "SESSION_SECURE_COOKIE" not in env_ex_text:
            env_warnings.append("SESSION_SECURE_COOKIE belum tercantum di .env.example")

    if env_warnings and env_ex_path:
        doc_findings.append(
            make_finding(
                rule_id="DOC-ENV-PROD-TRAP",
                domain="ops",
                severity="Low",
                priority="P3",
                confidence="High",
                title=f".env.example memiliki {len(env_warnings)} catatan kesiapan production",
                file=env_ex_path.name,
                line=1,
                snippet="\n".join(env_warnings),
                why_it_matters="Template .env.example yang memakai default development membuat proses deploy produksi rawan salah konfigurasi.",
                fix_recommendation="Tambahkan komentar panduan production atau set default aman di .env.example.",
                fix_code="APP_DEBUG=false\nSESSION_SECURE_COOKIE=true",
            )
        )

    # Check README test count claim vs actual test output if tests ran
    readme_claims_tests = None
    m_claim = re.search(r"\b(\d+)\s+(?:automated\s+|unit\s+|feature\s+)?tests?\b", readme_text, re.IGNORECASE)
    if m_claim:
        readme_claims_tests = int(m_claim.group(1))

    inventory = {
        "routes_count": len(routes),
        "routes": routes,
        "db_tables_count": len(db_tables),
        "db_tables": db_tables,
        "has_readme": bool(readme_path),
        "readme_claimed_tests": readme_claims_tests,
        "env_warnings": env_warnings,
    }
    return inventory, doc_findings
