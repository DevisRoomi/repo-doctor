"""Universal Monorepo Stack Profiler, Zero-Token Audit Dossier Builder, and Safe Git Auto-Clone."""

from __future__ import annotations

import contextlib
import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Iterator

from .config import DEFAULT_HISTORY_DEPTH
from .scanners.common import cleanup_stale_temp_clones, is_generated_file, iter_repo_files, read_text_safe, safe_rmtree

GITHUB_URL_RE = re.compile(
    r"^(https?://(www\.)?(github\.com|gitlab\.com|bitbucket\.org)/[^\s]+|git@[^\s]+)$",
    re.IGNORECASE,
)

ALL_KNOWN_STACKS = {
    "php",
    "laravel",
    "livewire",
    "filament",
    "symfony",
    "wordpress",
    "nodejs",
    "typescript",
    "javascript",
    "nextjs",
    "react",
    "react_native",
    "vue",
    "nuxt",
    "svelte",
    "astro",
    "express",
    "nestjs",
    "hono",
    "fastify",
    "prisma",
    "drizzle",
    "dart",
    "flutter",
    "python",
    "django",
    "fastapi",
    "flask",
    "go",
    "rust",
    "java",
    "kotlin",
    "csharp",
    "ruby",
    "rails",
    "swift",
    "solidity",
    "supabase",
    "firebase",
    "ai_llm",
    "docker",
    "ci_cd",
    "terraform",
}

EXT_LANGUAGE_MAP = {
    ".php": "PHP",
    ".ts": "TypeScript",
    ".tsx": "TypeScript (React)",
    ".js": "JavaScript",
    ".jsx": "JavaScript (React)",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".vue": "Vue",
    ".svelte": "Svelte",
    ".astro": "Astro",
    ".py": "Python",
    ".dart": "Dart",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".cs": "C#",
    ".rb": "Ruby",
    ".swift": "Swift",
    ".sol": "Solidity",
    ".css": "CSS",
    ".scss": "SCSS",
    ".sql": "SQL",
    ".html": "HTML",
    ".htm": "HTML",
    ".tf": "Terraform",
    ".sh": "Shell",
}

RISK_PATH_PATTERNS: list[tuple[int, str, re.Pattern[str]]] = [
    (100, "security", re.compile(r"(?i)(auth|login|register|password|reset|oauth|jwt|session|token|sanctum|middleware|guard|policy|permission|rbac|admin)")),
    (95, "security", re.compile(r"(?i)(webhook|payment|midtrans|xendit|stripe|tripay|checkout|order|billing|wallet|saldo|transfer)")),
    (85, "security", re.compile(r"(?i)(upload|file|storage|media|avatar|attachment|firestore\.rules|storage\.rules|supabase/.*\.sql)")),
    (80, "security", re.compile(r"(?i)(routes?/|/api/|app/api/|pages/api/|server\.|main\.py|main\.dart|app\.py|index\.ts)")),
    (75, "database", re.compile(r"(?i)(migrations?/|schema\.prisma|drizzle|models?/|repository|queries|seeder)")),
    (70, "logic", re.compile(r"(?i)(controller|service|livewire|action|handler|usecase|bloc|cubit|provider|store)")),
    (65, "ops", re.compile(r"(?i)(dockerfile|docker-compose|\.github/workflows/|\.env\.example|config/app\.php|config/session\.php|config/cors\.php|next\.config|pubspec\.yaml|composer\.json|package\.json)")),
    (50, "frontend", re.compile(r"(?i)(views/|components/|screens/|pages/|src/app/|public/sw\.js|layout\.)")),
]


def is_git_url(target: str) -> bool:
    return bool(GITHUB_URL_RE.match(target.strip()))


def infer_project_name(target: str) -> str:
    cleaned = target.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    if is_git_url(target):
        parts = [p for p in re.split(r"[/:]", cleaned) if p]
        return parts[-1] if parts else "repo"
    return Path(cleaned).resolve().name or "repo"


def get_git_metadata(repo_root: Path) -> dict[str, str]:
    meta = {"commit_sha": "", "branch": "", "commit_count_available": "0"}
    if not (repo_root / ".git").exists():
        return meta
    try:
        r_sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=str(repo_root), capture_output=True, text=True, timeout=8)
        if r_sha.returncode == 0:
            meta["commit_sha"] = r_sha.stdout.strip()
        r_br = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=str(repo_root), capture_output=True, text=True, timeout=8)
        if r_br.returncode == 0:
            meta["branch"] = r_br.stdout.strip()
        r_cnt = subprocess.run(["git", "rev-list", "--count", "HEAD"], cwd=str(repo_root), capture_output=True, text=True, timeout=8)
        if r_cnt.returncode == 0:
            meta["commit_count_available"] = r_cnt.stdout.strip()
    except Exception:
        pass
    return meta


@contextlib.contextmanager
def resolve_target(target: str, history_depth: int = DEFAULT_HISTORY_DEPTH) -> Iterator[tuple[Path, bool]]:
    """
    Yields (local_repo_path, was_cloned_temp).
    If target is a Git URL, clones into temp dir (depth configurable for git history secret scan)
    and ALWAYS deletes it on exit so 0 bytes remain on disk.
    """
    if is_git_url(target):
        cleanup_stale_temp_clones()
        temp_dir = Path(tempfile.mkdtemp(prefix="repo_auditor_clone_"))
        clone_dest = temp_dir / "repo"
        depth = max(1, int(history_depth or 1))
        try:
            cmd = ["git", "clone", "--depth", str(depth), "--single-branch", target.strip(), str(clone_dest)]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            if res.returncode != 0 and depth > 1:
                # Fallback to --depth 1 if server rejects deeper shallow clone
                safe_rmtree(clone_dest)
                cmd = ["git", "clone", "--depth", "1", "--single-branch", target.strip(), str(clone_dest)]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            if res.returncode != 0:
                stderr = (res.stderr or res.stdout or "").strip()
                raise RuntimeError(f"Gagal git clone repo '{target}': {stderr}")
            yield clone_dest, True
        finally:
            safe_rmtree(temp_dir)
    else:
        local_path = Path(target).expanduser().resolve()
        if not local_path.exists() or not local_path.is_dir():
            raise FileNotFoundError(f"Folder target tidak ditemukan: {local_path}")
        yield local_path, False


def _inspect_composer(comp_path: Path, rel_dir: str, stacks: set[str], frameworks: list[str], packages: set[str]) -> None:
    stacks.add("php")
    try:
        comp = json.loads(comp_path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return
    req = {**comp.get("require", {}), **comp.get("require-dev", {})}
    if "laravel/framework" in req or (comp_path.parent / "artisan").exists():
        stacks.add("laravel")
        frameworks.append(f"Laravel ({req.get('laravel/framework', 'detected')})")
    if "symfony/framework-bundle" in req:
        stacks.add("symfony")
        frameworks.append("Symfony")
    for pkg, stack_tag, label in [
        ("livewire/livewire", "livewire", "Livewire"),
        ("filament/filament", "filament", "Filament"),
        ("inertiajs/inertia-laravel", "", "Inertia.js"),
        ("laravel/sanctum", "", "Laravel Sanctum"),
        ("spatie/laravel-permission", "", "Spatie Permission"),
        ("midtrans/midtrans-php", "", "Midtrans PHP"),
        ("xendit/xendit-php", "", "Xendit PHP"),
        ("stripe/stripe-php", "", "Stripe PHP"),
        ("openai-php/client", "ai_llm", "OpenAI PHP"),
        ("openai-php/laravel", "ai_llm", "OpenAI Laravel"),
    ]:
        if pkg in req:
            packages.add(label)
            if stack_tag:
                stacks.add(stack_tag)


def _inspect_package_json(pkg_path: Path, rel_dir: str, stacks: set[str], frameworks: list[str], packages: set[str]) -> None:
    stacks.add("nodejs")
    stacks.add("javascript")
    try:
        pkg = json.loads(pkg_path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}

    if "typescript" in deps or (pkg_path.parent / "tsconfig.json").exists():
        stacks.add("typescript")
        packages.add("TypeScript")
    if "next" in deps:
        stacks.add("nextjs")
        frameworks.append(f"Next.js ({deps['next']})")
    if "react-native" in deps or "expo" in deps:
        stacks.add("react_native")
        frameworks.append("React Native / Expo" if "expo" in deps else "React Native")
    elif "react" in deps:
        stacks.add("react")
        if "next" not in deps:
            frameworks.append(f"React ({deps['react']})")
    if "nuxt" in deps:
        stacks.add("nuxt")
        stacks.add("vue")
        frameworks.append(f"Nuxt ({deps['nuxt']})")
    elif "vue" in deps:
        stacks.add("vue")
        frameworks.append(f"Vue ({deps['vue']})")
    if "svelte" in deps or "@sveltejs/kit" in deps:
        stacks.add("svelte")
        frameworks.append("SvelteKit" if "@sveltejs/kit" in deps else "Svelte")
    if "astro" in deps:
        stacks.add("astro")
        frameworks.append("Astro")
    if "express" in deps:
        stacks.add("express")
        frameworks.append(f"Express ({deps['express']})")
    if "@nestjs/core" in deps:
        stacks.add("nestjs")
        frameworks.append("NestJS")
    if "hono" in deps:
        stacks.add("hono")
        frameworks.append("Hono")
    if "fastify" in deps:
        stacks.add("fastify")
        frameworks.append("Fastify")

    pkg_map = [
        ("vite", "", "Vite"),
        ("tailwindcss", "", "Tailwind CSS"),
        ("prisma", "prisma", "Prisma ORM"),
        ("@prisma/client", "prisma", "Prisma ORM"),
        ("drizzle-orm", "drizzle", "Drizzle ORM"),
        ("@supabase/supabase-js", "supabase", "Supabase"),
        ("firebase", "firebase", "Firebase"),
        ("firebase-admin", "firebase", "Firebase Admin"),
        ("next-auth", "", "Auth.js / NextAuth"),
        ("@clerk/nextjs", "", "Clerk Auth"),
        ("stripe", "", "Stripe"),
        ("midtrans-client", "", "Midtrans"),
        ("openai", "ai_llm", "OpenAI SDK"),
        ("@google/genai", "ai_llm", "Google GenAI"),
        ("@google/generative-ai", "ai_llm", "Google Gemini SDK"),
        ("@anthropic-ai/sdk", "ai_llm", "Anthropic SDK"),
        ("ai", "ai_llm", "Vercel AI SDK"),
        ("langchain", "ai_llm", "LangChain"),
        ("@modelcontextprotocol/sdk", "ai_llm", "MCP SDK"),
    ]
    for dep_name, stack_tag, label in pkg_map:
        if dep_name in deps:
            packages.add(label)
            if stack_tag:
                stacks.add(stack_tag)


def _inspect_pubspec(pub_path: Path, rel_dir: str, stacks: set[str], frameworks: list[str], packages: set[str]) -> None:
    stacks.add("dart")
    text = (read_text_safe(pub_path) or "").lower()
    if "flutter:" in text or "sdk: flutter" in text:
        stacks.add("flutter")
        frameworks.append("Flutter (Dart)")
    else:
        frameworks.append("Dart Project")
    for needle, stack_tag, label in [
        ("flutter_riverpod", "", "Riverpod"),
        ("riverpod", "", "Riverpod"),
        ("flutter_bloc", "", "BLoC"),
        ("provider:", "", "Provider"),
        ("get:", "", "GetX"),
        ("dio:", "", "Dio HTTP"),
        ("supabase_flutter", "supabase", "Supabase Flutter"),
        ("firebase_core", "firebase", "Firebase Flutter"),
        ("cloud_firestore", "firebase", "Cloud Firestore"),
        ("flutter_secure_storage", "", "Flutter Secure Storage"),
        ("google_generative_ai", "ai_llm", "Gemini Dart SDK"),
    ]:
        if needle in text:
            packages.add(label)
            if stack_tag:
                stacks.add(stack_tag)


def _inspect_python_manifest(py_path: Path, stacks: set[str], frameworks: list[str], packages: set[str]) -> None:
    stacks.add("python")
    py_text = (read_text_safe(py_path) or "").lower()
    for needle, stack_tag, fw_label, pkg_label in [
        ("django", "django", "Django", ""),
        ("fastapi", "fastapi", "FastAPI", ""),
        ("flask", "flask", "Flask", ""),
        ("sqlalchemy", "", "", "SQLAlchemy"),
        ("pydantic", "", "", "Pydantic"),
        ("supabase", "supabase", "", "Supabase Python"),
        ("firebase-admin", "firebase", "", "Firebase Admin"),
        ("openai", "ai_llm", "", "OpenAI SDK"),
        ("google-genai", "ai_llm", "", "Google GenAI"),
        ("google-generativeai", "ai_llm", "", "Gemini Python SDK"),
        ("anthropic", "ai_llm", "", "Anthropic SDK"),
        ("langchain", "ai_llm", "", "LangChain"),
        ("mcp", "ai_llm", "", "MCP Python"),
    ]:
        if re.search(rf"(?<![a-z0-9_-]){re.escape(needle)}(?![a-z0-9_-])", py_text):
            if stack_tag:
                stacks.add(stack_tag)
            if fw_label and fw_label not in frameworks:
                frameworks.append(fw_label)
            if pkg_label:
                packages.add(pkg_label)


def detect_stack(repo_root: Path) -> dict[str, Any]:
    """Universal recursive monorepo stack profiler & zero-token risk-ranked Audit Dossier builder."""
    stacks: set[str] = set()
    frameworks: list[str] = []
    packages_highlight: set[str] = set()
    languages: dict[str, int] = {}
    language_loc: dict[str, int] = {}
    sub_projects: list[dict[str, str]] = []
    key_files: dict[str, list[str]] = {
        "configs": [],
        "routes": [],
        "controllers": [],
        "models": [],
        "migrations": [],
        "frontend_entries": [],
        "infra": [],
    }
    risk_ranked_files: list[dict[str, Any]] = []
    dir_file_counts: dict[str, int] = {}
    has_db_signal = False
    has_frontend_signal = False
    has_mobile_signal = False

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        fname = fpath.name.lower()
        ext = fpath.suffix.lower()
        parent_rel = Path(rel).parent.as_posix()
        top_dir = rel.split("/")[0] if "/" in rel else "."
        dir_file_counts[top_dir] = dir_file_counts.get(top_dir, 0) + 1

        # 1. Recursive Manifest Detection (Monorepo-Aware!)
        if fname == "composer.json":
            _inspect_composer(fpath, parent_rel, stacks, frameworks, packages_highlight)
            sub_projects.append({"path": parent_rel, "kind": "php/composer"})
        elif fname == "package.json":
            _inspect_package_json(fpath, parent_rel, stacks, frameworks, packages_highlight)
            sub_projects.append({"path": parent_rel, "kind": "nodejs/package.json"})
        elif fname == "pubspec.yaml":
            _inspect_pubspec(fpath, parent_rel, stacks, frameworks, packages_highlight)
            sub_projects.append({"path": parent_rel, "kind": "dart/flutter"})
        elif fname in {"requirements.txt", "pyproject.toml", "pipfile"}:
            _inspect_python_manifest(fpath, stacks, frameworks, packages_highlight)
            sub_projects.append({"path": parent_rel, "kind": "python"})
        elif fname == "go.mod":
            stacks.add("go")
            frameworks.append("Go")
            sub_projects.append({"path": parent_rel, "kind": "go"})
        elif fname == "cargo.toml":
            stacks.add("rust")
            frameworks.append("Rust")
            sub_projects.append({"path": parent_rel, "kind": "rust"})
        elif fname in {"pom.xml", "build.gradle", "build.gradle.kts"}:
            stacks.add("java")
            if fname.endswith(".kts"):
                stacks.add("kotlin")
            sub_projects.append({"path": parent_rel, "kind": "java/gradle"})
        elif ext == ".csproj":
            stacks.add("csharp")
            frameworks.append(".NET / C#")
            sub_projects.append({"path": parent_rel, "kind": "dotnet"})
        elif fname == "gemfile":
            stacks.add("ruby")
            sub_projects.append({"path": parent_rel, "kind": "ruby"})
        elif fname == "package.swift":
            stacks.add("swift")
            sub_projects.append({"path": parent_rel, "kind": "swift"})
        elif fname in {"firebase.json", "firestore.rules", "storage.rules"}:
            stacks.add("firebase")
            packages_highlight.add("Firebase")
            has_db_signal = True
        elif lower.startswith("supabase/") or "/supabase/" in lower:
            stacks.add("supabase")
            packages_highlight.add("Supabase")
            has_db_signal = True
        elif fname.startswith("dockerfile") or fname.startswith("docker-compose"):
            stacks.add("docker")
            packages_highlight.add("Docker")
            key_files["infra"].append(rel)
        elif lower.startswith(".github/workflows/") and ext in {".yml", ".yaml"}:
            stacks.add("ci_cd")
            packages_highlight.add("GitHub Actions")
            key_files["infra"].append(rel)
        elif ext == ".tf":
            stacks.add("terraform")
            packages_highlight.add("Terraform")
            key_files["infra"].append(rel)
        elif fname == "wp-config.php" or fname == "wp-config-sample.php":
            stacks.add("php")
            stacks.add("wordpress")
            frameworks.append("WordPress")

        # 2. Language counting (skip generated files from language skew)
        if not is_generated_file(rel):
            lang_label = None
            if lower.endswith(".blade.php"):
                lang_label = "Blade (Laravel)"
                stacks.add("php")
                stacks.add("laravel")
                has_frontend_signal = True
            elif ext in EXT_LANGUAGE_MAP:
                lang_label = EXT_LANGUAGE_MAP[ext]
                if ext == ".php":
                    stacks.add("php")
                elif ext in {".ts", ".tsx"}:
                    stacks.add("typescript")
                    stacks.add("javascript")
                elif ext in {".js", ".jsx", ".mjs", ".cjs"}:
                    stacks.add("javascript")
                elif ext == ".py":
                    stacks.add("python")
                elif ext == ".dart":
                    stacks.add("dart")
                elif ext == ".go":
                    stacks.add("go")
                elif ext == ".rs":
                    stacks.add("rust")
                elif ext == ".vue":
                    stacks.add("vue")
                    has_frontend_signal = True
                elif ext == ".svelte":
                    stacks.add("svelte")
                    has_frontend_signal = True
                elif ext == ".astro":
                    stacks.add("astro")
                    has_frontend_signal = True
                elif ext == ".sol":
                    stacks.add("solidity")

            if lang_label:
                languages[lang_label] = languages.get(lang_label, 0) + 1
                txt = read_text_safe(fpath)
                if txt is not None:
                    language_loc[lang_label] = language_loc.get(lang_label, 0) + (txt.count("\n") + 1)

        # Track DB / Frontend / Mobile signals
        if "migrations/" in lower or ext in {".prisma", ".sql"} or "models/" in lower or "schema" in fname:
            has_db_signal = True
        if ext in {".tsx", ".jsx", ".vue", ".svelte", ".astro", ".html", ".css", ".scss"} or lower.endswith(".blade.php"):
            has_frontend_signal = True
        if ext == ".dart" or stacks & {"flutter", "react_native", "swift", "kotlin"}:
            has_mobile_signal = True
            has_frontend_signal = True

        # 3. Classify key files (monorepo-safe basename/path matching)
        if fname in {
            "composer.json", "package.json", "pubspec.yaml", "pyproject.toml", "requirements.txt",
            ".env.example", "next.config.js", "next.config.mjs", "next.config.ts",
            "schema.prisma", "firestore.rules", "storage.rules",
        } or lower.endswith(("config/app.php", "config/cors.php", "config/session.php", "config/auth.php")):
            if len(key_files["configs"]) < 30:
                key_files["configs"].append(rel)
        elif ("routes/" in lower and ext in {".php", ".ts", ".js", ".py"}) or "router" in lower or "/api/" in lower:
            if len(key_files["routes"]) < 30:
                key_files["routes"].append(rel)
        elif ("controller" in lower or "handler" in lower or "livewire" in lower) and ext in {".php", ".ts", ".js", ".py", ".go", ".dart"}:
            if len(key_files["controllers"]) < 35:
                key_files["controllers"].append(rel)
        elif ("models/" in lower or "entities/" in lower) and ext in {".php", ".ts", ".js", ".py", ".dart"}:
            if len(key_files["models"]) < 35:
                key_files["models"].append(rel)
        elif "migrations/" in lower or ext in {".prisma", ".sql"}:
            if len(key_files["migrations"]) < 35:
                key_files["migrations"].append(rel)
        elif any(seg in lower for seg in ("src/app/", "app/", "src/pages/", "pages/", "resources/views/", "lib/screens/", "lib/pages/", "lib/widgets/")) and ext in {".tsx", ".jsx", ".vue", ".svelte", ".php", ".dart"}:
            if len(key_files["frontend_entries"]) < 35:
                key_files["frontend_entries"].append(rel)

        # 4. Risk-rank file for Token-Efficient Audit Dossier (skip generated files)
        if not is_generated_file(rel):
            best_score = 0
            best_dom = "logic"
            for score_val, dom_tag, pat in RISK_PATH_PATTERNS:
                if pat.search(rel):
                    if score_val > best_score:
                        best_score = score_val
                        best_dom = dom_tag
            if best_score > 0:
                risk_ranked_files.append({"file": rel, "risk_score": best_score, "domain_hint": best_dom})

    # Deduplicate frameworks while keeping order
    dedup_fw: list[str] = []
    for fw in frameworks:
        if fw not in dedup_fw:
            dedup_fw.append(fw)
    if not dedup_fw and languages:
        top_lang = max(languages.items(), key=lambda kv: kv[1])[0]
        dedup_fw.append(f"{top_lang} Project")

    # Compute language share (%)
    total_lang_files = sum(languages.values()) or 1
    language_share = {
        k: round((v / total_lang_files) * 100, 1)
        for k, v in sorted(languages.items(), key=lambda kv: kv[1], reverse=True)
    }

    # Determine project type & active domains (for smart N/A redistribution)
    unique_sub_dirs = {sp["path"] for sp in sub_projects}
    if len(unique_sub_dirs) >= 2:
        project_type = "monorepo"
    elif stacks & {"flutter", "react_native"}:
        project_type = "mobile_app"
    elif stacks & {"ai_llm"} and not has_frontend_signal:
        project_type = "ai_backend"
    elif has_frontend_signal and not has_db_signal and not (stacks & {"laravel", "express", "nestjs", "django", "fastapi", "flask", "go", "rails"}):
        project_type = "static_or_spa_frontend"
    elif has_db_signal and not has_frontend_signal:
        project_type = "api_backend"
    elif not has_db_signal and not has_frontend_signal:
        project_type = "cli_or_library"
    else:
        project_type = "fullstack_app"

    if stacks & {"prisma", "drizzle", "supabase", "firebase", "laravel", "django"}:
        has_db_signal = True

    active_domains = ["security", "logic", "ops"]
    if has_db_signal:
        active_domains.append("database")
    if has_frontend_signal or has_mobile_signal:
        active_domains.append("frontend")

    # Recommended AI subagents (Zero-Waste Dynamic Dispatch!)
    recommended_subagents = ["security_auth_20check", "logic_vibecode"]
    if "database" in active_domains:
        recommended_subagents.append("database_performance")
    if "frontend" in active_domains:
        recommended_subagents.append("mobile_ux_qa" if has_mobile_signal and not (stacks & {"laravel", "nextjs", "react", "vue"}) else "frontend_ux_qa")
    if "ai_llm" in stacks:
        recommended_subagents.append("ai_llm_security")

    # Top risk-ranked files grouped by domain for zero-waste AI dossier
    risk_ranked_files.sort(key=lambda x: (-x["risk_score"], x["file"]))
    dossier_by_domain: dict[str, list[str]] = {d: [] for d in ("security", "logic", "database", "frontend", "ops")}
    for item in risk_ranked_files:
        d = item["domain_hint"]
        if len(dossier_by_domain[d]) < 15:
            dossier_by_domain[d].append(item["file"])

    excluded_stacks = sorted(ALL_KNOWN_STACKS - stacks)
    git_meta = get_git_metadata(repo_root)

    return {
        "stacks": sorted(stacks),
        "active_stacks": sorted(stacks),
        "excluded_stacks": excluded_stacks,
        "frameworks": dedup_fw,
        "packages_highlight": sorted(packages_highlight),
        "languages": dict(sorted(languages.items(), key=lambda kv: kv[1], reverse=True)),
        "language_share": language_share,
        "language_loc": dict(sorted(language_loc.items(), key=lambda kv: kv[1], reverse=True)),
        "project_type": project_type,
        "sub_projects": sub_projects[:20],
        "active_domains": active_domains,
        "recommended_subagents": recommended_subagents,
        "key_files": key_files,
        "dossier": {
            "top_risk_files": [x["file"] for x in risk_ranked_files[:30]],
            "by_domain": dossier_by_domain,
            "directory_overview": dict(sorted(dir_file_counts.items(), key=lambda kv: kv[1], reverse=True)[:25]),
        },
        "git": git_meta,
    }
