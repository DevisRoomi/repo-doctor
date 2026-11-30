"""Auto-detect target repository tech stack, key files, and handle GitHub auto-clone/cleanup."""

from __future__ import annotations

import contextlib
import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Iterator

from .scanners.common import iter_repo_files, safe_rmtree


GITHUB_URL_RE = re.compile(
    r"^(https?://(www\.)?(github\.com|gitlab\.com|bitbucket\.org)/[^\s]+|git@[^\s]+)$",
    re.IGNORECASE,
)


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


@contextlib.contextmanager
def resolve_target(target: str) -> Iterator[tuple[Path, bool]]:
    """
    Yields (local_repo_path, was_cloned_temp).
    If target is a Git URL, performs shallow clone (--depth 1) into temp dir
    and ALWAYS deletes it on exit so 0 bytes remain on disk.
    """
    if is_git_url(target):
        temp_dir = Path(tempfile.mkdtemp(prefix="repo_auditor_clone_"))
        clone_dest = temp_dir / "repo"
        try:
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


def detect_stack(repo_root: Path) -> dict[str, Any]:
    stacks: list[str] = []
    frameworks: list[str] = []
    languages: dict[str, int] = {}
    packages_highlight: list[str] = []
    key_files: dict[str, list[str]] = {
        "configs": [],
        "routes": [],
        "controllers": [],
        "models": [],
        "migrations": [],
        "frontend_entries": [],
    }

    composer_path = repo_root / "composer.json"
    package_path = repo_root / "package.json"
    req_path = repo_root / "requirements.txt"
    pyproject_path = repo_root / "pyproject.toml"

    # PHP / Laravel
    if composer_path.exists():
        stacks.append("php")
        try:
            comp = json.loads(composer_path.read_text(encoding="utf-8", errors="replace"))
            req = {**comp.get("require", {}), **comp.get("require-dev", {})}
            if "laravel/framework" in req or (repo_root / "artisan").exists():
                stacks.append("laravel")
                frameworks.append(f"Laravel ({req.get('laravel/framework', 'detected')})")
            for pkg, label in [
                ("livewire/livewire", "Livewire"),
                ("filament/filament", "Filament"),
                ("inertiajs/inertia-laravel", "Inertia.js"),
                ("laravel/sanctum", "Laravel Sanctum"),
                ("spatie/laravel-permission", "Spatie Permission"),
                ("midtrans/midtrans-php", "Midtrans PHP"),
            ]:
                if pkg in req:
                    packages_highlight.append(label)
        except json.JSONDecodeError:
            pass

    # Node / JS / TS
    if package_path.exists():
        stacks.append("nodejs")
        try:
            pkg = json.loads(package_path.read_text(encoding="utf-8", errors="replace"))
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            if "next" in deps:
                stacks.append("nextjs")
                frameworks.append(f"Next.js ({deps['next']})")
            if "react" in deps:
                stacks.append("react")
                if "next" not in deps:
                    frameworks.append(f"React ({deps['react']})")
            if "vue" in deps:
                stacks.append("vue")
                frameworks.append(f"Vue ({deps['vue']})")
            if "express" in deps:
                stacks.append("express")
                frameworks.append(f"Express ({deps['express']})")
            if "@nestjs/core" in deps:
                stacks.append("nestjs")
                frameworks.append("NestJS")
            if "vite" in deps:
                packages_highlight.append("Vite")
            if "tailwindcss" in deps:
                packages_highlight.append("Tailwind CSS")
            if "prisma" in deps or "@prisma/client" in deps:
                stacks.append("prisma")
                packages_highlight.append("Prisma ORM")
            if "typescript" in deps:
                packages_highlight.append("TypeScript")
        except json.JSONDecodeError:
            pass

    # Python
    if req_path.exists() or pyproject_path.exists():
        stacks.append("python")
        py_text = ""
        if req_path.exists():
            py_text += req_path.read_text(encoding="utf-8", errors="replace").lower()
        if pyproject_path.exists():
            py_text += pyproject_path.read_text(encoding="utf-8", errors="replace").lower()
        if "django" in py_text:
            frameworks.append("Django")
        if "fastapi" in py_text:
            frameworks.append("FastAPI")
        if "flask" in py_text:
            frameworks.append("Flask")

    # Walk files to map languages & key files
    ext_map = {
        ".php": "PHP",
        ".ts": "TypeScript",
        ".tsx": "TypeScript (React)",
        ".js": "JavaScript",
        ".jsx": "JavaScript (React)",
        ".vue": "Vue",
        ".py": "Python",
        ".css": "CSS",
        ".scss": "SCSS",
        ".sql": "SQL",
        ".html": "HTML",
    }

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        ext = fpath.suffix.lower()
        if lower.endswith(".blade.php"):
            languages["Blade (Laravel)"] = languages.get("Blade (Laravel)", 0) + 1
        elif ext in ext_map:
            lang = ext_map[ext]
            languages[lang] = languages.get(lang, 0) + 1

        # Classify key files (capped per bucket)
        if lower in {"composer.json", "package.json", ".env.example", "next.config.js", "next.config.mjs", "next.config.ts", "prisma/schema.prisma", "config/app.php", "config/cors.php"}:
            key_files["configs"].append(rel)
        elif (lower.startswith("routes/") and ext == ".php") or "router" in lower or "/api/" in lower:
            if len(key_files["routes"]) < 25:
                key_files["routes"].append(rel)
        elif "controller" in lower and ext in {".php", ".ts", ".js"}:
            if len(key_files["controllers"]) < 30:
                key_files["controllers"].append(rel)
        elif ("app/models/" in lower or "/models/" in lower) and ext in {".php", ".ts", ".js", ".py"}:
            if len(key_files["models"]) < 30:
                key_files["models"].append(rel)
        elif "migrations/" in lower or ext == ".prisma" or ext == ".sql":
            if len(key_files["migrations"]) < 30:
                key_files["migrations"].append(rel)
        elif lower.startswith(("src/app/", "app/", "src/pages/", "pages/", "resources/views/")) and ext in {".tsx", ".jsx", ".vue", ".php"}:
            if len(key_files["frontend_entries"]) < 30:
                key_files["frontend_entries"].append(rel)

    if not frameworks and languages:
        top_lang = max(languages.items(), key=lambda kv: kv[1])[0]
        frameworks.append(f"{top_lang} Project")

    return {
        "stacks": sorted(set(stacks)),
        "frameworks": frameworks,
        "packages_highlight": sorted(set(packages_highlight)),
        "languages": dict(sorted(languages.items(), key=lambda kv: kv[1], reverse=True)),
        "key_files": key_files,
    }
