"""Structure, web-serving giant asset detector (skipping docs/screenshots), .env hygiene, and git safety scanner."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..config import ASSET_EXTENSIONS, DEFAULT_ASSET_HIGH_KB, DEFAULT_ASSET_WARN_KB
from ..parsers.git_history import list_tracked_sensitive_files
from .common import iter_repo_files, make_finding, read_text_safe

ENV_KEY_RE = re.compile(r"^\s*([A-Z][A-Z0-9_]+)\s*=", re.MULTILINE)
NON_WEB_ASSET_DIRS = {"docs", "doc", "screenshots", "screenshot", ".github", "design", "mockups", "examples"}


def _is_non_web_doc_asset(rel_posix: str) -> bool:
    parts = rel_posix.lower().split("/")
    return any(p in NON_WEB_ASSET_DIRS for p in parts[:-1])


def scan_structure(
    repo_root: Path,
    warn_kb: int = DEFAULT_ASSET_WARN_KB,
    high_kb: int = DEFAULT_ASSET_HIGH_KB,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    large_assets: list[dict[str, Any]] = []
    total_files = 0
    total_loc = 0

    for fpath, rel in iter_repo_files(repo_root, include_assets=True):
        total_files += 1
        try:
            size_bytes = fpath.stat().st_size
        except OSError:
            continue
        ext = fpath.suffix.lower()

        if ext in ASSET_EXTENSIONS:
            # FP Guard: skip README/documentation screenshots outside web-served assets!
            if _is_non_web_doc_asset(rel):
                continue
            size_kb = round(size_bytes / 1024, 1)
            if size_kb >= warn_kb:
                sev = "High" if size_kb >= high_kb else "Medium"
                large_assets.append({"file": rel, "size_kb": size_kb, "severity": sev})
        else:
            text = read_text_safe(fpath)
            if text is not None:
                total_loc += text.count("\n") + 1

    large_assets.sort(key=lambda x: x["size_kb"], reverse=True)
    for asset in large_assets[:10]:
        sev = asset["severity"]
        findings.append(
            make_finding(
                rule_id="ASSET-LARGE-FILE",
                domain="frontend",
                severity=sev,
                priority="P1" if sev == "High" else "P2",
                confidence="High",
                title=f"Aset media terlalu besar ({asset['size_kb']} KB)",
                file=asset["file"],
                line=1,
                snippet=f"File: {asset['file']} ({asset['size_kb']} KB)",
                why_it_matters=(
                    "Gambar atau video berukuran jumbo bikin halaman website/aplikasi lama banget dibuka di HP user "
                    "(kuota boros, skor Google Lighthouse anjlok, pengunjung keburu kabur)."
                ),
                why_technical=f"Web/app asset exceeds {warn_kb} KB budget ({asset['size_kb']} KB), degrading LCP.",
                fix_recommendation=(
                    "Kompres gambar ke format WebP/AVIF (target < 200 KB) atau perkecil resolusi sesuai tampilan aslinya. "
                    "Untuk video besar, gunakan streaming/CDN atau kompres dengan FFmpeg."
                ),
                fix_code="# Contoh kompres gambar ke WebP:\ncwebp -q 80 input.png -o output.webp",
            )
        )

    # Check .env tracked in git, private keys, committed DBs, .gitignore, .env.example
    tracked_sensitive = list_tracked_sensitive_files(repo_root)
    env_status: dict[str, Any] = {
        "has_env_example": (repo_root / ".env.example").exists() or (repo_root / ".env.sample").exists(),
        "has_gitignore": (repo_root / ".gitignore").exists(),
        "env_tracked_in_git": bool(tracked_sensitive["env_files"]),
        "tracked_env_files": tracked_sensitive["env_files"],
        "tracked_key_files": tracked_sensitive["key_files"],
        "tracked_db_files": tracked_sensitive["db_files"],
        "env_example_keys": [],
    }

    if tracked_sensitive["env_files"]:
        tracked = tracked_sensitive["env_files"]
        findings.append(
            make_finding(
                rule_id="GIT-ENV-TRACKED",
                domain="security",
                severity="Critical",
                priority="P0",
                confidence="High",
                check_no=2,
                owasp="A02:2025 Security Misconfiguration",
                cwe="CWE-200",
                title=f"File rahasia {', '.join(tracked[:3])} ikut ter-commit di Git!",
                file=tracked[0],
                line=1,
                snippet=f"Tracked in git: {', '.join(tracked)}",
                why_it_matters=(
                    "File .env berisi password database, APP_KEY, dan API key rahasia. "
                    "Kalau ikut masuk Git, siapa saja yang melihat repo bisa membajak server dan akun pihak ketigamu."
                ),
                why_technical="Environment secret file tracked by Git version control (CWE-200).",
                fix_recommendation=(
                    "Segera hapus dari tracking Git (tanpa menghapus file lokal), masukkan ke .gitignore, "
                    "dan GANTI SEMUA password/API key yang sempat bocor."
                ),
                fix_code="git rm --cached .env\necho \".env\" >> .gitignore\ngit commit -m \"Stop tracking .env\"",
            )
        )

    if not env_status["has_gitignore"]:
        findings.append(
            make_finding(
                rule_id="GIT-NO-GITIGNORE",
                domain="ops",
                severity="Medium",
                priority="P2",
                confidence="High",
                check_no=2,
                owasp="A02:2025 Security Misconfiguration",
                cwe="CWE-200",
                title="Tidak ditemukan file .gitignore di root proyek",
                file=".gitignore",
                line=1,
                snippet="(file .gitignore tidak ada)",
                why_it_matters=(
                    "Tanpa .gitignore, file rahasia (.env), folder ribuan file (node_modules/vendor), "
                    "dan cache sementara sangat mudah tidak sengaja ter-upload ke GitHub."
                ),
                fix_recommendation="Tambahkan file .gitignore standar sesuai framework yang dipakai.",
                fix_code=".env\n.env.*\n!.env.example\nnode_modules/\nvendor/\ndist/\n",
            )
        )

    if env_status["has_env_example"]:
        ex_path = (repo_root / ".env.example") if (repo_root / ".env.example").exists() else (repo_root / ".env.sample")
        txt = read_text_safe(ex_path) or ""
        env_status["env_example_keys"] = ENV_KEY_RE.findall(txt)
    elif any((repo_root / mf).exists() for mf in ("composer.json", "package.json", "pyproject.toml", "requirements.txt")):
        findings.append(
            make_finding(
                rule_id="ENV-NO-EXAMPLE",
                domain="ops",
                severity="Low",
                priority="P3",
                confidence="High",
                title="Tidak ada file .env.example sebagai panduan setup",
                file=".env.example",
                line=1,
                snippet="(file .env.example tidak ditemukan)",
                why_it_matters=(
                    "Developer lain (atau kamu sendiri di laptop baru) akan kebingungan environment variable "
                    "apa saja yang wajib diisi agar aplikasi bisa berjalan."
                ),
                fix_recommendation="Buat .env.example berisi daftar nama key tanpa nilai rahasia aslinya.",
            )
        )

    return {
        "total_files": total_files,
        "total_loc": total_loc,
        "large_assets": large_assets[:20],
        "env_status": env_status,
        "findings": findings,
    }
