#!/usr/bin/env python3
"""Single-Source-of-Truth Build Script for Repo Doctor v2.

Synchronizes:
1. Local Antigravity skill folder: C:\\Users\\Lenovo\\.gemini\\config\\skills\\repo-auditor\\
2. Commercial/Public Agensi package folder & ZIP:
   C:\\Users\\Lenovo\\.gemini\\antigravity\\scratch\\repo-doctor-agensi\\repo-doctor.zip

Guarantees 0% drift across local skill and Agensi distribution from 1 source repo!
"""

from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCAL_SKILL_DIR = Path.home() / ".gemini" / "config" / "skills" / "repo-auditor"
AGENSI_BASE = ROOT.parent / "repo-doctor-agensi"
AGENSI_PKG_DIR = AGENSI_BASE / "repo-doctor"
AGENSI_ZIP = AGENSI_BASE / "repo-doctor.zip"


def sync_local_skill() -> None:
    src = ROOT / "antigravity-skill"
    LOCAL_SKILL_DIR.mkdir(parents=True, exist_ok=True)
    for rel in ("SKILL.md", "references/findings_schema.json", "references/rubric.md"):
        s = src / rel
        d = LOCAL_SKILL_DIR / rel
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(s, d)
    print(f"[OK] Skill lokal tersinkron ke: {LOCAL_SKILL_DIR}")


def build_agensi_zip() -> None:
    if not AGENSI_BASE.exists():
        AGENSI_BASE.mkdir(parents=True, exist_ok=True)

    # Rebuild clean package directory from source-of-truth files
    if AGENSI_PKG_DIR.exists():
        shutil.rmtree(AGENSI_PKG_DIR)
    (AGENSI_PKG_DIR / "references").mkdir(parents=True, exist_ok=True)
    (AGENSI_PKG_DIR / "templates").mkdir(parents=True, exist_ok=True)

    # 1. Copy skill docs & references
    for rel in ("SKILL.md", "references/findings_schema.json", "references/rubric.md"):
        shutil.copy2(ROOT / "antigravity-skill" / rel, AGENSI_PKG_DIR / rel)

    # 2. Copy clean auditor engine + CLI + templates (skipping pycache, workspace_data, dist_portal)
    shutil.copy2(ROOT / "audit.py", AGENSI_PKG_DIR / "audit.py")
    shutil.copy2(ROOT / "server.py", AGENSI_PKG_DIR / "server.py")
    shutil.copy2(ROOT / "templates" / "report_template.html", AGENSI_PKG_DIR / "templates" / "report_template.html")
    shutil.copy2(ROOT / "templates" / "dashboard.html", AGENSI_PKG_DIR / "templates" / "dashboard.html")
    shutil.copy2(ROOT / "templates" / "portal_template.html", AGENSI_PKG_DIR / "templates" / "portal_template.html")

    def _ignore(_dir: str, names: list[str]) -> set[str]:
        return {n for n in names if n == "__pycache__" or n.endswith(".pyc")}

    shutil.copytree(ROOT / "auditor", AGENSI_PKG_DIR / "auditor", ignore=_ignore)

    # 3. Create clean ZIP archive
    if AGENSI_ZIP.exists():
        AGENSI_ZIP.unlink()
    with zipfile.ZipFile(AGENSI_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(AGENSI_PKG_DIR.rglob("*")):
            if fpath.is_file():
                arc = Path("repo-doctor") / fpath.relative_to(AGENSI_PKG_DIR)
                zf.write(fpath, arcname=arc.as_posix())

    kb = round(AGENSI_ZIP.stat().st_size / 1024, 1)
    print(f"[OK] Paket Agensi terbangun bersih (0% drift): {AGENSI_ZIP} ({kb} KB)")


def main() -> None:
    sync_local_skill()
    build_agensi_zip()


if __name__ == "__main__":
    main()
