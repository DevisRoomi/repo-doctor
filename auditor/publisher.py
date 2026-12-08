"""Publishes Workspace projects into a deploy-ready static portal (Vercel / Netlify / GitHub Pages).

- Locked folders (is_locked=True) are cryptographically encrypted with AES-256-GCM + PBKDF2.
- Open folders (is_locked=False) are published directly without password lock.
- Master Admin passwords are NEVER written to the published output!
"""

from __future__ import annotations

import html
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import DEFAULT_PORTAL_DIR, FOLDER_COLORS, TEMPLATES_DIR
from .scanners.common import safe_rmtree
from .storage import WorkspaceStorage

CRYPTO_HELPER = Path(__file__).resolve().parent / "crypto_helper.mjs"


def encrypt_with_node(plaintext: str, password: str) -> dict[str, Any]:
    if not shutil.which("node"):
        raise RuntimeError(
            "Node.js diperlukan untuk mengenkripsi folder ber-password (AES-256-GCM). "
            "Instal Node.js atau matikan kunci folder jika ingin publish tanpa enkripsi."
        )
    payload = json.dumps({"plaintext": plaintext, "password": password}, ensure_ascii=False)
    res = subprocess.run(
        ["node", str(CRYPTO_HELPER), "encrypt"],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Gagal mengenkripsi folder: {res.stderr.strip()}")
    return json.loads(res.stdout)


def decrypt_with_node(envelope: dict[str, Any], password: str) -> str:
    payload = json.dumps({"envelope": envelope, "password": password}, ensure_ascii=False)
    res = subprocess.run(
        ["node", str(CRYPTO_HELPER), "decrypt"],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    if res.returncode != 0:
        raise ValueError(f"Dekripsi gagal (password salah atau data rusak): {res.stderr.strip()}")
    return json.loads(res.stdout)["plaintext"]


def publish_static_portal(
    storage: WorkspaceStorage,
    out_dir: Path | str = DEFAULT_PORTAL_DIR,
    workspace_title: str = "Workspace",
) -> dict[str, Any]:
    out_path = Path(out_dir).resolve()
    if out_path.exists():
        safe_rmtree(out_path)
    data_dir = out_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    projects = storage.list_projects_with_reports(include_passwords=True)
    manifest_folders: list[dict[str, Any]] = []
    locked_count = 0
    open_count = 0

    for proj in projects:
        reports = proj.get("reports") or []
        folder_items: list[dict[str, Any]] = []
        latest_frameworks: list[str] = []
        for idx, rep in enumerate(reports):
            html_doc = storage.get_report_html(rep["id"]) or ""
            rem_md = storage.get_report_remediation(rep["id"]) or ""
            if idx == 0:
                latest_frameworks = (rep.get("summary") or {}).get("frameworks") or []
            folder_items.append(
                {
                    "id": rep["id"],
                    "title": rep["title"],
                    "mode": rep["mode"],
                    "score": rep["score"],
                    "grade": rep["grade"],
                    "ruleset_version": rep.get("ruleset_version", "1.0.0"),
                    "created_at": rep["created_at"],
                    "html": html_doc,
                    "remediation_md": rem_md,
                }
            )

        color_key = proj.get("color", "blue")
        color_info = FOLDER_COLORS.get(color_key, FOLDER_COLORS["blue"])
        slug = proj["slug"]
        is_locked = bool(proj["is_locked"])
        pw = (proj.get("password") or "").strip()

        bundle_payload = {
            "name": proj["name"],
            "slug": slug,
            "repo_url": proj.get("repo_url", ""),
            "latest_score": proj.get("latest_score"),
            "latest_grade": proj.get("latest_grade", ""),
            "frameworks": latest_frameworks,
            "score_history": proj.get("score_history", []),
            "items": folder_items,
        }

        if is_locked and pw:
            envelope = encrypt_with_node(json.dumps(bundle_payload, ensure_ascii=False), pw)
            data_file = f"data/{slug}.enc.json"
            (out_path / data_file).write_text(json.dumps(envelope, ensure_ascii=False), encoding="utf-8")
            locked_count += 1
        else:
            is_locked = False
            data_file = f"data/{slug}.json"
            (out_path / data_file).write_text(json.dumps(bundle_payload, ensure_ascii=False), encoding="utf-8")
            open_count += 1

        manifest_folders.append(
            {
                "name": proj["name"],
                "slug": slug,
                "color_hex": color_info["hex"],
                "color_dark": color_info["dark"],
                "item_count": len(folder_items),
                "is_locked": is_locked,
                "latest_score": None if is_locked else proj.get("latest_score"),
                "latest_grade": "" if is_locked else proj.get("latest_grade", ""),
                "score_history": [] if is_locked else [h["score"] for h in proj.get("score_history", [])[-6:]],
                "frameworks": [] if is_locked else latest_frameworks[:3],
                "data_file": data_file,
                "updated_at": proj.get("updated_at", ""),
            }
        )

    manifest = {
        "title": workspace_title,
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "folders": manifest_folders,
    }
    (data_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    # Render index.html with HTML-escaped workspace_title & embedded manifest
    tpl = (TEMPLATES_DIR / "portal_template.html").read_text(encoding="utf-8")
    safe_manifest_json = json.dumps(manifest, ensure_ascii=False).replace("</", "<\\/")
    safe_title = html.escape(workspace_title or "Workspace", quote=True)
    index_html = tpl.replace("{{WORKSPACE_TITLE}}", safe_title).replace("{{INITIAL_MANIFEST}}", safe_manifest_json)
    (out_path / "index.html").write_text(index_html, encoding="utf-8")

    # Also write .nojekyll so GitHub Pages serves everything smoothly
    (out_path / ".nojekyll").write_text("", encoding="utf-8")

    return {
        "out_dir": str(out_path),
        "total_folders": len(manifest_folders),
        "locked_folders": locked_count,
        "open_folders": open_count,
    }
