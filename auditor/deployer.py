"""Auto-deploy static Workspace portal (dist_portal/) via Netlify API (zero-dep), Vercel CLI, or separate Git repo."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from .scanners.common import safe_rmtree


class DeployError(RuntimeError):
    pass


def zip_portal_in_memory(portal_dir: Path) -> bytes:
    """Packs dist_portal/ into an in-memory ZIP archive with POSIX relative paths (0 temp disk files)."""
    root = portal_dir.resolve()
    if not (root / "index.html").exists():
        raise DeployError("dist_portal/index.html belum ada. Jalankan Build Portal terlebih dahulu.")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(root.rglob("*")):
            if fpath.is_file():
                arcname = fpath.relative_to(root).as_posix()
                zf.write(fpath, arcname=arcname)
    return buf.getvalue()


def deploy_netlify_zip(portal_dir: Path, site_id: str, auth_token: str) -> dict[str, Any]:
    """Deploys dist_portal/ directly to Netlify official ZIP Deploy API (no netlify-cli install needed!)."""
    site_id = site_id.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
    auth_token = auth_token.strip()
    if not site_id or not auth_token:
        raise DeployError("Netlify Site ID (atau domain .netlify.app) dan Personal Access Token wajib diisi di Settings.")

    zip_bytes = zip_portal_in_memory(portal_dir)
    url = f"https://api.netlify.com/api/v1/sites/{site_id}/deploys"
    req = urllib.request.Request(
        url,
        data=zip_bytes,
        headers={
            "Authorization": f"Bearer {auth_token}",
            "Content-Type": "application/zip",
            "User-Agent": "Repo-Doctor-Deployer/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        live_url = data.get("ssl_url") or data.get("deploy_ssl_url") or data.get("url") or f"https://{site_id}"
        return {
            "provider": "netlify_api",
            "deploy_id": data.get("id", ""),
            "state": data.get("state", "ready"),
            "url": live_url,
            "zip_kb": round(len(zip_bytes) / 1024, 1),
        }
    except urllib.error.HTTPError as e:
        err = e.read().decode("utf-8", errors="replace")
        if e.code == 401:
            raise DeployError("Token Netlify tidak valid (HTTP 401). Cek ulang Personal Access Token kamu.") from e
        if e.code == 404:
            raise DeployError(
                f"Site Netlify '{site_id}' tidak ditemukan (HTTP 404). Pastikan situs sudah di-Claim di akun Netlify "
                "dan Site ID / nama domain benar."
            ) from e
        raise DeployError(f"Netlify API error HTTP {e.code}: {err}") from e
    except Exception as e:
        raise DeployError(f"Gagal deploy ke Netlify: {e}") from e


def deploy_vercel_cli(portal_dir: Path, vercel_token: str = "") -> dict[str, Any]:
    """Deploys dist_portal/ to Vercel production via npx vercel CLI."""
    npx_bin = shutil.which("npx") or shutil.which("npx.cmd")
    if not npx_bin:
        raise DeployError("Node.js / npx tidak ditemukan untuk Vercel CLI.")
    cmd = [npx_bin, "--yes", "vercel", str(portal_dir.resolve()), "--prod", "--yes"]
    if vercel_token.strip():
        cmd.extend(["--token", vercel_token.strip()])
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if res.returncode != 0:
        msg = (res.stderr or res.stdout or "").strip()
        raise DeployError(f"Vercel CLI gagal: {msg}")
    lines = [l.strip() for l in (res.stdout or "").splitlines() if l.strip().startswith("http")]
    live_url = lines[-1] if lines else ""
    return {
        "provider": "vercel_cli",
        "state": "ready",
        "url": live_url,
    }


def deploy_git_portal(portal_dir: Path, repo_url: str, branch: str = "main") -> dict[str, Any]:
    """Force-pushes clean static dist_portal/ snapshot to a dedicated separate portal Git repo (auto-triggers Netlify/Vercel/GH Pages)."""
    repo_url = repo_url.strip()
    if not repo_url:
        raise DeployError("URL repo Git khusus portal (terpisah dari repo-doctor) wajib diisi.")
    if not shutil.which("git"):
        raise DeployError("Git tidak ditemukan.")

    tmp_dir = Path(tempfile.mkdtemp(prefix="repo_doctor_deploy_"))
    try:
        shutil.copytree(portal_dir, tmp_dir / "site")
        site_dir = tmp_dir / "site"
        for cmd in [
            ["git", "init", "-b", branch],
            ["git", "add", "."],
            ["git", "commit", "-m", "chore: auto-publish audit workspace portal"],
            ["git", "remote", "add", "origin", repo_url],
            ["git", "push", "--force", "origin", branch],
        ]:
            res = subprocess.run(cmd, cwd=str(site_dir), capture_output=True, text=True, timeout=120)
            if res.returncode != 0:
                raise DeployError(f"Git deploy gagal ({' '.join(cmd)}): {(res.stderr or res.stdout).strip()}")
        return {
            "provider": "git_repo",
            "state": "pushed",
            "url": repo_url,
            "branch": branch,
        }
    finally:
        safe_rmtree(tmp_dir)


def deploy_portal(portal_dir: Path, settings: dict[str, str]) -> dict[str, Any]:
    provider = (settings.get("deploy_provider") or "netlify_api").strip().lower()
    if provider == "netlify_api":
        return deploy_netlify_zip(
            portal_dir,
            site_id=settings.get("netlify_site_id", ""),
            auth_token=settings.get("netlify_token", ""),
        )
    if provider == "vercel_cli":
        return deploy_vercel_cli(portal_dir, vercel_token=settings.get("vercel_token", ""))
    if provider == "git_repo":
        return deploy_git_portal(
            portal_dir,
            repo_url=settings.get("portal_git_url", ""),
            branch=settings.get("portal_git_branch", "main") or "main",
        )
    raise DeployError(f"Provider deploy tidak dikenal: {provider}")
