"""Optional opt-in safe test suite runner (--run-tests) with timeout and Laravel config-cache safety guard."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import Any


def run_repo_tests(repo_root: Path, timeout: int = 120) -> dict[str, Any]:
    cmd: list[str] | None = None
    runner_name = ""

    if (repo_root / "artisan").exists() and (repo_root / "vendor").exists() and shutil.which("php"):
        # Safety Guard: Never execute Laravel tests when bootstrap/cache/config.php is cached!
        # Cached config makes Laravel ignore phpunit.xml sqlite :memory: and can wipe a local dev MySQL DB.
        if (repo_root / "bootstrap" / "cache" / "config.php").exists():
            return {
                "ran": False,
                "runner": "Laravel Artisan Test (DIBLOKIR demi keamanan)",
                "passed": None,
                "duration_sec": 0.0,
                "output_tail": (
                    "SAFETY GUARD: bootstrap/cache/config.php terdeteksi aktif! "
                    "Menjalankan 'php artisan test' saat config ter-cache berisiko menimpa database dev lokal. "
                    "Jalankan 'php artisan config:clear' dulu sebelum mengetes."
                ),
            }
        cmd = ["php", "artisan", "test"]
        runner_name = "Laravel Artisan Test"
    elif (repo_root / "pubspec.yaml").exists() and (repo_root / "test").exists():
        pub_text = (repo_root / "pubspec.yaml").read_text(encoding="utf-8", errors="replace").lower()
        if "flutter:" in pub_text and shutil.which("flutter"):
            cmd = ["flutter", "test"]
            runner_name = "Flutter Test"
        elif shutil.which("dart"):
            cmd = ["dart", "test"]
            runner_name = "Dart Test"
    elif (repo_root / "package.json").exists() and (repo_root / "node_modules").exists() and shutil.which("npm"):
        pkg_text = (repo_root / "package.json").read_text(encoding="utf-8", errors="replace")
        if '"vitest"' in pkg_text:
            cmd = ["npx", "vitest", "run"]
            runner_name = "Vitest"
        elif '"jest"' in pkg_text:
            cmd = ["npx", "jest", "--watchAll=false"]
            runner_name = "Jest"
        elif '"test"' in pkg_text and "no test specified" not in pkg_text:
            cmd = ["npm", "test", "--", "--watchAll=false"]
            runner_name = "npm test"
    elif (repo_root / "go.mod").exists() and shutil.which("go"):
        cmd = ["go", "test", "./..."]
        runner_name = "Go Test"
    elif (repo_root / "Cargo.toml").exists() and shutil.which("cargo"):
        cmd = ["cargo", "test"]
        runner_name = "Cargo Test"
    elif ((repo_root / "pytest.ini").exists() or (repo_root / "tests").exists()) and shutil.which("pytest"):
        cmd = ["pytest", "-q"]
        runner_name = "pytest"

    if not cmd:
        return {
            "ran": False,
            "runner": "Tidak terdeteksi / vendor & node_modules belum terinstal",
            "passed": None,
            "duration_sec": 0.0,
            "output_tail": "",
        }

    start = time.monotonic()
    try:
        res = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=timeout)
        dur = round(time.monotonic() - start, 2)
        combined = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        tail = "\n".join(combined.splitlines()[-25:])
        return {
            "ran": True,
            "runner": runner_name,
            "passed": res.returncode == 0,
            "exit_code": res.returncode,
            "duration_sec": dur,
            "output_tail": tail,
        }
    except subprocess.TimeoutExpired:
        return {
            "ran": True,
            "runner": runner_name,
            "passed": False,
            "exit_code": -1,
            "duration_sec": float(timeout),
            "output_tail": f"Test dihentikan karena melewati batas waktu {timeout} detik.",
        }
    except Exception as e:
        return {
            "ran": False,
            "runner": runner_name,
            "passed": False,
            "duration_sec": 0.0,
            "output_tail": str(e),
        }
