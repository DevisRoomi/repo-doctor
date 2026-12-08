"""Git history secret & sensitive tracked file scanner (Check #2, #4, #14)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

from ..scanners.common import mask_secret

HISTORY_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("AWS Access Key", "AKIA", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("OpenAI API Key", "sk-", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("Google / Gemini API Key", "AIza", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,45}\b")),
    ("GitHub Token", "gh", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Stripe Live Secret Key", "sk_live", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b")),
    ("Midtrans Server Key", "Mid-server", re.compile(r"\b(?:SB-)?Mid-server-[A-Za-z0-9_-]{15,}\b")),
    ("Xendit API Key", "xnd_", re.compile(r"\bxnd_(?:production|development)_[A-Za-z0-9]{20,}\b")),
    ("Slack Token", "xox", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("Private Key Block", "PRIVATE KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


def list_tracked_sensitive_files(repo_root: Path) -> dict[str, list[str]]:
    """Lists git-tracked .env*, private key files, and committed DB/dump files."""
    out: dict[str, list[str]] = {"env_files": [], "key_files": [], "db_files": []}
    if not (repo_root / ".git").exists():
        return out
    try:
        res = subprocess.run(
            ["git", "ls-files"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode != 0:
            return out
        for line in res.stdout.splitlines():
            rel = line.strip()
            if not rel:
                continue
            low = rel.lower()
            name = Path(low).name
            # .env* except safe templates
            if (name == ".env" or name.startswith(".env.")) and not any(
                safe in name for safe in (".example", ".sample", ".template", ".dist")
            ):
                out["env_files"].append(rel)
            elif name.endswith((".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", "serviceaccountkey.json", "firebase-adminsdk.json")):
                out["key_files"].append(rel)
            elif name.endswith((".sqlite", ".sqlite3", ".db", ".dump")) or (
                name.endswith(".sql") and any(k in low for k in ("dump", "backup", "export", "prod", "database"))
            ):
                out["db_files"].append(rel)
    except Exception:
        pass
    return out


def scan_git_history_secrets(repo_root: Path, max_commits: int = 200) -> dict[str, Any]:
    """Scans recent Git commit diffs for leaked secrets (even if later deleted in HEAD)."""
    result: dict[str, Any] = {"scanned": False, "commits_inspected": 0, "leaks": []}
    if not (repo_root / ".git").exists():
        return result

    try:
        cnt_res = subprocess.run(
            ["git", "rev-list", "--count", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=10,
        )
        if cnt_res.returncode != 0:
            return result
        available = int((cnt_res.stdout or "0").strip() or "0")
        if available <= 0:
            return result

        # Inspect patches for added lines (+...) across up to max_commits, skipping huge binary/lock diffs
        log_res = subprocess.run(
            [
                "git", "log", f"-n{min(max_commits, available)}",
                "--pretty=format:===COMMIT:%h===",
                "-p", "--no-color", "--", ".",
                ":!*.lock", ":!package-lock.json", ":!composer.lock", ":!*.min.js",
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
        )
        result["scanned"] = True
        result["commits_inspected"] = min(max_commits, available)

        cur_commit = ""
        cur_file = ""
        seen: set[tuple[str, str]] = set()
        # Cap scanned diff text to 4 MB to stay lightning-fast
        text = (log_res.stdout or "")[:4_000_000]
        for raw_line in text.splitlines():
            if raw_line.startswith("===COMMIT:"):
                cur_commit = raw_line.replace("===COMMIT:", "").replace("===", "").strip()
                continue
            if raw_line.startswith("+++ b/"):
                cur_file = raw_line[6:].strip()
                continue
            if not raw_line.startswith("+") or raw_line.startswith("+++"):
                continue
            low_f = cur_file.lower()
            if any(skip in low_f for skip in (".env.example", "test", "fixture", "mock", "spec")):
                continue
            added = raw_line[1:]
            for label, _hint, pat in HISTORY_SECRET_PATTERNS:
                m = pat.search(added)
                if m:
                    val = m.group(0)
                    # Ignore obvious dummy placeholders
                    if any(ph in val.lower() for ph in ("example", "xxxxxx", "1234567890", "dummy", "placeholder", "your_")):
                        continue
                    dedup_key = (cur_file, label)
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)
                    result["leaks"].append(
                        {
                            "commit": cur_commit,
                            "file": cur_file or "(git history)",
                            "label": label,
                            "masked_value": mask_secret(val),
                        }
                    )
                    if len(result["leaks"]) >= 8:
                        return result
    except Exception:
        pass
    return result
