"""Cross-file environment variable usage & drift parser."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..scanners.common import is_test_or_docs_path, iter_repo_files, read_text_safe

ENV_DEF_RE = re.compile(r"^\s*([A-Z][A-Z0-9_]{2,})\s*=", re.MULTILINE)
ENV_USAGE_PATTERNS = [
    re.compile(r"\benv\s*\(\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]"),
    re.compile(r"\bprocess\.env\.([A-Z][A-Z0-9_]{2,})\b"),
    re.compile(r"\bprocess\.env\[['\"]([A-Z][A-Z0-9_]{2,})['\"]\]"),
    re.compile(r"\bimport\.meta\.env\.([A-Z][A-Z0-9_]{2,})\b"),
    re.compile(r"\bos\.(?:getenv|environ\.get)\s*\(\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]"),
    re.compile(r"\bos\.environ\[['\"]([A-Z][A-Z0-9_]{2,})['\"]\]"),
    re.compile(r"\bdotenv\.env\[['\"]([A-Z][A-Z0-9_]{2,})['\"]\]"),
    re.compile(r"\bString\.fromEnvironment\s*\(\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]"),
]

# Standard runtime/platform keys that don't need to be listed in .env.example
BUILTIN_ENV_KEYS = {
    "NODE_ENV", "PATH", "HOME", "USER", "PWD", "PORT", "HOST", "CI", "TZ", "LANG",
    "VERCEL", "VERCEL_URL", "NETLIFY", "GITHUB_ACTIONS", "DEBUG", "TESTING", "APP_ENV",
    "MODE", "BASE_URL", "PROD", "DEV", "SSR",
}


LARAVEL_FRAMEWORK_CONFIGS = {
    "config/app.php", "config/auth.php", "config/cache.php", "config/database.php",
    "config/filesystems.php", "config/logging.php", "config/mail.php", "config/queue.php",
    "config/session.php", "config/broadcasting.php", "config/hashing.php", "config/view.php",
}


def analyze_env_drift(repo_root: Path) -> dict[str, Any]:
    """Compares keys declared in .env.example files against keys referenced across source code."""
    example_keys: set[str] = set()
    has_example = False
    used_keys: dict[str, tuple[str, int]] = {}

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        fname = fpath.name.lower()
        lower_rel = rel.lower()
        if fname in {".env.example", ".env.sample", ".env.template"}:
            has_example = True
            txt = read_text_safe(fpath) or ""
            example_keys.update(ENV_DEF_RE.findall(txt))
            continue

        if is_test_or_docs_path(rel):
            continue
        # Skip Laravel default framework config files (full of optional fallback env() keys)
        if lower_rel in LARAVEL_FRAMEWORK_CONFIGS:
            continue
        if fpath.suffix.lower() not in {".php", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".py", ".dart", ".vue", ".svelte"}:
            continue

        txt = read_text_safe(fpath)
        if not txt:
            continue
        for pat in ENV_USAGE_PATTERNS:
            for m in pat.finditer(txt):
                key = m.group(1)
                if key in BUILTIN_ENV_KEYS:
                    continue
                # Skip env('KEY', 'fallback') when an explicit fallback default is supplied
                tail = txt[m.end() : m.end() + 40]
                if pat.pattern.startswith(r"\benv") and tail.lstrip().startswith(","):
                    continue
                if key not in used_keys:
                    ln = txt.count("\n", 0, m.start()) + 1
                    used_keys[key] = (rel, ln)

    missing_in_example = sorted(k for k in used_keys if k not in example_keys) if has_example else []
    return {
        "has_example": has_example,
        "example_keys": sorted(example_keys),
        "used_keys": used_keys,
        "missing_in_example": missing_in_example,
    }
