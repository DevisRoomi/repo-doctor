"""Secrets, public .env, committed DB files, weak seeder creds, and Git history secret pack (Checks #1–#4, #14)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ...config import COMMITTED_DB_EXTENSIONS, DEFAULT_HISTORY_DEPTH
from ...parsers.git_history import list_tracked_sensitive_files, scan_git_history_secrets
from ..common import (
    extract_snippet,
    is_test_or_docs_path,
    iter_repo_files,
    make_finding,
    mask_secret,
    read_text_safe,
)

SUPABASE_SERVICE_ROLE_RE = re.compile(
    r"""(?i)(?:SUPABASE_SERVICE_ROLE_KEY|service_role)['"\s:=]+['"]?(eyJ[A-Za-z0-9_-]{30,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})['"]?"""
)
SEEDER_WEAK_PASS_RE = re.compile(
    r"""(?i)['"]password['"]\s*(?:=>|:)\s*(?:Hash::make|bcrypt)\s*\(\s*['"](password|123456|12345678|admin|admin123|qwerty|secret|rahasia)['"]\s*\)"""
)


def scan_secrets_and_git(
    repo_root: Path,
    active_stacks: set[str],
    history_depth: int = DEFAULT_HISTORY_DEPTH,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    db_files_found: list[str] = []
    public_env_found: list[str] = []
    has_git = (repo_root / ".git").exists()
    tracked_db_set = set(list_tracked_sensitive_files(repo_root)["db_files"]) if has_git else set()

    for fpath, rel in iter_repo_files(repo_root, include_assets=True):
        lower = rel.lower()
        name = fpath.name.lower()
        ext = fpath.suffix.lower()

        # Check #2: .env or private key placed inside public/ or static/ directory
        if any(seg in lower.split("/")[:-1] for seg in ("public", "static", "wwwroot")):
            if (name == ".env" or name.startswith(".env.") and ".example" not in name) or ext in {".pem", ".key", ".p12", ".jks"}:
                public_env_found.append(rel)
                findings.append(
                    make_finding(
                        rule_id="SEC-ENV-IN-PUBLIC",
                        domain="security",
                        severity="Critical",
                        priority="P0",
                        confidence="High",
                        check_no=2,
                        owasp="A02:2025 Security Misconfiguration",
                        cwe="CWE-538",
                        title=f"File sensitif '{rel}' berada di dalam folder publik web!",
                        file=rel,
                        line=1,
                        snippet=f"Publicly served sensitive file: {rel}",
                        why_it_matters=(
                            "Semua file di dalam folder public/ bisa langsung diunduh siapa saja lewat browser "
                            "(mis. https://domainkamu.com/.env). Semua password dan API key langsung bocor seketika."
                        ),
                        why_technical="Sensitive secret/env material located under web document root (CWE-538).",
                        fix_recommendation="Segera pindahkan file keluar dari public/, hapus dari Git, dan rotasi semua secret di dalamnya.",
                    )
                )

        # Check #14: Committed .sqlite / .db / prod SQL dump files
        # FP Guard: When repo is a Git repo, ONLY flag DB files actually tracked in Git (skip gitignored local dev DBs!)
        if not is_test_or_docs_path(rel) and ext in COMMITTED_DB_EXTENSIONS:
            if has_git and rel not in tracked_db_set:
                continue
            is_db_bin = ext in {".sqlite", ".sqlite3", ".db", ".dump"}
            is_sql_dump = ext == ".sql" and any(k in lower for k in ("dump", "backup", "export", "prod"))
            if is_db_bin or is_sql_dump:
                # Ignore zero-byte placeholder database.sqlite (common in Laravel fresh skeleton)
                try:
                    if fpath.stat().st_size == 0:
                        continue
                except OSError:
                    continue
                db_files_found.append(rel)
                if len(db_files_found) <= 3:
                    findings.append(
                        make_finding(
                            rule_id="SEC-COMMITTED-DB-FILE",
                            domain="security",
                            severity="Critical",
                            priority="P0",
                            confidence="High",
                            check_no=14,
                            owasp="A02:2025 Security Misconfiguration",
                            cwe="CWE-200",
                            title=f"File database '{rel}' ikut tersimpan di dalam repositori",
                            file=rel,
                            line=1,
                            snippet=f"Database file in repo: {rel}",
                            why_it_matters=(
                                "Menyimpan file database (.sqlite/.db/SQL dump) di dalam repo bisa membocorkan data akun user, "
                                "hash password, transaksi, dan data pribadi ke siapa pun yang mengunduh repo."
                            ),
                            why_technical="Committed database binary/dump artifact inside repository tree (CWE-200).",
                            fix_recommendation="Hapus file database dari Git (`git rm --cached`), tambahkan `*.sqlite` dan `*.db` ke .gitignore.",
                            fix_code="git rm --cached " + rel + "\necho \"*.sqlite\" >> .gitignore\necho \"*.db\" >> .gitignore",
                        )
                    )

        # Supabase service_role key hardcoded (Check #1)
        if not is_test_or_docs_path(rel) and ext in {".ts", ".tsx", ".js", ".jsx", ".dart", ".py", ".php", ".env", ".json"} and ".example" not in name:
            txt = read_text_safe(fpath)
            if not txt:
                continue
            lines = txt.splitlines()
            for m in SUPABASE_SERVICE_ROLE_RE.finditer(txt):
                ln = txt.count("\n", 0, m.start()) + 1
                raw = m.group(1)
                safe_lines = list(lines)
                safe_lines[ln - 1] = safe_lines[ln - 1].replace(raw, mask_secret(raw, keep=8))
                findings.append(
                    make_finding(
                        rule_id="SEC-SECRET-SUPABASE-SERVICE",
                        domain="security",
                        severity="Critical",
                        priority="P0",
                        confidence="High",
                        check_no=1,
                        owasp="A04:2025 Cryptographic Failures",
                        cwe="CWE-798",
                        title="Supabase service_role key tertulis hardcoded (bisa bypass seluruh RLS!)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(safe_lines, ln),
                        why_it_matters=(
                            "Kunci service_role Supabase punya hak akses dewa yang melewati semua aturan Row Level Security (RLS). "
                            "Kalau bocor, penyerang bisa membaca dan menghapus seluruh tabel database."
                        ),
                        why_technical="Hardcoded Supabase service_role JWT bypasses Postgres RLS completely (CWE-798).",
                        fix_recommendation="Rotasi service_role key di Dashboard Supabase dan simpan hanya di environment server backend.",
                    )
                )
                break

            # Check #3: Weak hardcoded admin password in seeders (only for PHP/Laravel/Node/Python)
            if (active_stacks & {"php", "laravel", "nodejs", "python"}) and ("seeder" in lower or "seed" in name):
                for m in SEEDER_WEAK_PASS_RE.finditer(txt):
                    ln = txt.count("\n", 0, m.start()) + 1
                    findings.append(
                        make_finding(
                            rule_id="SEC-SEEDER-WEAK-ADMIN",
                            domain="security",
                            severity="High",
                            priority="P1",
                            confidence="Medium",
                            check_no=3,
                            owasp="A07:2025 Authentication Failures",
                            cwe="CWE-798",
                            title=f"Password lemah '{m.group(1)}' tertulis hardcoded di seeder",
                            file=rel,
                            line=ln,
                            snippet=extract_snippet(lines, ln),
                            why_it_matters=(
                                "Kalau seeder ini ikut dijalankan di server produksi, akun admin/demo akan punya password "
                                "tebakan pertama hacker ('password' / 'admin123' / '12345678')."
                            ),
                            why_technical="Weak default credential hardcoded in database seeder (CWE-798).",
                            fix_recommendation="Baca password admin awal dari env('ADMIN_DEFAULT_PASSWORD') atau blokir seeder demo di produksi.",
                            fix_code="$password = env('ADMIN_INITIAL_PASSWORD') ?: Str::random(24);",
                        )
                    )
                    break

    # Check #4: Git history secret scan
    git_hist = scan_git_history_secrets(repo_root, max_commits=history_depth)
    for leak in git_hist.get("leaks") or []:
        findings.append(
            make_finding(
                rule_id="SEC-GIT-HISTORY-SECRET",
                domain="security",
                severity="Critical",
                priority="P0",
                confidence="High",
                check_no=4,
                owasp="A04:2025 Cryptographic Failures",
                cwe="CWE-312",
                title=f"Secret ({leak['label']}) terdeteksi di riwayat commit Git ({leak['commit']})",
                file=leak["file"],
                line=1,
                snippet=f"Commit {leak['commit']} | {leak['file']} | {leak['masked_value']}",
                why_it_matters=(
                    "Meskipun secret sudah dihapus di commit terbaru, riwayat Git tetap menyimpan versi lamanya selamanya. "
                    "Bot pemindai GitHub secara otomatis memanen kunci dari commit lama dalam hitungan detik."
                ),
                why_technical=f"Historical secret leak in commit {leak['commit']} (CWE-312).",
                fix_recommendation=(
                    "Segera REVOKE & buat ulang kunci yang bocor di dashboard provider, lalu bersihkan riwayat Git "
                    "dengan `git filter-repo` atau BFG Repo-Cleaner."
                ),
            )
        )

    meta = {
        "git_history_scanned": git_hist.get("scanned", False),
        "git_commits_inspected": git_hist.get("commits_inspected", 0),
        "git_history_leaks": len(git_hist.get("leaks") or []),
        "committed_db_files": db_files_found,
        "public_env_files": public_env_found,
    }
    return findings, meta
