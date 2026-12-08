"""Deep pack for Python Web (Django/FastAPI/Flask) & OWASP Top 10 for LLM Applications 2025 (strictly gated)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..common import (
    extract_snippet,
    is_generated_file,
    is_test_or_docs_path,
    iter_repo_files,
    make_finding,
    read_text_safe,
)

# Python Web patterns
PY_PICKLE_RE = re.compile(r"\bpickle\.(?:loads|load)\s*\(")
PY_YAML_UNSAFE_RE = re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)[^)]+\)")
DJANGO_ALLOWED_ALL_RE = re.compile(r"ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]")
DJANGO_CSRF_EXEMPT_RE = re.compile(r"@csrf_exempt\b")

# OWASP LLM 2025 patterns (across Python, TS/JS, PHP!)
LLM_API_CALL_RE = re.compile(
    r"(chat\.completions\.create|responses\.create|generateContent|generate_content|messages\.create|streamText|generateText)\s*\("
)
LLM_PROMPT_INJECT_RE = re.compile(
    r"""(?i)(?:system_?instruction|system_?prompt|role['"]\s*:\s*['"]system['"])[^\n]{0,120}(?:f["'][^"']*\{|\$\{|\+\s*(?:req\.|request\.|\$request|user_?input|message|query))"""
)
LLM_UNSAFE_OUTPUT_RE = re.compile(
    r"(?i)(?:eval|exec)\s*\([^)]*(?:completion|response|llm|ai_?reply|model_?output|choices\[0\])"
)
LLM_TOKEN_CAP_HINT_RE = re.compile(r"(?i)(max_tokens|max_output_tokens|maxOutputTokens|maxTokens|max_completion_tokens)")


def scan_python_and_ai_llm(repo_root: Path, active_stacks: set[str]) -> list[dict[str, Any]]:
    """Runs Python Web checks ONLY when 'python' is active, and OWASP LLM 2025 checks ONLY when 'ai_llm' is active."""
    has_python = "python" in active_stacks
    has_llm = "ai_llm" in active_stacks
    if not (has_python or has_llm):
        return []

    findings: list[dict[str, Any]] = []
    seen_rules: dict[str, int] = {}

    def _cap(rule_id: str, limit: int = 3) -> bool:
        cnt = seen_rules.get(rule_id, 0)
        if cnt >= limit:
            return True
        seen_rules[rule_id] = cnt + 1
        return False

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        ext = fpath.suffix.lower()
        if is_generated_file(rel) or is_test_or_docs_path(rel):
            continue
        if ext not in {".py", ".ts", ".tsx", ".js", ".jsx", ".php"}:
            continue
        txt = read_text_safe(fpath)
        if not txt:
            continue
        lines = txt.splitlines()

        # --- PYTHON WEB DEEP PACK (strictly gated to python!) ---
        if has_python and ext == ".py":
            m_pkl = PY_PICKLE_RE.search(txt)
            if m_pkl and not _cap("PY-INSECURE-PICKLE", 2):
                ln = txt.count("\n", 0, m_pkl.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="PY-INSECURE-PICKLE",
                        domain="security",
                        severity="Critical",
                        priority="P0",
                        confidence="High",
                        check_no=9,
                        owasp="A08:2025 Software or Data Integrity Failures",
                        cwe="CWE-502",
                        title="Deserialisasi pickle.load()/loads() rawan Remote Code Execution (RCE)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="File/byte pickle yang dimodifikasi penyerang bisa langsung mengeksekusi kode Python apa pun saat dibuka!",
                        fix_recommendation="Ganti `pickle` dengan `json.loads()` atau format data aman seperti MessagePack/Pydantic.",
                    )
                )

            m_yml = PY_YAML_UNSAFE_RE.search(txt)
            if m_yml and not _cap("PY-UNSAFE-YAML", 2):
                ln = txt.count("\n", 0, m_yml.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="PY-UNSAFE-YAML",
                        domain="security",
                        severity="High",
                        priority="P1",
                        confidence="High",
                        check_no=9,
                        owasp="A08:2025 Software or Data Integrity Failures",
                        cwe="CWE-502",
                        title="yaml.load() dipanggil tanpa SafeLoader (rawan Arbitrary Code Execution)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="PyYAML `yaml.load()` dengan loader tidak aman dapat menjalankan objek Python berbahaya dari input YAML.",
                        fix_recommendation="Ganti dengan `yaml.safe_load(...)`.",
                        fix_code="data = yaml.safe_load(raw_yaml)",
                    )
                )

            m_ah = DJANGO_ALLOWED_ALL_RE.search(txt)
            if m_ah and not _cap("DJANGO-ALLOWED-HOSTS-WILDCARD", 1):
                ln = txt.count("\n", 0, m_ah.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="DJANGO-ALLOWED-HOSTS-WILDCARD",
                        domain="security",
                        severity="High",
                        priority="P1",
                        confidence="High",
                        check_no=5,
                        owasp="A02:2025 Security Misconfiguration",
                        cwe="CWE-644",
                        title="Django ALLOWED_HOSTS = ['*'] membuka serangan HTTP Host Header Injection",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Wildcard `ALLOWED_HOSTS` memungkinkan penyerang memalsukan domain link reset password (Host Header Poisoning).",
                        fix_recommendation="Isi `ALLOWED_HOSTS` hanya dengan domain produksi resmi dari environment variable.",
                    )
                )

            m_csrf = DJANGO_CSRF_EXEMPT_RE.search(txt)
            if m_csrf and "webhook" not in rel.lower() and not _cap("DJANGO-CSRF-EXEMPT", 2):
                ln = txt.count("\n", 0, m_csrf.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="DJANGO-CSRF-EXEMPT",
                        domain="security",
                        severity="Medium",
                        priority="P1",
                        confidence="Medium",
                        check_no=17,
                        owasp="A01:2025 Broken Access Control",
                        cwe="CWE-352",
                        title="Decorator @csrf_exempt mematikan proteksi CSRF pada endpoint Django",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Tanpa proteksi CSRF, situs jahat lain bisa memaksa user yang sedang login mengirim POST ke endpoint ini.",
                        fix_recommendation="Hapus `@csrf_exempt` kecuali untuk webhook yang sudah memverifikasi signature kriptografis.",
                    )
                )

        # --- OWASP LLM TOP 10:2025 PACK (strictly gated to ai_llm!) ---
        if has_llm:
            # LLM01: Prompt Injection via raw user input interpolated into system prompt
            m_pi = LLM_PROMPT_INJECT_RE.search(txt)
            if m_pi and not _cap("LLM01-PROMPT-INJECTION", 2):
                ln = txt.count("\n", 0, m_pi.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LLM01-PROMPT-INJECTION",
                        domain="security",
                        severity="High",
                        priority="P1",
                        confidence="Medium",
                        owasp="LLM01:2025 Prompt Injection",
                        cwe="CWE-77",
                        pillar="ai_llm",
                        title="OWASP LLM01: Input user tampak disambung langsung ke System Prompt (rawan Prompt Injection)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=(
                            "Menyambung teks user langsung ke instruksi sistem memungkinkan user menyuruh AI 'abaikan semua aturan sebelumnya' "
                            "untuk membocorkan prompt rahasia atau menyalahgunakan fitur AI."
                        ),
                        fix_recommendation="Pisahkan instruksi sistem (`role: 'system'`) dari input user (`role: 'user'`) dan batasi panjang/format input.",
                    )
                )

            # LLM05: Improper Output Handling (eval/exec on LLM response)
            m_out = LLM_UNSAFE_OUTPUT_RE.search(txt)
            if m_out and not _cap("LLM05-UNSAFE-OUTPUT-EXEC", 2):
                ln = txt.count("\n", 0, m_out.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LLM05-UNSAFE-OUTPUT-EXEC",
                        domain="security",
                        severity="Critical",
                        priority="P0",
                        confidence="High",
                        owasp="LLM05:2025 Improper Output Handling",
                        cwe="CWE-94",
                        pillar="ai_llm",
                        title="OWASP LLM05: Output LLM langsung dieksekusi dengan eval()/exec() (RCE!)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Penyerang cukup memancing AI menghasilkan kode berbahaya via Prompt Injection untuk langsung mengambil alih server.",
                        fix_recommendation="Jangan pernah memanggil `eval()`/`exec()` pada output LLM; parse sebagai JSON terstruktur dengan schema validasi.",
                    )
                )

            # LLM10: Unbounded Consumption (Wallet-Drain Bug: LLM call with no max_tokens cap!)
            m_call = LLM_API_CALL_RE.search(txt)
            if m_call and not LLM_TOKEN_CAP_HINT_RE.search(txt) and not _cap("LLM10-UNBOUNDED-TOKENS", 2):
                ln = txt.count("\n", 0, m_call.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="LLM10-UNBOUNDED-TOKENS",
                        domain="ops",
                        severity="Medium",
                        priority="P1",
                        confidence="Medium",
                        owasp="LLM10:2025 Unbounded Consumption",
                        cwe="CWE-770",
                        pillar="ai_llm",
                        title="OWASP LLM10: Panggilan API LLM tanpa batas max_tokens / maxOutputTokens (rawan kuras saldo!)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=(
                            "Tanpa batas `max_tokens` (dan rate limit), satu user iseng atau loop error bisa meminta jawaban super panjang "
                            "berulang-ulang hingga tagihan OpenAI/Gemini/Claude jebol dalam semalam!"
                        ),
                        fix_recommendation="Selalu setel `max_tokens` / `maxOutputTokens` eksplisit, batas panjang input user, dan rate limit per user/IP.",
                        fix_code="// Contoh pembatasan:\nmax_tokens: 1024, // atau maxOutputTokens: 1024",
                    )
                )

    return findings
