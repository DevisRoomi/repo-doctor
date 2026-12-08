"""Zero-dependency BYOK AI Client v3 with Smart Context Packager (Gemini, OpenAI, Anthropic Claude, OpenRouter, Ollama)."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .scanners.common import read_text_safe

SYSTEM_PROMPT = """Kamu adalah Senior Software Architect & Security Auditor yang ramah dan edukatif.
Tugasmu meninjau hasil pemindaian deterministik repositori + potongan kode sumber berisiko tinggi, lalu mengembalikan analisis JSON terstruktur dalam Bahasa Indonesia yang MUDAH DIPAHAMI (pakai penjelasan sederhana & dampak nyata, plus akar teknis singkat).

Kembalikan HANYA JSON valid (tanpa markdown fence) dengan struktur persis:
{
  "audit_mode": "byok",
  "executive_summary": "Ringkasan 2-4 kalimat ramah tentang kondisi proyek dan prioritas utama.",
  "strengths": ["Hal bagus 1", "Hal bagus 2"],
  "dismissed_deterministic_ids": [],
  "check_results": [
    {"check_no": 1, "status": "PASS|FAIL|PARTIAL|N/A", "evidence": [{"file": "path", "line": 1, "note": "alasan"}]}
  ],
  "findings": [
    {
      "id": "AI-001",
      "rule_id": "AI-LOGIC-01",
      "domain": "security|logic|database|frontend|ops",
      "severity": "Critical|High|Medium|Low|Info",
      "priority": "P0|P1|P2|P3",
      "confidence": "High|Medium|Low",
      "check_no": null,
      "owasp": "A01:2025 Broken Access Control",
      "cwe": "CWE-639",
      "title": "Judul singkat & jelas",
      "file": "path/file.ext",
      "line": 1,
      "snippet": "potongan kode asli persis dari file",
      "why_it_matters": "Penjelasan ramah kenapa ini bahaya + dampaknya",
      "why_technical": "Akar teknis ringkas untuk Senior Engineer",
      "fix_recommendation": "Langkah perbaikan konkret",
      "fix_code": "contoh kode perbaikan singkat"
    }
  ],
  "extra_manual_checks": [
    {
      "id": "QA-AI-01",
      "category": "Nama Kategori",
      "title": "Hal spesifik yang wajib dites manual pemilik repo",
      "steps": "Langkah uji coba konkret",
      "expected": "Hasil yang seharusnya terjadi",
      "triggered_by": ["path/file"]
    }
  ]
}
"""


def _extract_json(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, re.DOTALL)
    if m:
        cleaned = m.group(1)
    return json.loads(cleaned)


def package_smart_source_context(
    facts: dict[str, Any],
    repo_root: Path | None = None,
    max_total_chars: int = 24_000,
    max_files: int = 10,
) -> list[dict[str, str]]:
    """Packages top risk-ranked source files from Audit Dossier within a strict token budget (so BYOK reads REAL code!)."""
    if repo_root is None or not repo_root.exists():
        return []
    dossier = (facts.get("stack") or {}).get("dossier") or {}
    top_files = list(dossier.get("top_risk_files") or [])[:max_files]
    excerpts: list[dict[str, str]] = []
    used = 0
    root = repo_root.resolve()
    for rel in top_files:
        if used >= max_total_chars:
            break
        try:
            fp = (root / rel).resolve()
            if not fp.is_relative_to(root) or not fp.is_file():
                continue
        except OSError:
            continue
        txt = read_text_safe(fp, max_bytes=120_000)
        if not txt:
            continue
        chunk_budget = min(3500, max_total_chars - used)
        sliced = txt[:chunk_budget]
        used += len(sliced)
        excerpts.append({"file": rel, "content_excerpt": sliced})
    return excerpts


def run_byok_analysis(
    facts: dict[str, Any],
    provider: str = "gemini",
    api_key: str = "",
    model: str = "",
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Runs BYOK AI analysis with real risk-ranked source code excerpts. Supports gemini, openai, claude, openrouter, ollama."""
    provider = provider.strip().lower()
    source_excerpts = package_smart_source_context(facts, repo_root=repo_root)
    compact_facts = {
        "meta": facts.get("meta"),
        "stack": {
            "frameworks": (facts.get("stack") or {}).get("frameworks"),
            "active_stacks": (facts.get("stack") or {}).get("active_stacks"),
            "project_type": (facts.get("stack") or {}).get("project_type"),
            "active_domains": (facts.get("stack") or {}).get("active_domains"),
        },
        "structure": {
            "total_files": (facts.get("structure") or {}).get("total_files"),
            "total_loc": (facts.get("structure") or {}).get("total_loc"),
            "large_assets": ((facts.get("structure") or {}).get("large_assets") or [])[:8],
            "env_status": (facts.get("structure") or {}).get("env_status"),
        },
        "dependencies": facts.get("dependencies"),
        "deterministic_findings": (facts.get("deterministic_findings") or [])[:40],
        "source_excerpts": source_excerpts,
        "detected_features": ((facts.get("manual_qa") or {}).get("detected_features") or []),
    }
    user_prompt = (
        "Analisis fakta audit + potongan kode sumber berikut. Verifikasi temuan deterministik (cantumkan ID false positive di dismissed_deterministic_ids), "
        "isi check_results 20 Launch Checks yang bisa dipastikan, tambahkan temuan logika/keamanan nyata dengan file+line+snippet persis, "
        "dan skenario tes mandiri spesifik repo:\n\n"
        + json.dumps(compact_facts, ensure_ascii=False)
    )

    if provider == "gemini":
        key = api_key or os.getenv("GEMINI_API_KEY", "")
        if not key:
            raise RuntimeError("GEMINI_API_KEY belum diatur (isi di Settings atau environment variable).")
        mdl = model or "gemini-2.5-flash"
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{mdl}:generateContent?key={key}"
        payload = {
            "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": [{"parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
        }
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=110) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            parsed = _extract_json(text)
            parsed["audit_mode"] = f"byok-gemini ({mdl})"
            return parsed
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Gemini API error HTTP {e.code}: {e.read().decode('utf-8', errors='replace')}") from e

    if provider in {"openai", "openrouter"}:
        env_var = "OPENROUTER_API_KEY" if provider == "openrouter" else "OPENAI_API_KEY"
        key = api_key or os.getenv(env_var, "")
        if not key:
            raise RuntimeError(f"{env_var} belum diatur (isi di Settings atau environment variable).")
        mdl = model or ("google/gemini-2.5-flash" if provider == "openrouter" else "gpt-4o-mini")
        url = "https://openrouter.ai/api/v1/chat/completions" if provider == "openrouter" else "https://api.openai.com/v1/chat/completions"
        payload = {
            "model": mdl,
            "temperature": 0.2,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
        }
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=110) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["choices"][0]["message"]["content"]
            parsed = _extract_json(text)
            parsed["audit_mode"] = f"byok-{provider} ({mdl})"
            return parsed
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{provider.title()} API error HTTP {e.code}: {e.read().decode('utf-8', errors='replace')}") from e

    if provider in {"claude", "anthropic"}:
        key = api_key or os.getenv("ANTHROPIC_API_KEY", "")
        if not key:
            raise RuntimeError("ANTHROPIC_API_KEY belum diatur.")
        mdl = model or "claude-sonnet-4-20250514"
        url = "https://api.anthropic.com/v1/messages"
        payload = {
            "model": mdl,
            "max_tokens": 4096,
            "temperature": 0.2,
            "system": SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        headers = {
            "Content-Type": "application/json",
            "x-api-key": key,
            "anthropic-version": "2023-06-01",
        }
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=110) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["content"][0]["text"]
            parsed = _extract_json(text)
            parsed["audit_mode"] = f"byok-claude ({mdl})"
            return parsed
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Anthropic API error HTTP {e.code}: {e.read().decode('utf-8', errors='replace')}") from e

    if provider == "ollama":
        base_url = (api_key or os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")).rstrip("/")
        mdl = model or "qwen2.5-coder:7b"
        url = f"{base_url}/api/chat"
        payload = {
            "model": mdl,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
        }
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = (data.get("message") or {}).get("content", "{}")
            parsed = _extract_json(text)
            parsed["audit_mode"] = f"byok-ollama ({mdl})"
            return parsed
        except Exception as e:
            raise RuntimeError(f"Gagal terhubung ke Ollama lokal ({url}): {e}") from e

    raise ValueError(f"Provider AI tidak dikenal: {provider}. Gunakan 'gemini', 'openai', 'claude', 'openrouter', atau 'ollama'.")
