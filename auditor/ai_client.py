"""Optional zero-dependency BYOK AI client (Gemini / OpenAI) for standalone CLI or public GitHub users."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any


SYSTEM_PROMPT = """Kamu adalah Senior Software Architect & Security Auditor yang ramah dan edukatif.
Tugasmu meninjau hasil pemindaian deterministik repositori (JSON) lalu mengembalikan analisis JSON terstruktur dalam Bahasa Indonesia yang MUDAH DIPAHAMI (pakai penjelasan sederhana & analogi sehari-hari, tanpa mengurangi ketepatan teknis).

Kembalikan HANYA JSON valid (tanpa markdown fence) dengan struktur persis:
{
  "audit_mode": "byok",
  "executive_summary": "Ringkasan 2-4 kalimat ramah tentang kondisi proyek dan prioritas utama.",
  "strengths": ["Hal bagus 1", "Hal bagus 2"],
  "dismissed_deterministic_ids": [],
  "findings": [
    {
      "id": "AI-001",
      "rule_id": "AI-LOGIC-01",
      "domain": "security|logic|database|frontend",
      "severity": "Critical|High|Medium|Low|Info",
      "priority": "P0|P1|P2|P3",
      "title": "Judul singkat & jelas",
      "file": "path/file.ext",
      "line": 1,
      "snippet": "potongan kode atau bukti",
      "why_it_matters": "Penjelasan ramah kenapa ini bahaya + dampaknya",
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


def run_byok_analysis(
    facts: dict[str, Any],
    provider: str = "gemini",
    api_key: str = "",
    model: str = "",
) -> dict[str, Any]:
    provider = provider.strip().lower()
    compact_facts = {
        "meta": facts.get("meta"),
        "stack": facts.get("stack"),
        "structure": {
            "total_files": facts.get("structure", {}).get("total_files"),
            "total_loc": facts.get("structure", {}).get("total_loc"),
            "large_assets": facts.get("structure", {}).get("large_assets", [])[:8],
            "env_status": facts.get("structure", {}).get("env_status"),
        },
        "dependencies": facts.get("dependencies"),
        "deterministic_findings": facts.get("deterministic_findings", [])[:40],
        "detected_features": facts.get("manual_qa", {}).get("detected_features", []),
    }
    user_prompt = (
        "Analisis fakta audit repo berikut, verifikasi temuan deterministik (cantumkan ID false positive jika ada), "
        "tambahkan rekomendasi arsitektur/bisnis logic & skenario tes mandiri spesifik repo:\n\n"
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
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            parsed = _extract_json(text)
            parsed["audit_mode"] = f"byok-gemini ({mdl})"
            return parsed
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Gemini API error HTTP {e.code}: {e.read().decode('utf-8', errors='replace')}") from e

    if provider == "openai":
        key = api_key or os.getenv("OPENAI_API_KEY", "")
        if not key:
            raise RuntimeError("OPENAI_API_KEY belum diatur (isi di Settings atau environment variable).")
        mdl = model or "gpt-4o-mini"
        url = "https://api.openai.com/v1/chat/completions"
        payload = {
            "model": mdl,
            "temperature": 0.2,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["choices"][0]["message"]["content"]
            parsed = _extract_json(text)
            parsed["audit_mode"] = f"byok-openai ({mdl})"
            return parsed
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"OpenAI API error HTTP {e.code}: {e.read().decode('utf-8', errors='replace')}") from e

    raise ValueError(f"Provider AI tidak dikenal: {provider}. Gunakan 'gemini' atau 'openai'.")
