"""AI Remediation Handoff Engine: 1-Click AI Fix Prompts, Wave-Ordered AI_REMEDIATION_PACK.md, fix_plan.json, and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from .config import DOMAIN_LABELS, RULESET_VERSION


def build_single_finding_prompt(
    finding: dict[str, Any],
    project_name: str,
    frameworks: list[str],
) -> str:
    """Builds a surgical, zero-ambiguity AI prompt ready to paste into Cursor / Antigravity / Claude Code / Lovable."""
    fw_text = ", ".join(frameworks) if frameworks else "General"
    anti_reg = finding.get("anti_regression") or (
        "Pertahankan seluruh fungsionalitas dan kontrak API/UI yang sudah berjalan. "
        "Jangan menghapus fitur atau mengubah skema di luar cakupan perbaikan ini."
    )
    verify = finding.get("verify_cmd") or (
        "Setelah selesai, baca ulang file terkait, jalankan automated test / build proyek jika tersedia, "
        "dan konfirmasi celah sudah tertutup tanpa error baru."
    )
    parts = [
        f"Kamu adalah Senior Software & Security Engineer. Perbaiki 1 temuan audit berikut pada proyek '{project_name}' ({fw_text}) secara bedah (surgical) dan aman:",
        "",
        f"- **Temuan:** [{finding['priority']} / {finding['severity']}] {finding['title']}",
        f"- **Rule / Referensi:** {finding['rule_id']}" + (f" | {finding['cwe']}" if finding.get("cwe") else "") + (f" | {finding['owasp']}" if finding.get("owasp") else ""),
        f"- **Lokasi Terverifikasi:** `{finding['file']}:{finding['line']}`",
        "",
        "### Masalah & Dampak",
        finding.get("why_it_matters") or "-",
        "",
    ]
    if finding.get("snippet"):
        parts.extend(["### Bukti Kode Saat Ini", "```", finding["snippet"], "```", ""])
    parts.extend(["### Spesifikasi Perbaikan", finding.get("fix_recommendation") or "-"])
    if finding.get("fix_code"):
        parts.extend(["", "### Referensi Kode Perbaikan", "```", finding["fix_code"], "```"])
    parts.extend([
        "",
        "### Aturan Anti-Regresi",
        f"- {anti_reg}",
        "- Jangan mem-hardcode secret baru dan jangan memutus kompatibilitas fitur eksisting.",
        "",
        "### Verifikasi Wajib",
        f"- {verify}",
    ])
    return "\n".join(parts)


def build_batch_prompt(
    findings: list[dict[str, Any]],
    project_name: str,
    frameworks: list[str],
    priorities: tuple[str, ...] = ("P0",),
) -> str:
    """Builds a batch prompt covering all findings in the selected priority bucket(s)."""
    selected = [f for f in findings if f.get("priority") in priorities]
    prio_lbl = " + ".join(priorities)
    if not selected:
        return f"Tidak ada temuan {prio_lbl} pada proyek '{project_name}'. Semua aman di level prioritas ini!"
    fw_text = ", ".join(frameworks) if frameworks else "General"
    lines = [
        f"Kamu adalah Senior Engineer yang membantu memperbaiki proyek '{project_name}' ({fw_text}).",
        f"Eksekusi perbaikan untuk SEMUA {len(selected)} temuan prioritas **{prio_lbl}** di bawah ini secara berurutan (satu per satu, verifikasi tiap langkah, jangan merusak fitur yang sudah berjalan):",
        "",
    ]
    for idx, f in enumerate(selected, 1):
        lines.append(f"## {idx}. [{f['priority']} · {f['severity']}] {f['title']}")
        lines.append(f"- **Lokasi:** `{f['file']}:{f['line']}` (`{f['rule_id']}`)")
        lines.append(f"- **Masalah:** {f.get('why_it_matters', '')}")
        lines.append(f"- **Perbaikan:** {f.get('fix_recommendation', '')}")
        if f.get("fix_code"):
            lines.append("```")
            lines.append(f["fix_code"])
            lines.append("```")
        lines.append("")
    lines.extend([
        "## Aturan Eksekusi & Verifikasi Akhir",
        "1. Kerjakan perubahan seminimal mungkin (surgical) dan jangan ubah fitur di luar daftar di atas.",
        "2. Jalankan test suite & build proyek setelah selesai untuk memastikan 0 regresi.",
        "3. Ringkas file apa saja yang diubah beserta hasil verifikasinya.",
    ])
    return "\n".join(lines)


def build_remediation_pack_md(
    scored: dict[str, Any],
    meta: dict[str, Any],
    stack: dict[str, Any],
) -> str:
    """Generates a complete downloadable AI_REMEDIATION_PACK.md organized into 4 dependency-safe Fix Waves."""
    project_name = meta.get("project_name") or "Repository"
    frameworks = stack.get("frameworks") or ["General"]
    findings = scored.get("findings") or []

    waves: list[tuple[str, str, list[dict[str, Any]]]] = [
        (
            "Wave 1 — Emergency Security & Blocker Launch (P0)",
            "WAJIB dikerjakan paling awal sebelum deploy atau perbaikan lainnya.",
            [f for f in findings if f["priority"] == "P0"],
        ),
        (
            "Wave 2 — Database, Skema & Performa Kritis (P1–P2 Database)",
            "Berikan perhatian pada migrasi/indeks agar tidak mengganggu logika aplikasi di Wave 3.",
            [f for f in findings if f["priority"] != "P0" and f["domain"] == "database"],
        ),
        (
            "Wave 3 — Keamanan P1, Logika Bisnis & Pembersihan Vibe-Code",
            "Perkuat autentikasi, validasi, race condition, dan bersihkan dead wiring / mock data.",
            [f for f in findings if f["priority"] != "P0" and f["domain"] in {"security", "logic"}],
        ),
        (
            "Wave 4 — Frontend UI/UX, Produksi, Supply Chain & Polish",
            "Optimasi aset, aksesibilitas, SEO, Docker/CI, dan kerapian konfigurasi produksi.",
            [f for f in findings if f["priority"] != "P0" and f["domain"] in {"frontend", "ops"}],
        ),
    ]

    out = [
        f"# AI_REMEDIATION_PACK — {project_name}",
        "",
        "> **Cara Pakai (Untuk Vibe-Coder / Developer):** Drop file ini ke chat AI coding agent kamu (Antigravity, Cursor, Claude Code, Windsurf, Copilot, Lovable) lalu ketik:",
        "> *\"Eksekusi Wave 1 dan Wave 2 dari `AI_REMEDIATION_PACK.md` satu per satu secara bedah tanpa merusak fitur yang sudah ada, lalu jalankan test/build untuk verifikasi.\"*",
        "",
        "## Ringkasan Konteks Proyek",
        f"- **Proyek:** {project_name}",
        f"- **Stack Terdeteksi:** {', '.join(frameworks)}",
        f"- **Skor Saat Ini:** {scored['overall_score']}/100 (Grade {scored['overall_grade']}) · Status: **{scored['launch_gate']['badge']}**",
        f"- **Total Temuan Aktif:** {len(findings)} (P0: {scored['priority_counts']['P0']}, P1: {scored['priority_counts']['P1']}, P2: {scored['priority_counts']['P2']}, P3: {scored['priority_counts']['P3']})",
        f"- **Ruleset Repo Doctor:** v{scored.get('ruleset_version', RULESET_VERSION)}",
        "",
        "---",
        "",
    ]

    if not findings:
        out.append("Mantap! Tidak ada temuan aktif yang perlu diperbaiki. Lanjutkan dengan Checklist Tes Mandiri di laporan HTML.")
        return "\n".join(out)

    for wave_title, wave_desc, items in waves:
        if not items:
            continue
        out.append(f"## {wave_title} ({len(items)} item)")
        out.append(f"*{wave_desc}*")
        out.append("")
        for idx, f in enumerate(items, 1):
            dom_lbl = DOMAIN_LABELS.get(f["domain"], f["domain"])
            out.append(f"### {idx}. [{f['priority']} · {f['severity']}] {f['title']}")
            out.append(f"- **ID / Rule:** `{f['id']}` · `{f['rule_id']}`" + (f" · `{f['cwe']}`" if f.get("cwe") else ""))
            out.append(f"- **Domain:** {dom_lbl} · **Confidence:** {f.get('confidence', 'High')}")
            out.append(f"- **Lokasi:** `{f['file']}:{f['line']}`")
            out.append(f"- **Masalah:** {f.get('why_it_matters', '')}")
            if f.get("snippet"):
                out.extend(["- **Bukti Kode:**", "```", f["snippet"], "```"])
            out.append(f"- **Instruksi Perbaikan:** {f.get('fix_recommendation', '')}")
            if f.get("fix_code"):
                out.extend(["- **Contoh Kode:**", "```", f["fix_code"], "```"])
            if f.get("anti_regression"):
                out.append(f"- **Anti-Regresi:** {f['anti_regression']}")
            if f.get("verify_cmd"):
                out.append(f"- **Verifikasi:** {f['verify_cmd']}")
            out.append("")
        out.append("---")
        out.append("")

    out.extend([
        "## Protokol Verifikasi Setelah Selesai",
        "1. Pastikan seluruh perubahan bersih (`git diff --stat`) dan tidak menyisakan kunci rahasia atau file sementara.",
        "2. Jalankan unit/feature test & build produksi proyek.",
        "3. Jalankan ulang audit **Repo Doctor** untuk melihat Audit Diff (✅ Fixed vs 🔴 Regresi) dan kenaikan skor!",
    ])
    return "\n".join(out)


def build_fix_plan_json(scored: dict[str, Any], meta: dict[str, Any], stack: dict[str, Any]) -> str:
    payload = {
        "schema": "repo-doctor.fix-plan.v2",
        "ruleset_version": scored.get("ruleset_version", RULESET_VERSION),
        "project_name": meta.get("project_name", "Repository"),
        "commit_sha": meta.get("commit_sha", ""),
        "overall_score": scored["overall_score"],
        "overall_grade": scored["overall_grade"],
        "launch_gate": scored["launch_gate"]["status"],
        "frameworks": stack.get("frameworks") or [],
        "findings": [
            {
                "id": f["id"],
                "rule_id": f["rule_id"],
                "domain": f["domain"],
                "priority": f["priority"],
                "severity": f["severity"],
                "confidence": f.get("confidence", "High"),
                "check_no": f.get("check_no"),
                "cwe": f.get("cwe", ""),
                "owasp": f.get("owasp", ""),
                "file": f["file"],
                "line": f["line"],
                "title": f["title"],
                "fix_recommendation": f.get("fix_recommendation", ""),
                "fix_code": f.get("fix_code", ""),
            }
            for f in (scored.get("findings") or [])
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def build_sarif_json(scored: dict[str, Any], meta: dict[str, Any]) -> str:
    """Emits standard SARIF 2.1.0 JSON compatible with VS Code SARIF Viewer & GitHub Code Scanning."""
    sev_to_sarif = {
        "Critical": "error",
        "High": "error",
        "Medium": "warning",
        "Low": "note",
        "Info": "note",
    }
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in scored.get("findings") or []:
        rid = str(f.get("rule_id") or "REPO-DOC")
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f["title"]},
                "help": {"text": f.get("fix_recommendation") or f["title"]},
                "properties": {
                    "tags": [t for t in [f.get("domain"), f.get("cwe"), f.get("owasp")] if t],
                },
            }
        results.append(
            {
                "ruleId": rid,
                "level": sev_to_sarif.get(f["severity"], "warning"),
                "message": {"text": f"[{f['priority']}] {f['title']} — {f.get('why_it_matters', '')}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": max(1, int(f.get("line") or 1))},
                        }
                    }
                ],
                "properties": {
                    "priority": f["priority"],
                    "confidence": f.get("confidence", "High"),
                    "domain": f["domain"],
                    "check_no": f.get("check_no"),
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Repo Doctor",
                        "version": scored.get("ruleset_version", RULESET_VERSION),
                        "informationUri": "https://github.com/DevisRoomi/repo-doctor",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)
