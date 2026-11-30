"""Standalone offline-ready HTML report renderer (XSS-safe, Indonesian educational layout)."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any

from .config import TEMPLATES_DIR
from .scoring import merge_and_score


def _esc(val: Any) -> str:
    return html.escape(str(val or ""), quote=True)


def _safe_json_for_script(obj: Any) -> str:
    # Escape </script> sequences safely inside inline <script> tags
    return json.dumps(obj, ensure_ascii=False).replace("</", "<\\/")


def render_report_html(
    facts: dict[str, Any],
    ai_payload: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Returns (rendered_html_string, scored_summary_dict)."""
    scored = merge_and_score(facts, ai_payload)
    meta = facts.get("meta") or {}
    stack = facts.get("stack") or {}
    structure = facts.get("structure") or {}
    deps = facts.get("dependencies") or {}
    tests = facts.get("tests") or {}

    project_name = meta.get("project_name") or "Repository"
    scanned_at = meta.get("scanned_at") or ""
    frameworks = stack.get("frameworks") or ["General Codebase"]
    packages_hl = stack.get("packages_highlight") or []
    languages = stack.get("languages") or {}

    mode_labels = {
        "quick": "Quick Scan (Deterministik)",
        "antigravity": "Deep Audit (Multi-Agent Antigravity)",
        "ai": "Deep Audit (AI + Deterministik)",
    }
    mode_raw = scored["audit_mode"]
    mode_label = mode_labels.get(mode_raw, f"Deep Audit ({mode_raw})")

    template_path = TEMPLATES_DIR / "report_template.html"
    tpl = template_path.read_text(encoding="utf-8")

    # Domain cards HTML
    domain_cards_html = []
    for key in ("security", "logic", "database", "frontend"):
        d = scored["domain_scores"][key]
        sc = d["score"]
        bar_cls = "good" if sc >= 80 else ("warn" if sc >= 60 else "bad")
        domain_cards_html.append(
            f"""
            <div class="domain-card">
              <div class="domain-top">
                <span class="domain-name">{_esc(d['label'])}</span>
                <span class="domain-weight">Bobot {d['weight_pct']}%</span>
              </div>
              <div class="domain-score-row">
                <span class="domain-score {bar_cls}">{sc}</span>
                <span class="domain-max">/100 · Grade {_esc(d['grade'])}</span>
              </div>
              <div class="progress-track"><div class="progress-fill {bar_cls}" style="width:{sc}%"></div></div>
              <div class="domain-meta">{d['count']} temuan tercatat</div>
            </div>
            """
        )

    # Strengths HTML
    strengths_html = "".join(f"<li>{_esc(s)}</li>" for s in scored["strengths"])

    # Stack badges HTML
    stack_badges = "".join(f'<span class="chip chip-primary">{_esc(fw)}</span>' for fw in frameworks)
    stack_badges += "".join(f'<span class="chip">{_esc(p)}</span>' for p in packages_hl)

    # Findings cards HTML
    findings_cards_html = []
    for idx, f in enumerate(scored["findings"]):
        sev = f["severity"]
        prio = f["priority"]
        dom = f["domain"]
        dom_label = scored["domain_scores"][dom]["label"]
        source_badge = "AI Verified" if f.get("source") == "ai" else "Scanner Otomatis"
        snippet_block = (
            f'<div class="code-box"><div class="code-label">Bukti Kode ({_esc(f["file"])}:{f["line"]})</div>'
            f'<pre><code>{_esc(f["snippet"])}</code></pre></div>'
            if f.get("snippet")
            else ""
        )
        fix_code_block = ""
        if f.get("fix_code"):
            fix_code_block = (
                f'<div class="code-box fix-box">'
                f'<div class="code-label"><span>Contoh Perbaikan Siap Pakai</span>'
                f'<button class="btn-copy" type="button" onclick="copyCode(this)">Salin Kode</button></div>'
                f'<pre><code>{_esc(f["fix_code"])}</code></pre></div>'
            )

        findings_cards_html.append(
            f"""
            <article class="finding-card" data-severity="{_esc(sev)}" data-priority="{_esc(prio)}" data-domain="{_esc(dom)}" data-search="{_esc((f['title'] + ' ' + f['file'] + ' ' + f['why_it_matters']).lower())}">
              <div class="finding-head">
                <div class="badges">
                  <span class="badge prio-{_esc(prio.lower())}">{_esc(prio)}</span>
                  <span class="badge sev-{_esc(sev.lower())}">{_esc(sev)}</span>
                  <span class="badge badge-neutral">{_esc(dom_label)}</span>
                  <span class="badge badge-src">{_esc(source_badge)}</span>
                </div>
                <span class="finding-id">#{idx + 1} · {_esc(f['rule_id'])}</span>
              </div>
              <h3 class="finding-title">{_esc(f['title'])}</h3>
              <div class="finding-loc">Lokasi: <code>{_esc(f['file'])}:{f['line']}</code></div>
              <div class="explain-box">
                <div class="explain-title">Kenapa Ini Bahaya?</div>
                <p>{_esc(f['why_it_matters'])}</p>
              </div>
              {snippet_block}
              <div class="fix-text">
                <strong>Cara Memperbaiki:</strong> {_esc(f['fix_recommendation'])}
              </div>
              {fix_code_block}
            </article>
            """
        )

    if not findings_cards_html:
        findings_cards_html.append(
            '<div class="empty-state">Mantap! Tidak ditemukan temuan bug/celah keamanan dari pemindaian ini. Tetap selesaikan Checklist Tes Mandiri di bawah ya!</div>'
        )

    # Audit Limitations & Manual QA Checklist HTML
    manual_qa = scored["manual_qa"]
    limitations_html = "".join(
        f"""
        <div class="limit-card">
          <h4>{_esc(lim['title'])}</h4>
          <p>{_esc(lim['detail'])}</p>
        </div>
        """
        for lim in (manual_qa.get("limitations") or [])
    )

    checklist_items = manual_qa.get("checklist") or []
    checklist_html = []
    for chk in checklist_items:
        triggers = ", ".join(chk.get("triggered_by") or [])
        src_tag = "Rekomendasi AI" if chk.get("source") == "ai" else "Terdeteksi Otomatis"
        checklist_html.append(
            f"""
            <label class="qa-item" data-qa-id="{_esc(chk['id'])}">
              <input type="checkbox" class="qa-checkbox" data-qa-id="{_esc(chk['id'])}" onchange="toggleQaCheck(this)" />
              <div class="qa-body">
                <div class="qa-top">
                  <span class="badge badge-neutral">{_esc(chk['category'])}</span>
                  <span class="badge badge-src">{_esc(src_tag)}</span>
                </div>
                <div class="qa-title">{_esc(chk['title'])}</div>
                <div class="qa-detail"><strong>Cara Tes:</strong> {_esc(chk['steps'])}</div>
                <div class="qa-detail"><strong>Hasil Seharusnya:</strong> {_esc(chk['expected'])}</div>
                <div class="qa-trigger">Dipicu oleh: <code>{_esc(triggers)}</code></div>
              </div>
            </label>
            """
        )

    # Appendix tables: Dependencies, Large Assets, Tests
    vulns = deps.get("vulnerabilities") or []
    if vulns:
        vuln_rows = "".join(
            f"<tr><td>{_esc(v['ecosystem'])}</td><td><code>{_esc(v['package'])}</code></td>"
            f"<td><span class='badge sev-{_esc(v['severity'].lower())}'>{_esc(v['severity'])}</span></td>"
            f"<td>{_esc(v['title'])}</td></tr>"
            for v in vulns
        )
        vulns_html = f"<table class='data-table'><thead><tr><th>Ekosistem</th><th>Paket</th><th>Severity</th><th>Deskripsi</th></tr></thead><tbody>{vuln_rows}</tbody></table>"
    else:
        vulns_html = "<p class='muted'>Tidak ditemukan kerentanan CVE dari composer/npm audit (atau lockfile tidak tersedia).</p>"

    assets = structure.get("large_assets") or []
    if assets:
        asset_rows = "".join(
            f"<tr><td><code>{_esc(a['file'])}</code></td><td>{a['size_kb']} KB</td>"
            f"<td><span class='badge sev-{_esc(a['severity'].lower())}'>{_esc(a['severity'])}</span></td></tr>"
            for a in assets
        )
        assets_html = f"<table class='data-table'><thead><tr><th>File Aset</th><th>Ukuran</th><th>Status</th></tr></thead><tbody>{asset_rows}</tbody></table>"
    else:
        assets_html = "<p class='muted'>Semua aset media berada di bawah ambang batas ukuran aman.</p>"

    lang_chips = "".join(f'<span class="chip">{_esc(k)}: {v} file</span>' for k, v in languages.items())

    test_status_text = (
        f"Runner: {tests.get('runner')} | Status: {'PASS' if tests.get('passed') else 'FAIL'} | Durasi: {tests.get('duration_sec')}s"
        if tests.get("ran")
        else str(tests.get("runner") or "Tidak dijalankan")
    )
    test_tail = f"<pre class='test-log'><code>{_esc(tests.get('output_tail'))}</code></pre>" if tests.get("output_tail") else ""

    score_num = scored["overall_score"]
    score_cls = "good" if score_num >= 80 else ("warn" if score_num >= 60 else "bad")
    safe_proj_key = re.sub(r"[^a-zA-Z0-9_-]+", "_", project_name).strip("_") or "repo"
    report_storage_key = f"repo_auditor_qa_{safe_proj_key}_{scanned_at[:10]}"

    replacements = {
        "{{PROJECT_NAME}}": _esc(project_name),
        "{{REPO_URL}}": _esc(meta.get("repo_url") or meta.get("target_input") or ""),
        "{{SCANNED_AT}}": _esc(scanned_at),
        "{{AUDIT_MODE}}": _esc(mode_label),
        "{{OVERALL_SCORE}}": str(score_num),
        "{{OVERALL_GRADE}}": _esc(scored["overall_grade"]),
        "{{SCORE_CLASS}}": score_cls,
        "{{STACK_BADGES}}": stack_badges,
        "{{EXEC_SUMMARY}}": _esc(scored["executive_summary"]),
        "{{STRENGTHS_HTML}}": strengths_html,
        "{{DOMAIN_CARDS_HTML}}": "\n".join(domain_cards_html),
        "{{P0_COUNT}}": str(scored["priority_counts"]["P0"]),
        "{{P1_COUNT}}": str(scored["priority_counts"]["P1"]),
        "{{P2_COUNT}}": str(scored["priority_counts"]["P2"]),
        "{{P3_COUNT}}": str(scored["priority_counts"]["P3"]),
        "{{TOTAL_FINDINGS}}": str(len(scored["findings"])),
        "{{FINDINGS_HTML}}": "\n".join(findings_cards_html),
        "{{LIMITATIONS_HTML}}": limitations_html,
        "{{CHECKLIST_HTML}}": "\n".join(checklist_html),
        "{{CHECKLIST_TOTAL}}": str(len(checklist_items)),
        "{{TOTAL_FILES}}": str(structure.get("total_files", 0)),
        "{{TOTAL_LOC}}": f"{structure.get('total_loc', 0):,}",
        "{{LANG_CHIPS}}": lang_chips or "<span class='muted'>-</span>",
        "{{VULNS_HTML}}": vulns_html,
        "{{ASSETS_HTML}}": assets_html,
        "{{TEST_STATUS}}": _esc(test_status_text),
        "{{TEST_TAIL}}": test_tail,
        "{{QA_STORAGE_KEY}}": _safe_json_for_script(report_storage_key),
    }

    out_html = tpl
    for k, v in replacements.items():
        out_html = out_html.replace(k, v)

    summary_meta = {
        "overall_score": scored["overall_score"],
        "overall_grade": scored["overall_grade"],
        "priority_counts": scored["priority_counts"],
        "severity_counts": scored["severity_counts"],
        "total_findings": len(scored["findings"]),
        "manual_qa_count": len(checklist_items),
        "frameworks": frameworks,
        "audit_mode": scored["audit_mode"],
    }
    return out_html, summary_meta
