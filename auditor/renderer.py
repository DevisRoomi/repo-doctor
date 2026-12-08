"""Standalone offline-ready HTML report renderer v2 (XSS-safe, Domain-Grouped, Retro Arcade + Clean + Dark themes, Embedded AI Remediation Pack)."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any

from .arch_map import render_attack_surface_svg
from .config import DEFAULT_REPORT_THEME, DOMAIN_ORDER, RULESET_VERSION, TEMPLATES_DIR
from .remediation import (
    build_batch_prompt,
    build_fix_plan_json,
    build_remediation_pack_md,
    build_sarif_json,
    build_single_finding_prompt,
)
from .scoring import merge_and_score


def _esc(val: Any) -> str:
    return html.escape(str(val or ""), quote=True)


def _safe_json_for_script(obj: Any) -> str:
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )


def _render_hearts(hearts: int) -> str:
    full = max(1, min(3, int(hearts)))
    out = []
    for i in range(3):
        cls = "heart-full" if i < full else "heart-empty"
        glyph = "♥" if i < full else "♡"
        out.append(f'<span class="hud-heart {cls}" aria-hidden="true">{glyph}</span>')
    return "".join(out)


def _render_segmented_bar(pct: int, segments: int = 20, cls: str = "seg-blue") -> str:
    filled = round((max(0, min(100, pct)) / 100) * segments)
    cells = []
    for i in range(segments):
        c = f"seg-cell {cls} filled" if i < filled else "seg-cell"
        cells.append(f'<span class="{c}"></span>')
    return f'<div class="seg-bar" role="progressbar" aria-valuenow="{pct}" aria-valuemin="0" aria-valuemax="100">{"".join(cells)}</div>'


def _render_finding_card(
    f: dict[str, Any],
    idx_in_domain: int,
    dom_label: str,
    prompt_idx: int,
    is_candidate: bool = False,
) -> str:
    sev = f["severity"]
    prio = f["priority"]
    dom = f["domain"]
    conf = f.get("confidence", "High")
    source_badge = "AI Verified" if f.get("source") == "ai" else "Scanner Otomatis"
    check_badge = f'<span class="badge badge-check">Check #{f["check_no"]}</span>' if f.get("check_no") else ""
    cwe_badge = f'<span class="badge badge-tech tech-only">{_esc(f["cwe"])}</span>' if f.get("cwe") else ""
    owasp_badge = f'<span class="badge badge-tech tech-only">{_esc(f["owasp"])}</span>' if f.get("owasp") else ""
    conf_cls = "conf-high" if conf == "High" else ("conf-med" if conf == "Medium" else "conf-low")
    ver_note = (
        f'<div class="ver-warn">⚠️ {_esc(f["verification_note"])}</div>'
        if f.get("verification_status") == "UNVERIFIED_CITATION" and f.get("verification_note")
        else ""
    )

    snippet_block = (
        f'<div class="code-box"><div class="code-label"><span>Bukti Kode ({_esc(f["file"])}:{f["line"]})</span></div>'
        f'<pre><code>{_esc(f["snippet"])}</code></pre></div>'
        if f.get("snippet")
        else ""
    )
    fix_code_block = ""
    if f.get("fix_code"):
        fix_code_block = (
            f'<div class="code-box fix-box">'
            f'<div class="code-label"><span>Contoh Perbaikan Siap Pakai</span>'
            f'<button class="btn-mini" type="button" onclick="copyCode(this)">Salin Kode</button></div>'
            f'<pre><code>{_esc(f["fix_code"])}</code></pre></div>'
        )

    tech_detail = ""
    if f.get("why_technical") or f.get("verify_cmd"):
        t_parts = []
        if f.get("why_technical"):
            t_parts.append(f"<div><strong>Akar Teknis:</strong> {_esc(f['why_technical'])}</div>")
        if f.get("verify_cmd"):
            t_parts.append(f"<div><strong>Verifikasi:</strong> <code>{_esc(f['verify_cmd'])}</code></div>")
        tech_detail = f'<div class="tech-box tech-only">{"".join(t_parts)}</div>'

    effort_tag = f'<span class="badge badge-neutral">⏱ {_esc(f["effort"])}</span>' if f.get("effort") else ""
    card_cls = "finding-card candidate-card" if is_candidate else "finding-card"
    issue_prefix = f"KANDIDAT #{idx_in_domain}" if is_candidate else f"MASALAH #{idx_in_domain}"

    return f"""
    <article class="{card_cls}" id="finding-{_esc(f['id'])}" data-finding-id="{_esc(f['id'])}" data-severity="{_esc(sev)}" data-priority="{_esc(prio)}" data-domain="{_esc(dom)}" data-confidence="{_esc(conf)}" data-search="{_esc((f['title'] + ' ' + f['file'] + ' ' + f['rule_id'] + ' ' + f['why_it_matters']).lower())}">
      <div class="finding-head">
        <div class="badges">
          <span class="issue-num">{issue_prefix}</span>
          <span class="badge prio-{_esc(prio.lower())}">{_esc(prio)}</span>
          <span class="badge sev-{_esc(sev.lower())}">{_esc(sev)}</span>
          <span class="badge {conf_cls}">Conf: {_esc(conf)}</span>
          {check_badge}
          {effort_tag}
          <span class="badge badge-src">{_esc(source_badge)}</span>
          {cwe_badge}
          {owasp_badge}
        </div>
        <span class="finding-id">{_esc(f['rule_id'])}</span>
      </div>
      <h4 class="finding-title">{_esc(f['title'])}</h4>
      <div class="finding-loc">Lokasi: <code>{_esc(f['file'])}:{f['line']}</code> · Domain: <strong>{_esc(dom_label)}</strong></div>
      {ver_note}
      <div class="explain-box">
        <div class="explain-title">💡 Kenapa Ini Bahaya?</div>
        <p>{_esc(f['why_it_matters'])}</p>
      </div>
      {tech_detail}
      <div class="code-grid">
        {snippet_block}
        {fix_code_block}
      </div>
      <div class="fix-text">
        <strong>🛠️ Cara Memperbaiki:</strong> {_esc(f['fix_recommendation'])}
      </div>
      <div class="finding-actions">
        <button class="btn-ai-prompt" type="button" onclick="copyAiPrompt({prompt_idx}, this)">🤖 Salin Prompt untuk AI</button>
        <label class="done-toggle">
          <input type="checkbox" class="fix-done-cb" data-fix-id="{_esc(f['id'])}" onchange="toggleFixDone(this)" />
          <span>Tandai Sudah Diperbaiki</span>
        </label>
      </div>
    </article>
    """


def render_report_html(
    facts: dict[str, Any],
    ai_payload: dict[str, Any] | None = None,
    *,
    repo_root: Path | None = None,
    previous_snapshot: dict[str, Any] | None = None,
    score_history: list[dict[str, Any]] | None = None,
    default_theme: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Returns (rendered_html_string, scored_summary_dict)."""
    scored = merge_and_score(
        facts,
        ai_payload,
        repo_root=repo_root,
        previous_snapshot=previous_snapshot,
    )
    meta = facts.get("meta") or {}
    stack = facts.get("stack") or {}
    structure = facts.get("structure") or {}
    deps = facts.get("dependencies") or {}
    tests = facts.get("tests") or {}

    project_name = meta.get("project_name") or "Repository"
    scanned_at = meta.get("scanned_at") or ""
    commit_sha = meta.get("commit_sha") or (stack.get("git") or {}).get("commit_sha") or ""
    frameworks = stack.get("frameworks") or ["General Codebase"]
    packages_hl = stack.get("packages_highlight") or []
    languages = stack.get("languages") or {}
    language_share = stack.get("language_share") or {}
    theme = default_theme if default_theme in {"retro", "clean", "dark"} else DEFAULT_REPORT_THEME

    mode_labels = {
        "quick": "Quick Scan (Deterministik v2)",
        "antigravity": "Deep Audit (Multi-Agent Antigravity)",
        "ai": "Deep Audit (AI + Deterministik)",
    }
    mode_raw = scored["audit_mode"]
    mode_label = mode_labels.get(mode_raw, f"Deep Audit ({mode_raw})")

    # Build AI Remediation Handoff Artifacts (embedded offline inside HTML + saved to DB!)
    remediation_md = build_remediation_pack_md(scored, meta, stack)
    fix_plan_json = build_fix_plan_json(scored, meta, stack)
    sarif_json = build_sarif_json(scored, meta)
    p0_batch_prompt = build_batch_prompt(scored["findings"], project_name, frameworks, ("P0",))
    p01_batch_prompt = build_batch_prompt(scored["findings"], project_name, frameworks, ("P0", "P1"))

    finding_prompts: list[str] = []

    # 1. 5-Domain Navigator Row (inspired by the 5-card selector row in user's Retro Arcade reference!)
    domain_nav_cards: list[str] = []
    for idx_d, dom_key in enumerate(DOMAIN_ORDER):
        d = scored["domain_scores"][dom_key]
        sc = d["score"]
        is_na = d["is_na"]
        sc_cls = "na" if is_na else ("good" if sc >= 80 else ("warn" if sc >= 60 else "bad"))
        cnt_lbl = "N/A" if is_na else f"{d['count']} Temuan"
        score_disp = "N/A" if is_na else f"{sc}"
        active_cls = " active-domain" if idx_d == 0 and d["count"] > 0 else ""
        static_warn = '<div class="badge-static-warn">STATIC ONLY</div>' if d.get("runtime_untested") else ""
        domain_nav_cards.append(
            f"""
            <button type="button" class="dom-nav-card{active_cls}" data-dom-btn="{_esc(dom_key)}" onclick="selectDomain('{_esc(dom_key)}')">
              <span class="dom-pointer" aria-hidden="true">▼</span>
              <div class="dom-nav-icon">{d['icon']}</div>
              <div class="dom-nav-name">{_esc(d['short_label'])}</div>
              <div class="dom-nav-score {sc_cls}">{score_disp}<small>{'' if is_na else '/100'}</small></div>
              <div class="dom-nav-meta">{cnt_lbl} · Bobot {d['weight_pct']}%</div>
              {static_warn}
            </button>
            """
        )

    # 2. Strictly Domain-Grouped Findings Sections (NEVER mixed in one flat list!)
    domain_sections_html: list[str] = []
    for sec_num, dom_key in enumerate(DOMAIN_ORDER, 1):
        d = scored["domain_scores"][dom_key]
        dom_findings = [f for f in scored["findings"] if f["domain"] == dom_key]
        is_na = d["is_na"]
        sc = d["score"]
        sc_cls = "na" if is_na else ("good" if sc >= 80 else ("warn" if sc >= 60 else "bad"))
        prio_bits = []
        for pk in ("P0", "P1", "P2", "P3"):
            if d["priority_counts"][pk] > 0:
                prio_bits.append(f'<span class="badge prio-{pk.lower()}">{d["priority_counts"][pk]} {pk}</span>')
        prio_summary = "".join(prio_bits) if prio_bits else '<span class="badge badge-pass">0 Masalah</span>'

        if is_na:
            body_html = (
                f'<div class="domain-empty na-state">➖ Domain <strong>{_esc(d["label"])}</strong> tidak berlaku (N/A) untuk stack proyek ini '
                "— bobot nilainya otomatis diredistribusi secara adil ke domain aktif.</div>"
            )
        elif not dom_findings:
            body_html = (
                f'<div class="domain-empty good-state">✅ Mantap! Tidak ditemukan masalah pada domain <strong>{_esc(d["label"])}</strong>.</div>'
            )
        else:
            cards = []
            for local_i, f in enumerate(dom_findings, 1):
                p_idx = len(finding_prompts)
                finding_prompts.append(build_single_finding_prompt(f, project_name, frameworks))
                cards.append(_render_finding_card(f, local_i, d["label"], p_idx, is_candidate=False))
            body_html = "\n".join(cards)

        domain_sections_html.append(
            f"""
            <section class="domain-section" id="sec-domain-{_esc(dom_key)}" data-domain-section="{_esc(dom_key)}">
              <div class="domain-sec-header">
                <div class="domain-sec-left">
                  <span class="sec-kicker">BAGIAN {sec_num:02d}</span>
                  <h3>{d['icon']} {_esc(d['label'])}</h3>
                </div>
                <div class="domain-sec-right">
                  {'<span class="badge-static-warn">STATIC ONLY · Browser Belum Diuji</span>' if d.get('runtime_untested') else ''}
                  {prio_summary}
                  <span class="sec-score-pill {sc_cls}">{'N/A' if is_na else f'Skor {sc}/100 · Grade {d["grade"]}'}</span>
                </div>
              </div>
              <div class="domain-sec-body">
                {body_html}
              </div>
            </section>
            """
        )

    # 3. Low-Confidence Candidates ("Perlu Dicek" — 0 score penalty, separated cleanly!)
    candidates = scored.get("candidates") or []
    candidates_html = ""
    if candidates:
        cand_cards = []
        for ci, cf in enumerate(candidates, 1):
            p_idx = len(finding_prompts)
            finding_prompts.append(build_single_finding_prompt(cf, project_name, frameworks))
            dl = scored["domain_scores"][cf["domain"]]["label"]
            cand_cards.append(_render_finding_card(cf, ci, dl, p_idx, is_candidate=True))
        candidates_html = f"""
        <details class="candidates-box">
          <summary>🔍 Kandidat Perlu Dicek ({len(candidates)} item · Low Confidence · 0 Penalti Skor — klik untuk lihat)</summary>
          <p class="muted" style="margin:10px 0 14px;">Item di bawah adalah indikasi heuristik (atau sitasi AI yang belum terverifikasi di disk). Tidak mengurangi skor sampai dikonfirmasi.</p>
          {''.join(cand_cards)}
        </details>
        """

    # 4. Golden Yellow Card: Timeline + Audit Diff + 20-Check Scorecard + OWASP 2025
    scorecard = scored["scorecard"]
    sc_bar = _render_segmented_bar(scorecard["pass_rate_pct"], segments=20, cls="seg-blue")
    diff = scored["audit_diff"]

    timeline_nodes = []
    hist_list = list(score_history or [])
    for idx_h, h in enumerate(hist_list[-5:], 1):
        timeline_nodes.append(f'<span class="tl-pill">v{idx_h}: <strong>{h["score"]}</strong> ({_esc(h["grade"])})</span>')
    cur_v_num = len(hist_list) + 1
    timeline_nodes.append(f'<span class="tl-pill tl-now">v{cur_v_num} (Sekarang): <strong>{scored["overall_score"]}</strong> ({_esc(scored["overall_grade"])})</span>')
    timeline_html = ' <span class="tl-arrow">→</span> '.join(timeline_nodes)

    if diff["has_previous"]:
        delta = diff["score_delta"]
        delta_str = f"+{delta}" if delta > 0 else str(delta)
        diff_strip_html = (
            f'<div class="diff-strip">'
            f'<span class="diff-pill diff-delta">Perubahan Skor: <strong>{delta_str}</strong> (dari {diff["prev_score"]})</span>'
            f'<span class="diff-pill diff-fixed">✅ Fixed: <strong>{diff["counts"]["fixed"]}</strong></span>'
            f'<span class="diff-pill diff-new">🔴 Baru / Regresi: <strong>{diff["counts"]["new"]}</strong></span>'
            f'<span class="diff-pill diff-open">🔁 Masih Terbuka: <strong>{diff["counts"]["still_open"]}</strong></span>'
            f'</div>'
        )
    else:
        diff_strip_html = '<div class="diff-strip"><span class="diff-pill">🆕 Audit baseline pertama — audit berikutnya akan otomatis menampilkan perbandingan Fixed vs Regresi!</span></div>'

    check_cells = []
    status_meta = {
        "PASS": ("✅", "chk-pass"),
        "FAIL": ("❌", "chk-fail"),
        "PARTIAL": ("⚠️", "chk-part"),
        "N/A": ("➖", "chk-na"),
        "UNVERIFIED": ("❓", "chk-unv"),
    }
    for chk in scorecard["items"]:
        icon, cls = status_meta.get(chk["status"], ("❓", "chk-unv"))
        ev_note = ""
        if chk["evidence"]:
            first_ev = chk["evidence"][0]
            ev_note = f'<div class="chk-ev">{_esc(first_ev.get("file", ""))}: {_esc(first_ev.get("note", ""))[:75]}</div>'
        check_cells.append(
            f'<div class="chk-card {cls}">'
            f'<div class="chk-top"><span class="chk-no">#{chk["check_no"]:02d}</span><span class="chk-st">{icon} {_esc(chk["status"])}</span></div>'
            f'<div class="chk-name">{_esc(chk["name"])}</div>'
            f'{ev_note}'
            f'</div>'
        )

    owasp_cells = []
    for ow in scorecard["owasp_2025"]:
        hit_cls = "ow-bad" if ow["critical_high"] > 0 else ("ow-warn" if ow["findings"] > 0 else "ow-ok")
        owasp_cells.append(
            f'<div class="ow-pill {hit_cls}"><strong>{_esc(ow["code"])}</strong> {_esc(ow["name"])} · <span>{ow["findings"]}</span></div>'
        )

    # 5. Architecture & Attack Surface Map SVG + Vibe Health
    arch_svg = render_attack_surface_svg(scored, stack)
    vibe = scored["vibe_health"]
    vibe_bar = _render_segmented_bar(vibe["score"], segments=10, cls="seg-orange")

    # 6. Strengths, Stack Badges, Manual QA, Appendix
    strengths_html = "".join(f"<li>{_esc(s)}</li>" for s in scored["strengths"])
    stack_badges = "".join(f'<span class="chip chip-primary">{_esc(fw)}</span>' for fw in frameworks)
    stack_badges += "".join(f'<span class="chip">{_esc(p)}</span>' for p in packages_hl)

    manual_qa = scored["manual_qa"]
    limitations_html = "".join(
        f'<div class="limit-card"><h4>{_esc(lim["title"])}</h4><p>{_esc(lim["detail"])}</p></div>'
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
        assets_html = "<p class='muted'>Semua aset media web berada di bawah ambang batas ukuran aman.</p>"

    lang_chips = "".join(
        f'<span class="chip">{_esc(k)}: {v} file'
        + (f' ({language_share[k]}%)' if k in language_share else "")
        + "</span>"
        for k, v in languages.items()
    )

    test_status_text = (
        f"Runner: {tests.get('runner')} | Status: {'PASS' if tests.get('passed') else 'FAIL'} | Durasi: {tests.get('duration_sec')}s"
        if tests.get("ran")
        else str(tests.get("runner") or "Tidak dijalankan")
    )
    test_tail = f"<pre class='test-log'><code>{_esc(tests.get('output_tail'))}</code></pre>" if tests.get("output_tail") else ""

    scanners_exec = ", ".join(meta.get("scanners_executed") or []) or "default"
    scanners_skip = ", ".join(meta.get("scanners_skipped") or []) or "tidak ada"

    score_num = scored["overall_score"]
    score_cls = "good" if score_num >= 80 else ("warn" if score_num >= 60 else "bad")
    safe_proj_key = re.sub(r"[^a-zA-Z0-9_-]+", "_", project_name).strip("_") or "repo"
    report_storage_key = f"repo_doctor_v2_{safe_proj_key}_{scanned_at[:10]}"

    cov = scored.get("coverage") or {}
    maint = scored.get("maintainability") or {}
    inv = scored.get("inventory") or {}
    pgaps = scored.get("product_gaps") or {}
    exec_qa = scored.get("executive_qa") or []

    # Build v4 Holistic Engineering Insights Section (Routes, DB Schema, God Files, Product Gaps, Executive Q&A)
    routes = inv.get("routes") or []
    routes_rows = "".join(
        f"<tr><td><code>{_esc(r.get('method'))}</code></td><td><code>{_esc(r.get('uri'))}</code></td>"
        f"<td>{_esc(r.get('handler'))}</td><td>{_esc(r.get('middleware'))}</td><td><code>{_esc(r.get('file'))}:{r.get('line', 1)}</code></td></tr>"
        for r in routes[:40]
    )
    routes_html = (
        f'<div class="inv-wrap"><table class="inv-table"><thead><tr><th>Method</th><th>URI</th><th>Handler</th><th>Middleware</th><th>File</th></tr></thead><tbody>{routes_rows}</tbody></table></div>'
        if routes_rows
        else '<p class="muted">Tidak ada route web/API yang terdeteksi pada stack ini.</p>'
    )

    db_tables = inv.get("db_tables") or []
    db_rows = "".join(
        f"<tr><td><strong>{_esc(t.get('table'))}</strong></td><td>{t.get('columns', 0)}</td>"
        f"<td><code>{_esc(', '.join(t.get('foreign_keys') or []) or '-')}</code></td>"
        f"<td><code>{_esc(', '.join(t.get('unique_cols') or []) or '-')}</code></td>"
        f"<td>{'✅ Ya' if t.get('soft_deletes') else 'Tidak'}</td></tr>"
        for t in db_tables[:40]
    )
    db_html = (
        f'<div class="inv-wrap"><table class="inv-table"><thead><tr><th>Tabel</th><th>Kolom</th><th>FK</th><th>Unique</th><th>SoftDeletes</th></tr></thead><tbody>{db_rows}</tbody></table></div>'
        if db_rows
        else '<p class="muted">Tidak ada definisi tabel migrasi/Prisma yang terdeteksi.</p>'
    )

    largest_files = maint.get("largest_files") or []
    files_rows = "".join(
        f"<tr><td><code>{_esc(lf.get('file'))}</code></td><td>{lf.get('loc', 0):,} LOC</td><td><span class=\"badge {'sev-high' if lf.get('status')=='CRITICAL_GOD' else ('sev-medium' if lf.get('status')=='WARN_LARGE' else 'badge-pass')}\">{_esc(lf.get('status', 'OK'))}</span></td></tr>"
        for lf in largest_files[:10]
    )
    files_html = (
        f'<div class="inv-wrap"><table class="inv-table"><thead><tr><th>File Terbesar</th><th>Ukuran</th><th>Status</th></tr></thead><tbody>{files_rows}</tbody></table></div>'
        if files_rows
        else '<p class="muted">Belum ada statistik ukuran file.</p>'
    )

    gaps_items = []
    for g in (pgaps.get("essential") or []):
        gaps_items.append(f"<div class='qa-item'><strong>[ESSENTIAL] {_esc(g.get('title'))}</strong><div class='muted'>{_esc(g.get('impact'))} · <em>Saran:</em> {_esc(g.get('suggestion'))}</div></div>")
    for g in (pgaps.get("recommended") or []):
        gaps_items.append(f"<div class='qa-item'><strong>[RECOMMENDED] {_esc(g.get('title'))}</strong><div class='muted'>{_esc(g.get('impact'))} · <em>Saran:</em> {_esc(g.get('suggestion'))}</div></div>")
    gaps_html = "".join(gaps_items) if gaps_items else '<p class="muted">Belum ada catatan Product Gap tambahan (jalankan audit AI mendalam untuk menganalisis fitur yang hilang dari sudut pandang user).</p>'

    qa_html = "".join(
        f"<div class='qa-item'><div style='font-weight:700;margin-bottom:4px;'>Q{qi}: {_esc(item.get('q'))}</div><div class='muted'>{_esc(item.get('a'))}</div></div>"
        for qi, item in enumerate(exec_qa, 1)
    )

    crit_qs = scored.get("critical_questions") or []
    crit_status_cls = {"READY": "badge-pass", "PARTIAL": "sev-medium", "RISKY": "sev-high", "N/A": "badge-neutral"}
    crit_risky_cnt = sum(1 for c in crit_qs if c.get("status") == "RISKY")
    crit_html = "".join(
        f"<div class='qa-item'>"
        f"<div style='display:flex;justify-content:space-between;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:4px;'>"
        f"<strong>⚡ {_esc(c.get('question'))}</strong>"
        f"<span class='badge {crit_status_cls.get(str(c.get('status')), 'badge-neutral')}'>{_esc(c.get('category'))} · {_esc(c.get('status'))}</span>"
        f"</div>"
        f"<div class='muted' style='margin-bottom:4px;'><strong>Jawaban Bukti Kode:</strong> {_esc(c.get('answer'))}</div>"
        f"{('<div class=\"muted\"><strong>Saran Penguatan:</strong> ' + _esc(c.get('recommendation')) + '</div>') if c.get('recommendation') else ''}"
        f"</div>"
        for c in crit_qs
    )

    v4_insights_html = f"""
    <section class="card" id="v4Insights">
      <h2 style="margin-top:0;font-family:var(--display-font);text-transform:uppercase;">🧭 Stress-Test Ketahanan, Inventaris Arsitektur &amp; Executive Q&amp;A</h2>
      <details open style="margin-bottom:12px;">
        <summary style="cursor:pointer;font-weight:800;padding:8px 0;">🔥 Pertanyaan Kritis &amp; Stress-Test Dunia Nyata ({len(crit_qs)} skenario · {crit_risky_cnt} berisiko)</summary>
        {crit_html}
      </details>
      <details style="margin-bottom:12px;">
        <summary style="cursor:pointer;font-weight:800;padding:8px 0;">💬 Executive Q&amp;A Summary ({len(exec_qa)} Pertanyaan Kunci)</summary>
        {qa_html}
      </details>
      <details style="margin-bottom:12px;">
        <summary style="cursor:pointer;font-weight:800;padding:8px 0;">🛣️ Inventaris Route ({inv.get('routes_count', 0)} terdeteksi otomatis)</summary>
        {routes_html}
      </details>
      <details style="margin-bottom:12px;">
        <summary style="cursor:pointer;font-weight:800;padding:8px 0;">🗄️ Inventaris Skema Database ({inv.get('db_tables_count', 0)} tabel)</summary>
        {db_html}
      </details>
      <details style="margin-bottom:12px;">
        <summary style="cursor:pointer;font-weight:800;padding:8px 0;">📐 Maintainability &amp; God Files (Skor {maint.get('score', 100)}/100 · {maint.get('god_files_count', 0)} God File · {maint.get('duplication_count', 0)} Duplikasi)</summary>
        {files_html}
      </details>
      <details>
        <summary style="cursor:pointer;font-weight:800;padding:8px 0;">🧩 Product &amp; Business Flow Gaps ({len(gaps_items)} item)</summary>
        {gaps_html}
      </details>
    </section>
    """

    template_path = TEMPLATES_DIR / "report_template.html"
    tpl = template_path.read_text(encoding="utf-8")

    gate = scored["launch_gate"]
    replacements = {
        "{{DEFAULT_THEME}}": _esc(theme),
        "{{PROJECT_NAME}}": _esc(project_name),
        "{{PROJECT_SLUG}}": _esc(safe_proj_key),
        "{{REPO_URL}}": _esc(meta.get("repo_url") or meta.get("target_input") or ""),
        "{{SCANNED_AT}}": _esc(scanned_at),
        "{{COMMIT_BADGE}}": f" · Commit {commit_sha}" if commit_sha else "",
        "{{RULESET_VERSION}}": _esc(scored.get("ruleset_version", RULESET_VERSION)),
        "{{AUDIT_MODE}}": _esc(mode_label),
        "{{HUD_HEARTS}}": _render_hearts(gate["hearts"]),
        "{{OVERALL_SCORE}}": str(score_num),
        "{{OVERALL_GRADE}}": _esc(scored["overall_grade"]),
        "{{SCORE_CLASS}}": score_cls,
        "{{GATE_LEVEL}}": _esc(gate["level"]),
        "{{GATE_BADGE}}": _esc(gate["badge"]),
        "{{GATE_DETAIL}}": _esc(gate["detail"]),
        "{{STACK_BADGES}}": stack_badges,
        "{{EXEC_SUMMARY}}": _esc(scored["executive_summary"]),
        "{{STRENGTHS_HTML}}": strengths_html,
        "{{TIMELINE_HTML}}": timeline_html,
        "{{DIFF_STRIP_HTML}}": diff_strip_html,
        "{{SCORECARD_PASS}}": str(scorecard["counts"]["PASS"]),
        "{{SCORECARD_APPLICABLE}}": str(scorecard["applicable_count"]),
        "{{SCORECARD_FAIL}}": str(scorecard["counts"]["FAIL"]),
        "{{SCORECARD_VERIFIED}}": str(scorecard["verified_count"]),
        "{{SCORECARD_BAR}}": sc_bar,
        "{{SCORECARD_GRID_HTML}}": "\n".join(check_cells),
        "{{OWASP_GRID_HTML}}": "\n".join(owasp_cells),
        "{{ARCH_MAP_SVG}}": arch_svg,
        "{{VIBE_SCORE}}": str(vibe["score"]),
        "{{VIBE_LABEL}}": _esc(vibe["label"]),
        "{{VIBE_BAR}}": vibe_bar,
        "{{COVERAGE_LABEL}}": _esc(cov.get("label", "75% Terverifikasi (Static Only)")),
        "{{MAINTAINABILITY_LINE}}": _esc(f"{maint.get('score', 100)}/100 (Grade {maint.get('grade', 'A')}) · {maint.get('god_files_count', 0)} God File · {maint.get('duplication_count', 0)} Duplikasi"),
        "{{V4_INSIGHTS_HTML}}": v4_insights_html,
        "{{ESTIMATED_EFFORT}}": _esc(scored["estimated_effort"]),
        "{{SCANNERS_EXECUTED}}": _esc(scanners_exec),
        "{{SCANNERS_SKIPPED}}": _esc(scanners_skip),
        "{{DOMAIN_NAV_HTML}}": "\n".join(domain_nav_cards),
        "{{P0_COUNT}}": str(scored["priority_counts"]["P0"]),
        "{{P1_COUNT}}": str(scored["priority_counts"]["P1"]),
        "{{P2_COUNT}}": str(scored["priority_counts"]["P2"]),
        "{{P3_COUNT}}": str(scored["priority_counts"]["P3"]),
        "{{TOTAL_FINDINGS}}": str(len(scored["findings"])),
        "{{DOMAIN_SECTIONS_HTML}}": "\n".join(domain_sections_html),
        "{{CANDIDATES_HTML}}": candidates_html,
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
        "{{PROMPTS_JSON}}": _safe_json_for_script(finding_prompts),
        "{{BATCH_P0_JSON}}": _safe_json_for_script(p0_batch_prompt),
        "{{BATCH_P01_JSON}}": _safe_json_for_script(p01_batch_prompt),
        "{{REMEDIATION_MD_JSON}}": _safe_json_for_script(remediation_md),
        "{{SARIF_JSON}}": _safe_json_for_script(sarif_json),
        "{{FIX_PLAN_JSON}}": _safe_json_for_script(fix_plan_json),
    }

    out_html = tpl
    for k, v in replacements.items():
        out_html = out_html.replace(k, v)

    summary_meta = {
        "ruleset_version": scored["ruleset_version"],
        "overall_score": scored["overall_score"],
        "overall_grade": scored["overall_grade"],
        "launch_gate": gate["status"],
        "priority_counts": scored["priority_counts"],
        "severity_counts": scored["severity_counts"],
        "scorecard_pass": scorecard["counts"]["PASS"],
        "scorecard_fail": scorecard["counts"]["FAIL"],
        "total_findings": len(scored["findings"]),
        "candidate_count": len(candidates),
        "manual_qa_count": len(checklist_items),
        "frameworks": frameworks,
        "audit_mode": scored["audit_mode"],
        "_artifacts": {
            "findings": scored["findings"],
            "scorecard": scorecard,
            "remediation_md": remediation_md,
            "sarif_json": sarif_json,
            "fix_plan_json": fix_plan_json,
        },
    }
    return out_html, summary_meta
