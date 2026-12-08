"""Offline SVG Architecture & Attack Surface Map generator (zero CDN/JS required)."""

from __future__ import annotations

import html
from typing import Any


def _node_colors(count: int, has_critical_or_p0: bool, is_na: bool = False) -> tuple[str, str, str]:
    """Returns (fill, border, badge_text_color)."""
    if is_na:
        return "#e5e7eb", "#9ca3af", "#6b7280"
    if has_critical_or_p0:
        return "#fee2e2", "#dc2626", "#991b1b"
    if count > 0:
        return "#fef3c7", "#d97706", "#92400e"
    return "#dcfce7", "#16a34a", "#166534"


def render_attack_surface_svg(scored: dict[str, Any], stack: dict[str, Any]) -> str:
    """Renders a crisp 100%-offline SVG mapping app layers and hotspot severity."""
    doms = scored.get("domain_scores") or {}
    findings = scored.get("findings") or []

    def _stats(dom_key: str) -> tuple[int, bool, bool]:
        d = doms.get(dom_key) or {}
        is_na = bool(d.get("is_na"))
        df = [f for f in findings if f["domain"] == dom_key]
        has_bad = any(f["priority"] == "P0" or f["severity"] == "Critical" for f in df)
        return len(df), has_bad, is_na

    active_stacks = set(stack.get("active_stacks") or [])
    fe_sub = "Flutter / Mobile" if (active_stacks & {"flutter", "react_native"}) else "UI / Views / Client"
    db_sub = "Supabase / Firebase" if (active_stacks & {"supabase", "firebase"}) else "Database / ORM"

    nodes = [
        ("frontend", "CLIENT / UI", fe_sub, 18, 22),
        ("security", "AUTH & GATE", "Routes / Middleware", 206, 22),
        ("logic", "LOGIC & VIBE", "Controllers / Services", 394, 22),
        ("database", "DATA LAYER", db_sub, 582, 22),
        ("ops", "OPS & CI/CD", "Env / Docker / Deps", 300, 128),
    ]

    rects = []
    for key, title, sub, x, y in nodes:
        cnt, bad, is_na = _stats(key)
        fill, stroke, txt_c = _node_colors(cnt, bad, is_na)
        status_lbl = "N/A" if is_na else (f"{cnt} ISU" if cnt else "AMAN")
        rects.append(
            f'<g>'
            f'<rect x="{x+4}" y="{y+4}" width="156" height="72" rx="8" fill="#2d241e" opacity="0.22" />'
            f'<rect x="{x}" y="{y}" width="156" height="72" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="2.2" />'
            f'<text x="{x+12}" y="{y+24}" font-size="11.5" font-weight="800" fill="#1f1a17" font-family="monospace">{html.escape(title)}</text>'
            f'<text x="{x+12}" y="{y+41}" font-size="10" fill="#4b5563" font-family="sans-serif">{html.escape(sub)}</text>'
            f'<text x="{x+12}" y="{y+60}" font-size="11" font-weight="800" fill="{txt_c}" font-family="monospace">{html.escape(status_lbl)}</text>'
            f'</g>'
        )

    arrows = (
        '<line x1="174" y1="58" x2="202" y2="58" stroke="#2d241e" stroke-width="2.2" marker-end="url(#rdArrow)" />'
        '<line x1="362" y1="58" x2="390" y2="58" stroke="#2d241e" stroke-width="2.2" marker-end="url(#rdArrow)" />'
        '<line x1="550" y1="58" x2="578" y2="58" stroke="#2d241e" stroke-width="2.2" marker-end="url(#rdArrow)" />'
        '<line x1="378" y1="94" x2="378" y2="124" stroke="#2d241e" stroke-width="2" stroke-dasharray="4 3" marker-end="url(#rdArrow)" />'
    )

    return (
        '<svg viewBox="0 0 756 218" style="width:100%;height:auto;display:block;" role="img" aria-label="Peta Arsitektur dan Titik Panas Audit" xmlns="http://www.w3.org/2000/svg">'
        '<defs><marker id="rdArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#2d241e" /></marker></defs>'
        + arrows
        + "".join(rects)
        + "</svg>"
    )
