"""Zero-dependency structural code parsers (PHP methods, balanced call args, Laravel route groups)."""

from __future__ import annotations

import re
from typing import Any

PHP_METHOD_RE = re.compile(
    r"(?P<vis>public|protected|private)?\s*(?:static\s+)?function\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)(?:\s*:\s*[^{;]+)?\s*\{"
)

ROUTE_CALL_RE = re.compile(
    r"Route::(?P<verb>get|post|put|patch|delete|any|match|resource|apiResource)\s*\(\s*['\"](?P<uri>[^'\"]+)['\"]",
    re.IGNORECASE,
)

GROUP_MIDDLEWARE_RE = re.compile(
    r"(?:Route::middleware|->middleware)\s*\((?P<args>[^)]*)\)[^{;]*group\s*\(\s*function\s*\(\s*\)\s*\{",
    re.IGNORECASE | re.DOTALL,
)

GROUP_ARRAY_MIDDLEWARE_RE = re.compile(
    r"Route::group\s*\(\s*\[(?P<args>[^\]]*)\]\s*,\s*function\s*\(\s*\)\s*\{",
    re.IGNORECASE | re.DOTALL,
)


def find_matching_delim(text: str, open_idx: int, open_ch: str = "{", close_ch: str = "}") -> int:
    """Finds matching closing delimiter respecting single/double quoted strings and // # /* comments."""
    n = len(text)
    depth = 0
    i = open_idx
    in_quote: str | None = None
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "#" and nxt != "[":  # Keep PHP 8 attributes #[Locked] parseable!
            in_line_comment = True
            i += 1
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue

        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def extract_call_args(text: str, open_paren_idx: int) -> tuple[str, int]:
    """Returns (arguments_inside_parens, close_paren_idx). Handles arbitrarily nested calls."""
    if open_paren_idx < 0 or open_paren_idx >= len(text) or text[open_paren_idx] != "(":
        return "", -1
    close_idx = find_matching_delim(text, open_paren_idx, "(", ")")
    if close_idx == -1:
        return text[open_paren_idx + 1 : open_paren_idx + 300], -1
    return text[open_paren_idx + 1 : close_idx], close_idx


def extract_php_methods(text: str) -> list[dict[str, Any]]:
    """Extracts PHP methods with exact line boundaries and full body using brace matching."""
    methods: list[dict[str, Any]] = []
    for m in PHP_METHOD_RE.finditer(text):
        brace_idx = m.end() - 1
        close_idx = find_matching_delim(text, brace_idx, "{", "}")
        if close_idx == -1:
            continue
        start_line = text.count("\n", 0, m.start()) + 1
        end_line = text.count("\n", 0, close_idx) + 1
        methods.append(
            {
                "name": m.group("name"),
                "visibility": m.group("vis") or "public",
                "start_line": start_line,
                "end_line": end_line,
                "start_idx": m.start(),
                "end_idx": close_idx,
                "body": text[brace_idx : close_idx + 1],
            }
        )
    return methods


def parse_laravel_routes(text: str) -> list[dict[str, Any]]:
    """Parses Laravel route definitions with their active Route::middleware(...) group spans."""
    mw_spans: list[tuple[int, int, str]] = []

    for pat in (GROUP_MIDDLEWARE_RE, GROUP_ARRAY_MIDDLEWARE_RE):
        for m in pat.finditer(text):
            brace_idx = m.end() - 1
            close_idx = find_matching_delim(text, brace_idx, "{", "}")
            if close_idx != -1:
                mw_spans.append((brace_idx, close_idx, m.group("args").lower()))

    routes: list[dict[str, Any]] = []
    for m in ROUTE_CALL_RE.finditer(text):
        pos = m.start()
        line_no = text.count("\n", 0, pos) + 1
        # Collect enclosing group middleware
        active_mw = [args for (s, e, args) in mw_spans if s <= pos <= e]
        # Collect chained ->middleware(...) on the same statement (up to next semicolon)
        semi = text.find(";", m.end())
        stmt = text[m.start() : semi if semi != -1 else m.end() + 250]
        inline_mw = re.findall(r"->middleware\s*\(([^)]*)\)", stmt, re.IGNORECASE)
        all_mw = " ".join(active_mw + [x.lower() for x in inline_mw])
        has_auth = bool(re.search(r"\b(auth|sanctum|verified|admin|role|permission|can:|jwt|api\.auth)\b", all_mw))
        has_throttle = "throttle" in all_mw
        routes.append(
            {
                "verb": m.group("verb").lower(),
                "uri": m.group("uri"),
                "line": line_no,
                "middleware_raw": all_mw,
                "has_auth": has_auth,
                "has_throttle": has_throttle,
                "statement": stmt,
            }
        )
    return routes


def surrounding_lines(lines: list[str], line_no: int, before: int = 6, after: int = 3) -> str:
    idx = max(0, line_no - 1)
    lo = max(0, idx - before)
    hi = min(len(lines), idx + after + 1)
    return "\n".join(lines[lo:hi])
