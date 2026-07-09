"""Shared helpers for Cairo detectors (parse cache + function spans)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.cairo import source
from audit_core.cairo.detectors import DetectorContext


def functions(ctx: DetectorContext) -> list[source.CairoFunction]:
    cache = ctx._parse_cache
    if "functions" not in cache:
        cache["functions"] = source.parse_functions(ctx.sources)
    return cache["functions"]


def contracts(ctx: DetectorContext) -> list[source.CairoContract]:
    cache = ctx._parse_cache
    if "contracts" not in cache:
        cache["contracts"] = source.parse_contracts(ctx.sources)
    return cache["contracts"]


_STRING_LITERAL = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'")


def strip_literals(line: str) -> str:
    """Blank string / short-string-literal contents and drop a trailing ``//``.

    A line-scanning detector that looks for an amount-like word plus a ``/``
    division / narrow cast / hardcoded decimal must not treat the prose inside a
    Cairo string (``"..."``) or short-string (``'ETH/USD'``) literal, or a
    trailing comment, as code. Real code never lives inside a literal, so
    blanking the contents is safe; callers still report the original line.
    """
    line = _STRING_LITERAL.sub("''", line)
    idx = line.find("//")
    if idx != -1:
        line = line[:idx]
    return line


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


# --- lightweight function-span scan (shared by the parity detectors) ---------

_FN_RE = re.compile(r"(?:pub\s+)?fn\s+(?P<name>\w+)\s*\((?P<params>[^)]*)\)[^{]*\{")


def body_end(text: str, brace_pos: int) -> int:
    depth = 0
    for i in range(brace_pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


@dataclass
class FnSpan:
    name: str
    params: str
    body: str
    file: str
    line: int


def function_spans(ctx: DetectorContext) -> list[FnSpan]:
    """Every ``fn`` in every source with its parameter list and brace body.

    A cheap structural pass reused by the detector-parity checks so each one
    can reason over a single function at a time without re-implementing brace
    matching.
    """
    cache = ctx._parse_cache
    if "fn_spans" in cache:
        return cache["fn_spans"]
    spans: list[FnSpan] = []
    for sf in ctx.sources:
        text = sf.text
        for m in _FN_RE.finditer(text):
            brace = m.end() - 1
            body = text[brace + 1:body_end(text, brace)]
            spans.append(FnSpan(
                name=m.group("name"),
                params=(m.group("params") or "").strip(),
                body=body,
                file=sf.path,
                line=text.count("\n", 0, m.start()) + 1,
            ))
    cache["fn_spans"] = spans
    return spans
