"""What an audit cost in tokens, read off the agent's own transcripts. (AUDIT-212)

audit-core never calls a model, so it cannot count what one spent. Claude Code
writes the usage the API reported into every transcript, and that is the only
number used here. Nothing is estimated from text length.

A reply made of several content blocks is written as several transcript lines
that repeat the same usage, so lines are counted once per message id. Only
counts, model names and timestamps are read; no message text is kept.

A price is an input. Prices change and differ per contract, so a model with no
entry in the supplied table makes the cost unknown (``None``), never zero.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path

ARTIFACT = "token-usage.json"

#: Our name → the transcript's.
KINDS = {
    "input": "input_tokens",
    "cacheWrite": "cache_creation_input_tokens",
    "cacheRead": "cache_read_input_tokens",
    "output": "output_tokens",
}


def _count(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _messages(path: Path) -> Iterable[tuple[str, str, str, dict]]:
    """``(message id, model, timestamp, usage)`` per assistant line."""
    with path.open(encoding="utf-8", errors="replace") as lines:
        for number, line in enumerate(lines):
            if '"usage"' not in line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            message = row.get("message") if isinstance(row, dict) else None
            if not isinstance(message, dict) or not isinstance(message.get("usage"), dict):
                continue
            yield (str(message.get("id") or f"{path}:{number}"),
                   str(message.get("model") or "unknown"),
                   str(row.get("timestamp") or ""), message["usage"])


def find_transcripts(paths: Iterable[Path]) -> list[Path]:
    """Every transcript named or below a named folder.

    A session's subagents write beside it in ``<session>/``, and most of a
    delegated audit is spent there, so that folder is always included.
    """
    found: dict[Path, None] = {}
    for path in paths:
        if path.is_dir():
            found.update(dict.fromkeys(sorted(path.rglob("*.jsonl"))))
        elif path.is_file():
            found[path] = None
            found.update(dict.fromkeys(sorted(path.with_suffix("").rglob("*.jsonl"))))
    return list(found)


def cost_usd(by_model: Mapping[str, Mapping[str, int]],
             prices: Mapping[str, Mapping[str, float]]) -> float | None:
    """Dollars at *prices* (per million tokens), ``None`` if any is missing."""
    total = 0.0
    for model, used in by_model.items():
        rates = prices.get(model)
        for kind in KINDS:
            if not used.get(kind):
                continue
            rate = rates.get(kind) if isinstance(rates, Mapping) else None
            if isinstance(rate, bool) or not isinstance(rate, (int, float)):
                return None
            total += used[kind] * rate / 1_000_000
    return round(total, 4) if by_model else None


def run_token_usage(
    paths: Iterable[Path],
    *,
    since: str = "",
    until: str = "",
    prices: Mapping[str, Mapping[str, float]] | None = None,
) -> dict:
    """Sum the usage in *paths*, within ``since <= timestamp < until``.

    The bounds are ISO-8601 UTC, as transcripts write them. They exist because
    one session may hold more than the audit.
    """
    transcripts = find_transcripts(paths)
    seen: dict[str, tuple[str, dict[str, int]]] = {}
    for path in transcripts:
        for ident, model, when, usage in _messages(path):
            if (since and when < since) or (until and when >= until):
                continue
            counts = {kind: _count(usage.get(key)) for kind, key in KINDS.items()}
            held = seen.get(ident)
            if held:
                # An interrupted stream first writes a partial count.
                counts = {k: max(v, held[1][k]) for k, v in counts.items()}
            seen[ident] = (model, counts)
    by_model: dict[str, dict[str, int]] = {}
    for model, counts in seen.values():
        if not any(counts.values()):
            continue
        row = by_model.setdefault(model, dict.fromkeys(KINDS, 0))
        for kind, n in counts.items():
            row[kind] += n
    tokens = {kind: sum(m[kind] for m in by_model.values()) for kind in KINDS}
    out: dict = {
        "transcripts": len(transcripts),
        "messages": len(seen),
        "since": since,
        "until": until,
        "tokens": {**tokens, "total": sum(tokens.values())},
        "byModel": dict(sorted(by_model.items())),
        "costUsd": cost_usd(by_model, prices or {}),
    }
    if not by_model:
        out["skippedReason"] = (
            "no transcript was found" if not transcripts
            else "the transcripts hold no usage in this window")
    return out
