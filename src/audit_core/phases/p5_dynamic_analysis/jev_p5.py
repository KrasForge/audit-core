"""Phase 5 typed-decision questions and the state they are asked about. (#3717)

Phase 5 is where the pipeline stops judging text and starts producing
evidence, so most of what it holds is measured or proved and the model never
touches it: a ``[FAIL]``, a kill count, a z3 verdict, a measured delta. What it
does judge, it judged with nothing at all: every non-stub ``[FAIL]`` became a
High violation, and the p5 doc's "confirmed a real breach, not a harness
artifact" had no code behind it (#3750). This module holds the questions the
p5 producers ask in place of those gaps, and the one state builder they share,
so the harness, Halmos, SMTChecker and forge-JSON paths ask the SAME
counterexample question and their answers are comparable.

Every helper here is a no-op shell around :func:`audit_core.jev.ask_many`: with
``TYPESAFE_API_KEY`` unset it returns ``None`` per row without reading a file,
and a caller that gets ``None`` keeps today's behaviour exactly.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import Answer, Choice, JevResult, Question

PHASE = "p5"

#: The p5 artifact every consumer string below is rooted at.
P5 = "p5_dynamic_analysis"

# ── counterexample triage: 5.6, 5.7, and the input 5.10 reads ────────────────

TRIAGE_CLASSES: dict[str, str] = {
    "real-breach": "the target code breaks the property: a reachable sequence "
                   "of calls leaves the protocol in a state the property forbids",
    "harness-setup": "the harness or test setup is wrong: setUp reverted, the "
                     "deploy or wiring is incomplete, or the handler cannot "
                     "drive the target as intended",
    "unrealistic-precondition": "the failing sequence needs a state or input "
                                "no real deployment can reach (an impossible "
                                "role, balance, timestamp or config)",
    "assertion-bug": "the property itself is written wrong: it asserts "
                     "something the protocol never promised, or compares the "
                     "wrong quantities",
    "fee/donation-sink": "value legitimately left the tracked total (a fee, a "
                         "donation, a protocol cut), which trips a "
                         "conservation property without any loss",
}

COUNTEREXAMPLE_TRIAGE = Choice.of(
    "A property-based test failed with the counterexample below. Given the "
    "property, the failure reason, the shrunk call sequence and the test or "
    "handler source, which class does this failure belong to?",
    TRIAGE_CLASSES,
)

#: The rows these triage questions run on, so a consumer string is one shape.
TRIAGE_FIELD = "triageClass"


def triage_questions(extra: Mapping[str, Question] | None = None) -> dict[str, Question]:
    """The counterexample question, plus whatever else the caller asks of the SAME state."""
    qs: dict[str, Question] = {TRIAGE_FIELD: COUNTEREXAMPLE_TRIAGE}
    qs.update(extra or {})
    return qs


# ── state ──────────────────────────────────────────────────────────────────

_SKIP_DIRS = frozenset({"lib", "node_modules", ".git", "cache", "out", "artifacts"})
_MAX_SCAN_FILES = 4000


def _test_roots(repo: Path) -> list[Path]:
    from audit_core.runner import audit_core_test_dir, foundry_test_dir

    roots: list[Path] = []
    for p in (audit_core_test_dir(repo), foundry_test_dir(repo),
              repo / "test", repo / "tests"):
        if p.is_dir() and p not in roots:
            roots.append(p)
    return roots


def find_test_function(repo: Path | str, name: str) -> str:
    """The repo-relative ``.sol`` file that declares test function *name*, or ``""``.

    A violation names the failing property or test function, never its file:
    forge prints ``[FAIL] invariant_x()`` and the suite id, Halmos prints
    ``check_x``. The state the counterexample is judged on needs that body, so
    look in the directories a test can live in, generated harness first.
    """
    import re

    if not name or not re.fullmatch(r"\w+", name):
        return ""
    repo = Path(repo)
    pattern = re.compile(rf"\bfunction\s+{re.escape(name)}\s*\(")
    seen = 0
    for root in _test_roots(repo):
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fn in sorted(filenames):
                if not fn.endswith(".sol"):
                    continue
                seen += 1
                if seen > _MAX_SCAN_FILES:
                    return ""
                path = Path(dirpath) / fn
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if pattern.search(text):
                    try:
                        return path.relative_to(repo).as_posix()
                    except ValueError:
                        return str(path)
    return ""


def _short(value: object, limit: int = 4000) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit]


def counterexample_state(repo: Path | str | None, row: Mapping[str, Any]) -> dict:
    """The state one counterexample is triaged on. (#3750)

    The failure itself (property, failure reason / counterexample with its
    shrunk sequence, tool, method) under ``failure``, plus the failing test or
    handler body and its contract skeleton when the source can be found. A row
    that names a ``file:line`` (SMTChecker) is judged on the function there.
    The counterexample is clipped, not the code: a forge trace can be
    megabytes of logs, and the shrunk sequence is at its head.
    """
    from audit_core.jev_state import function_state

    failure = {
        k: _short(row.get(k)) for k in (
            "property", "counterexample", "reason", "message", "tool", "method",
            "target", "engine")
        if row.get(k)
    }
    if repo is not None:
        file = str(row.get("file") or "")
        try:
            line = int(row.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        if file and line > 0:
            state = function_state(repo, file, line, context={"failure": failure})
            if "skippedReason" not in state:
                return state
        name = str(row.get("property") or "").split("(")[0].strip()
        rel = find_test_function(repo, name)
        if rel:
            state = function_state(repo, rel, name, context={"failure": failure})
            if "skippedReason" not in state:
                return state
    return {"failure": failure}


def contract_skeleton(sources: Sequence[tuple[str, str]], contract: str) -> str:
    """The skeleton of *contract* (declarations and signatures, bodies elided).

    The contract-level context a question about an invariant or a rule is
    asked with, when no single function is the subject. ``""`` when the
    contract is not among *sources*. Pure.
    """
    import re

    from audit_core.jev_state import _contract_context

    if not contract:
        return ""
    pat = re.compile(
        rf"\b(?:abstract\s+contract|contract|library)\s+{re.escape(contract)}\b[^{{;]*\{{")
    for _path, text in sources:
        m = pat.search(text)
        if m:
            return _contract_context(text, m.end())
    return ""


def ask_rows(
    states: Sequence[tuple[Any, Mapping[str, Question], str]],
    *,
    output_dir: Path | str | None,
) -> list[JevResult]:
    """:func:`jev.ask_many` over ``(state, questions, consumer)``, one request per state."""
    return jev.ask_many(states, output_dir=output_dir, phase=PHASE)


def triage_label(answer: Answer | None) -> str:
    """The class when its confidence clears the bar, else ``unknown`` (§2.4)."""
    return jev.choice_label(answer)


def apply_triage(row: dict, result: JevResult) -> None:
    """Write ``triageClass`` and its record onto a dict row, in place.

    Only ever called with a result in hand, so a keyless run never reaches it
    and the row keeps its bytes. The row's ``status`` / ``severity`` /
    ``result`` are not read or written here.
    """
    a = result.get(TRIAGE_FIELD)
    if a is None:
        return
    row[TRIAGE_FIELD] = triage_label(a)
    prior = row.get("jev")
    rec: dict = dict(prior) if isinstance(prior, dict) else {}
    rec[TRIAGE_FIELD] = a.record()
    row["jev"] = rec


def triage_dict_rows(
    rows: Sequence[dict],
    *,
    repo: Path | str | None,
    output_dir: Path | str | None,
    consumer: str,
    extra: Mapping[str, Question] | None = None,
) -> list[JevResult]:
    """Triage every dict row in place; returns the results for any *extra* answers.

    *consumer* is the artifact path the rows land in, e.g.
    ``p5_dynamic_analysis/test-results.json#violations``; each row's consumer
    is suffixed ``[i]``. Off: returns an empty list and touches nothing.
    """
    if not jev.enabled() or not rows:
        return []
    qs = triage_questions(extra)
    requests = [
        (counterexample_state(repo, r), qs, f"{consumer}[{i}]")
        for i, r in enumerate(rows)
    ]
    results = ask_rows(requests, output_dir=output_dir)
    for row, res in zip(rows, results, strict=True):
        if res:
            apply_triage(row, res)
    return results
