"""Typed-model (Jev) review of a keyword-marked intentional sink: row 1.15. (#3875)

A policy clause with a sink word ("burn", "donation", "protocol-owned") marks
a value node an intentional, non-recoverable sink, and that SUPPRESSES the
stuck-value finding for it (#1979). A wrong "intentional" hides a real
permanent fund lock, so the model is asked only about the nodes the keyword
pass would suppress, and suppression survives only above the deliberately
high ``INTENTIONAL_SINK_TAU``. Everything below stays a candidate stuck-value
finding. The model can therefore release a suppression, never create one.

``run_value_flow_completeness`` calls this only when the model is available,
so a keyless artefact is unchanged.
"""

from __future__ import annotations

import re

from audit_core.jev import JevSession, Noul
from audit_core.phases.p1_fingerprinting import jev_p1

INTENTIONAL = Noul(
    "Is this value sink intended to be non-recoverable, so that value reaching it "
    "is meant never to leave (a burn, a permanent donation, protocol-owned value)? "
    "A sink the policy or the code expects someone to withdraw, sweep or claim later "
    "is NOT intentional.",
    true="The value is meant to stay locked for good.",
    false="The value is meant to be recoverable, or the code does not show it is not.",
)
_RESCUE_RE = re.compile(
    r"\bfunction\s+(\w*(?:rescue|sweep|recover|withdraw|emergency|skim|claim)\w*)\s*"
    r"\([^)]*\)[^{;]*", re.IGNORECASE)
_BODIES = 2


def sink_statements(expected_policies: dict | None, clause_split: re.Pattern,
                    sink_words: tuple[str, ...], known_nodes: set[str]) -> dict[str, list[str]]:
    """Node (lower-cased) → the policy statements whose sink clause names it. Pure.

    The same clause binding ``_intentional_sink_nodes`` applies (#2960), kept
    with the statement so the model sees the words that did the suppressing.
    """
    out: dict[str, list[str]] = {}
    for p in (expected_policies or {}).get("policies") or []:
        if not isinstance(p, dict):
            continue
        raw = str(p.get("statement", "") or "")
        stmt = raw.lower()
        for clause in clause_split.split(stmt):
            if not any(w in clause for w in sink_words):
                continue
            for tok in re.findall(r"[A-Za-z_]\w{3,}", clause):
                name = tok.lower()
                if name in known_nodes and raw not in out.setdefault(name, []):
                    out[name].append(raw)
    return out


def review_suppression(js: JevSession, candidates: list[tuple[str, str, list[str]]],
                       suppress: set[str], statements: dict[str, list[str]],
                       contract_at) -> tuple[set[str], dict[str, dict]]:
    """Keep a keyword suppression only where the model is sure. Imperative shell.

    Returns the surviving suppression set and, per node, the annotation that
    records the decision beside the keyword answer.
    """
    from audit_core.jev_state import functions

    names = sorted(suppress)
    states: list[dict | None] = []
    for name in names:
        decl = next(((path, text) for path, text, nodes in candidates
                     if name in {n.lower() for n in nodes}), None)
        if decl is None:
            states.append(None)
            continue
        path, text = decl
        bodies: dict[str, str] = {}
        for fn in functions(text):
            src = text[fn["start"]:fn["end"]]
            if re.search(rf"\b{re.escape(name)}\b", src, re.IGNORECASE):
                bodies[fn["name"]] = src
            if len(bodies) >= _BODIES:
                break
        pos = text.lower().find(name)
        states.append({
            "node": name,
            "file": path,
            "contract": contract_at(text, max(pos, 0)),
            "policyStatements": statements.get(name, []),
            "functionsTouchingIt": bodies,
            "rescueSignatures": [" ".join(m.group(0).split())
                                 for m in _RESCUE_RE.finditer(text)][:10],
        })
    live = [(n, st) for n, st in zip(names, states, strict=True) if st is not None]
    results = js.ask_many([(st, {"intentional": INTENTIONAL}) for _n, st in live],
                          consumers=[jev_p1.consumer("value-flow-completeness.json",
                                                     f"suppressed[{n}]") for n, _st in live])
    keep = set(suppress)
    ann: dict[str, dict] = {}
    for (name, _st), res in zip(live, results, strict=True):
        a = res.get("intentional")
        if a is None:
            continue  # not answered: the keyword decision stands, unreviewed
        sure = float(a.value) >= jev_p1.INTENTIONAL_SINK_TAU
        if not sure:
            keep.discard(name)
        ann[name] = jev_p1.stamp(a, value=sure, heuristicValue=True)
    return keep, ann
