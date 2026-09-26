"""Typed-model (Jev) hunk class and hunk risk for fork-delta: row 1.13. (#3867)

The fork-base match (selector coverage and a normalised-source hash) is a
measurement and is not touched. What this row replaces is the judgement on
top of it: ``_classify_replace``'s heuristic class for a replacement hunk and
``score_hunk``'s fixed weights (#2682). Per contract, one request asks a
Choice over the five replacement classes and a Score for risk per hunk.

The Choice replaces the class only past ``HUNK_CLASS_TAU`` (a low-confidence
answer records ``unknown`` and the heuristic class stands). The Score is the
``reviewOrder`` key where present; the weight arithmetic stays the fallback
and the tie-break. ``run_fork_delta`` calls this only when the model is
available, so a keyless ``fork-delta.json`` is unchanged.
"""

from __future__ import annotations

from audit_core.jev import Choice, JevSession, Score
from audit_core.phases.p1_fingerprinting import jev_p1

#: The classes `_classify_replace` chooses between. `added` / `removed` are
#: structural facts of the diff, not judgements, so they are never asked.
REPLACE_CLASSES = {
    "cosmetic-string": "only string literals differ (a message or an import path)",
    "migration": "a compiler or syntax migration with no behaviour change",
    "rename": "a consistent identifier rename with no behaviour change",
    "modified-constant": "only a numeric constant changed",
    "modified-logic": "the behaviour changed",
}
RISK_LEVELS = ["cosmetic", "low", "medium", "high", "critical"]
NOISE = frozenset({"cosmetic-string", "migration", "rename"})

KIND_Q = Choice("What kind of change is this hunk between the upstream base and the fork?",
                REPLACE_CLASSES)
RISK_Q = Score("How likely is this change to introduce a security bug (value movement, "
               "authorisation, accounting, external calls)?", RISK_LEVELS)


def _signature(text: str, line: int) -> str:
    from audit_core.jev_state import function_body

    fn = function_body(text, line)
    if fn is None:
        return ""
    return fn["source"].split("{", 1)[0].strip()


def apply_jev(js: JevSession, diffed: list[tuple[str, str, list, list[dict]]]
              ) -> dict[int, tuple[int, str]]:
    """Annotate every diffed hunk dict; return ``{id(scored): (level, kind)}``.

    *diffed* is ``(path, fork text, scored hunks, their dicts)`` per contract.
    """
    items = []
    for path, text, scored, _dicts in diffed:
        qs: dict = {}
        hunks = []
        for i, sh in enumerate(scored):
            h = sh.hunk
            hunks.append({"id": f"h{i}", "lines": f"{h.start_line}-{h.end_line}",
                          "kind": h.kind, "change": h.snippet,
                          "function": _signature(text, h.start_line)})
            if h.kind in REPLACE_CLASSES:
                qs[f"h{i}.kind"] = KIND_Q
            qs[f"h{i}.risk"] = RISK_Q
        items.append(({"file": path, "hunks": hunks}, qs))
    results = js.ask_many(items, consumers=[
        jev_p1.consumer("fork-delta.json", f"forks[{path}].changedHunks")
        for path, *_ in diffed])
    out: dict[int, tuple[int, str]] = {}
    for (_path, _text, scored, dicts), res in zip(diffed, results, strict=True):
        for i, (sh, d) in enumerate(zip(scored, dicts, strict=True)):
            ann: dict = {}
            kind = sh.hunk.kind
            k = res.get(f"h{i}.kind")
            if k is not None:
                label = k.label(jev_p1.HUNK_CLASS_TAU)
                ann["kind"] = jev_p1.stamp(k, value=label, heuristicValue=sh.hunk.kind)
                if label != "unknown":
                    kind = label
                    d["kind"] = label
                    d["noise"] = label in NOISE
            r = res.get(f"h{i}.risk")
            if r is not None:
                ann["risk"] = jev_p1.stamp(r, value=RISK_LEVELS[r.level()], level=r.level(),
                                           heuristicValue=sh.score)
                out[id(sh)] = (r.level(), kind)
            if ann:
                d["jev"] = ann
    return out
