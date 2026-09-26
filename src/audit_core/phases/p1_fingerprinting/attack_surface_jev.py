"""Typed-model (Jev) ordering for the attack-surface top five: row 1.14. (#3870)

``build_attack_surface_summary`` picks its top five by ``lines + 50 *
externalCalls``, a size proxy that ignores what a function does. With the
model available, each entrypoint of those five files gets a Score, one
request per contract, with the 1.8 access probability and the 1.10 custody
role as upstream facts. A file's Score is its riskiest entrypoint's, and it is
the order of the five; the size proxy is kept beside each entry as
``heuristicValue`` and stays the fallback order.

Ordering only: the same five files stay in the list, in the same slots of the
artefact, and no entrypoint is dropped. Called only when the model is
available, so a keyless ``attack-surface.json`` is unchanged.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.jev import JevSession, Score
from audit_core.models import AttackSurfaceEntry
from audit_core.phases.p1_fingerprinting import jev_p1

LEVELS = ["negligible", "low", "medium", "high", "critical"]
ENTRY_RISK = Score(
    "How attractive is this externally reachable function to an attacker, judged "
    "from what it does: moving value, changing who may act, trusting external input "
    "or external calls?", LEVELS)


def size_key(scan) -> int:
    """The size proxy the heuristic ranks by. Pure."""
    return int(scan.line_count + scan.external_calls * 50)


def _facts(rel: str, fns: list[str], actors: dict, value_flow: dict) -> dict:
    access = ((actors or {}).get("jev") or {}).get("access") or {}
    per_fn = ((value_flow or {}).get("jev") or {}).get("functions") or {}
    out: dict = {}
    for sig in fns:
        fn = sig.split("(")[0]
        row: dict = {}
        acc = access.get(f"{rel}#{fn}")
        if isinstance(acc, dict) and "jevProbability" in acc:
            row["unprivilegedReach"] = acc["jevProbability"]
        cust = (per_fn.get(f"{rel}#{fn}") or {}).get("custodyRole")
        if isinstance(cust, dict) and cust.get("value"):
            row["custodyRole"] = cust["value"]
        if row:
            out[fn] = row
    return out


def apply_jev(js: JevSession, repo: Path, scans: list, entries: list[AttackSurfaceEntry],
              actors: dict, value_flow: dict) -> list[AttackSurfaceEntry]:
    """Reorder the size-ranked entries by Score, in place of their slots."""
    from audit_core.jev_state import function_body

    by_path = {s.path: s for s in scans}
    slots = [i for i, e in enumerate(entries)
             if e.target in by_path and e.entryFunctions
             and e.rationale.endswith("external calls")]
    items: list[tuple[dict, dict] | None] = []
    for i in slots:
        e = entries[i]
        st = jev_p1.file_state(repo, e.target)
        if "skippedReason" in st:
            items.append(None)
            continue
        try:
            text = (repo / e.target).read_text(errors="replace")
        except OSError:
            items.append(None)
            continue
        bodies = {}
        for fn in e.entryFunctions:
            # `entryFunctions` carries signatures (`drain(address)`); the body
            # is looked up by the bare name.
            fb = function_body(text, fn.split("(")[0])
            if fb is not None:
                bodies[fn] = fb["source"]
        st["entrypoints"] = bodies
        st["facts"] = _facts(e.target, list(e.entryFunctions), actors, value_flow)
        items.append((st, dict.fromkeys(e.entryFunctions, ENTRY_RISK)))
    live = [(i, it) for i, it in zip(slots, items, strict=True) if it is not None]
    results = js.ask_many([it for _i, it in live], consumers=[
        jev_p1.consumer("attack-surface.json", f"attackSurface[{entries[i].target}]")
        for i, _it in live])
    scored: dict[int, float] = {}
    for (i, _it), res in zip(live, results, strict=True):
        e = entries[i]
        answers = dict(res.answers or {})
        if not answers:
            continue
        best_fn, best = max(answers.items(), key=lambda kv: (kv[1].level(), kv[0]))
        scored[i] = best.level() + best.normalized() / 100.0
        e.jev["priority"] = jev_p1.stamp(
            best, value=LEVELS[best.level()], level=best.level(), entrypoint=best_fn,
            heuristicValue=size_key(by_path[e.target]),
            entrypoints={fn: jev_p1.stamp(a, value=LEVELS[a.level()])
                         for fn, a in answers.items()})
    if not scored:
        return entries
    ranked = sorted(slots, key=lambda i: (i not in scored, -scored.get(i, 0.0), slots.index(i)))
    reordered = [entries[i] for i in ranked]
    out = list(entries)
    for slot, e in zip(slots, reordered, strict=True):
        out[slot] = e
    return out
