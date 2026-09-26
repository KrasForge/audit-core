"""Typed-model (Jev) answers for the control-plane scan: rows 1.6 to 1.8. (#3713)

``run_control_plane_scan`` calls :func:`apply_jev` only when the model is
available, so a keyless run's ``actors.json`` is byte-identical to one produced
before this module existed. Every answer is a ranking signal or a fill:

* 1.6 (#3831) moves a power to the actor the model names, from a CLOSED
  vocabulary of the actors already discovered (plus ``anyone`` / ``unknown``),
  which is what stops an invented holder like #3631's ``_rescuer``;
* 1.7 (#3835) fills a blank ``trustLevel``, never an intake or auditor value;
* 1.8 (#3840) ranks the missing-auth / unprotected-setter lists by the shared
  "can an unprivileged caller reach the write" Noul, and never drops a row.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.jev import Choice, JevAnswer, JevSession
from audit_core.models import Actor, Actors
from audit_core.phases.p1_fingerprinting import jev_p1

#: ``"<fn> (<file>)"``, the shape every function-attributed power is written in.
_POWER_RE = re.compile(r"^(\w+) \((.+)\)$")
_RESCUE_PREFIX = "emergency fund movement: "
#: The functions whose bodies show how a role is granted or moved. (#3835)
_GRANT_RE = re.compile(
    r"^(?:grant\w*|revoke\w*|renounce\w*|transferOwnership|acceptOwnership|"
    r"set\w*|add\w*|remove\w*|change\w*|update\w*)$", re.IGNORECASE)
_GRANT_BODIES = 4

ANYONE = "anyone"
UNKNOWN = "unknown"
TRUST_LEVELS = {
    "trusted": "fully trusted: can take or redirect protocol funds and is expected not to",
    "semi-trusted": "bounded power: can change parameters or pause within limits, or is "
                    "delayed by a timelock or vote",
    "untrusted": "any address can hold this role, or it is held by an arbitrary user",
    UNKNOWN: "the code does not show how the role is granted",
}


def _discovered(actors: list[Actor]) -> list[str]:
    """The closed actor vocabulary: every discovered actor, minus placeholders."""
    return sorted(a.name for a in actors if a.name and not a.name.startswith("_"))


def _find_function(texts: dict[str, str], name: str) -> tuple[str, str] | None:
    """``(file, declared name)`` of the first declaration of *name*, any case."""
    pat = re.compile(rf"\bfunction\s+({re.escape(name)})\s*\(", re.IGNORECASE)
    for rel in sorted(texts):
        m = pat.search(texts[rel])
        if m:
            return rel, m.group(1)
    return None


def power_sites(actors: list[Actor], texts: dict[str, str]
                ) -> list[tuple[str, str, str, str]]:
    """``(holder, power, file, function)`` for every attributable power. Pure.

    A power held by a scope-defined actor came from the auditor and is never
    re-asked. Aggregate powers with no function (pause, upgrade) are skipped;
    the rescue power is split into one site per rescue function.
    """
    sites: list[tuple[str, str, str, str]] = []
    for a in actors:
        if a.type == "scope-defined":
            continue
        for power in a.powers:
            if power.startswith(_RESCUE_PREFIX):
                names = power[len(_RESCUE_PREFIX):].rstrip("…").split(", ")
                for n in names:
                    hit = _find_function(texts, n.strip())
                    if hit:
                        sites.append((a.name, power, hit[0], hit[1]))
                continue
            m = _POWER_RE.match(power)
            if m and m.group(2) in texts:
                sites.append((a.name, power, m.group(2), m.group(1)))
    return sites


def apply_power_answers(actors: list[Actor], sites: list[tuple[str, str, str, str]],
                        answers: list[JevAnswer | None]) -> tuple[list[Actor], list[str]]:
    """Move each power to the answered actor; return the actors and unsettled powers.

    Pure over its inputs (it mutates copies of the listed actors in place and
    returns the list). A power moves only when every answer about it names the
    same discovered actor with confidence; ``anyone`` and ``unknown`` leave it
    where it is and are recorded. A placeholder actor left with no power is
    removed, since it only ever existed to hold the power. (#3831)
    """
    by_name = {a.name: a for a in actors}
    grouped: dict[tuple[str, str], list[tuple[str, JevAnswer | None]]] = {}
    for (holder, power, _rel, fn), ans in zip(sites, answers, strict=True):
        grouped.setdefault((holder, power), []).append((fn, ans))
    unsettled: list[str] = []
    for (holder, power), rows in grouped.items():
        labels = [a.label(jev_p1.ACTOR_TAU) if a is not None else UNKNOWN for _fn, a in rows]
        target = labels[0] if len(set(labels)) == 1 else UNKNOWN
        stamped = [(fn, a) for fn, a in rows if a is not None]
        if not stamped:
            continue
        if len(rows) == 1:
            ann = jev_p1.stamp(stamped[0][1], value=target, heuristicValue=holder)
        else:
            ann = {"value": target, "heuristicValue": holder,
                   "functions": {fn: jev_p1.stamp(a, value=a.label(jev_p1.ACTOR_TAU))
                                 for fn, a in stamped}}
        src = by_name[holder]
        if target in by_name and target != holder and not target.startswith("_"):
            dst = by_name[target]
            src.powers = [p for p in src.powers if p != power]
            if power not in dst.powers:
                dst.powers.append(power)
            if power in src.enforcedBy:
                dst.enforcedBy[power] = src.enforcedBy.pop(power)
            dst.jev.setdefault("powers", {})[power] = ann
        else:
            src.jev.setdefault("powers", {})[power] = ann
            if target == UNKNOWN:
                unsettled.append(power)
    kept = [a for a in actors
            if not (a.name.startswith("_") and not a.powers
                    and a.type in ("emergency-discovered",))]
    return kept, unsettled


def _power_question(options: list[str]) -> Choice:
    return Choice(
        "Which of these actors can call this function and exercise its power? Judge "
        "from the modifiers and the role or sender checks in the body, including checks "
        "inside helpers it calls. Answer only from the listed actors.",
        {**{o: None for o in options}, ANYONE: "any address, with no role",
         UNKNOWN: "the body does not show who can call it"},
    )


def _grant_bodies(texts: dict[str, str], actor: Actor) -> dict[str, str]:
    """Bodies of functions that grant, move or set the role, plus constructors
    that mention the actor. Capped at a few, never truncated."""
    from audit_core.jev_state import functions

    token = actor.name.replace("-", "").lower()
    out: dict[str, str] = {}
    for rel in sorted(texts):
        text = texts[rel]
        for fn in functions(text):
            src = text[fn["start"]:fn["end"]]
            mentions = token and token in src.replace("_", "").lower()
            if (_GRANT_RE.match(fn["name"]) and mentions) or (
                    fn["name"] == "constructor" and mentions):
                out[f"{rel}#{fn['name']}"] = src
            if len(out) >= _GRANT_BODIES:
                return out
    return out


def _trust_state(actor: Actor, texts: dict[str, str]) -> dict:
    return {
        "actor": actor.name,
        "discoveredAs": actor.type,
        "powers": list(actor.powers),
        "enforcedBy": dict(actor.enforcedBy),
        "timelocked": actor.timelocked,
        "grantingFunctions": _grant_bodies(texts, actor),
    }


TRUST_QUESTION = Choice(
    "How far must the protocol trust whoever holds this role, judged from its powers "
    "and from how the role is granted (set at deploy time, behind a timelock or vote, "
    "or open to any caller)?",
    TRUST_LEVELS,
)


def apply_jev(
    js: JevSession, repo: Path, source_files: list[Path], scan_results: list,
    result: Actors,
) -> Actors:
    """Rows 1.8, 1.6, 1.7 over a finished keyword ``Actors``. Imperative shell."""
    from audit_core import jev_questions as jq
    from audit_core.jev_state import function_state

    texts: dict[str, str] = {}
    for f in source_files:
        try:
            texts[str(f.relative_to(repo)).replace("\\", "/")] = f.read_text(
                encoding="utf-8", errors="ignore")
        except OSError:
            continue
    notes: list[str] = []

    # ── 1.8: effective access control, ranked not filtered ──────────────────
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        evm_missing_auth_functions,
    )

    listed: dict[tuple[str, str], list[str]] = {}
    for rel in sorted(texts):
        for fn in evm_missing_auth_functions(texts[rel]):
            listed.setdefault((rel, fn), []).append("missingAuthFunctions")
    for res in scan_results:
        for fn in res.unprotected_setters:
            listed.setdefault((res.path.replace("\\", "/"), fn), []).append("unprotectedSetters")
    keys = sorted(listed)
    reqs = [jq.access_request(repo, rel, fn) for rel, fn in keys]
    asks = [(st, qs) for st, qs in reqs if "skippedReason" not in st]
    it = iter(js.ask_many(asks, consumers=[
        jev_p1.consumer("actors.json", f"missingAuthFunctions[{fn}]")
        for (rel, fn), (st, _q) in zip(keys, reqs, strict=True) if "skippedReason" not in st]))
    access: dict[str, dict] = {}
    best: dict[str, float] = {}
    for (rel, fn), (st, _q) in zip(keys, reqs, strict=True):
        if "skippedReason" in st:
            continue
        res = next(it)
        reach = res.get("unprivilegedReach")
        if reach is None:
            continue
        row = jev_p1.stamp(reach, heuristicValue="unguarded", listedIn=listed[(rel, fn)],
                           reachableByAnyone=reach.holds(jev_p1.ACCESS_TAU))
        kind = res.get("guardKind")
        if kind is not None:
            row["guardKind"] = jev_p1.stamp(kind, value=kind.label())
        access[f"{rel}#{fn}"] = row
        best[fn] = max(best.get(fn, 0.0), float(reach.value))
    if access:
        result.jev["access"] = access
        # Most reachable first; a function with no answer keeps its place after
        # the answered ones. Nothing leaves the list: a probability ranks, it
        # does not decide.
        order = {fn: i for i, fn in enumerate(result.missingAuthFunctions)}
        result.missingAuthFunctions = sorted(
            result.missingAuthFunctions,
            key=lambda fn: (fn not in best, -best.get(fn, 0.0), order[fn]))

    # ── 1.6: which discovered actor holds each power ────────────────────────
    options = _discovered(result.actors)
    sites = power_sites(result.actors, texts) if options else []
    if sites:
        q = _power_question(options)
        preqs = [function_state(repo, rel, fn, context={"discoveredActors": options})
                 for _h, _p, rel, fn in sites]
        pasks = [(st, {"holder": q}) for st in preqs if "skippedReason" not in st]
        pit = iter(js.ask_many(pasks, consumers=[
            jev_p1.consumer("actors.json", f"actors[{h}].powers")
            for (h, _p, _r, _f), st in zip(sites, preqs, strict=True)
            if "skippedReason" not in st]))
        panswers = [None if "skippedReason" in st else next(pit).get("holder")
                    for st in preqs]
        result.actors, unsettled = apply_power_answers(result.actors, sites, panswers)
        if unsettled:
            shown = "; ".join(unsettled[:5]) + (" …" if len(unsettled) > 5 else "")
            notes.append(f"Jev could not attribute {len(unsettled)} power(s) to a "
                         f"discovered actor, so each stays with the modifier-table "
                         f"holder: {shown}")

    # ── 1.7: trustLevel for every actor left blank ──────────────────────────
    blank = [a for a in result.actors if not a.trustLevel and not a.name.startswith("_")]
    if blank:
        tres = js.ask_many(
            [(_trust_state(a, texts), {"trustLevel": TRUST_QUESTION}) for a in blank],
            consumers=[jev_p1.consumer("actors.json", f"actors[{a.name}].trustLevel")
                       for a in blank])
        for a, res in zip(blank, tres, strict=True):
            ans = res.get("trustLevel")
            if ans is None:
                continue
            label = ans.label(jev_p1.TRUST_TAU)
            if label != UNKNOWN:
                a.trustLevel = label
            a.jev["trustLevel"] = jev_p1.stamp(ans, value=label, heuristicValue="")

    if notes:
        result.coverageLimitation = "; ".join(
            n for n in (result.coverageLimitation, *notes) if n)
    return result
