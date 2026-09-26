"""The typed-model (Jev) passes of the Phase-4 lane briefing. (#3910, #3912, #3914)

``lane_briefing`` decides three things with tables and hint words:

* **which structural facts exist** (4.15). ``_receiver_is_caller_chosen`` read
  a parameter NAMED like a receiver as caller-chosen whether or not it was, and
  accounted for 13 of 20 false facts on one run (#3755);
* **which lane a fact or lead goes to** (4.16). ``ROUTES``, ``_CONSEQUENCE_LANE``
  and the ``_*_LANE`` substring tables: first substring wins, default
  ``business-logic``, so the reentrancy, spec-conformance and AA lanes were
  unreachable from most feeds (#3413);
* **what a lane reads first, and what reaches it at all** (4.17). A known
  exploit enters only at upstream confidence ``high``; inside a lane the order
  is the order of the feeds.

Each gets a typed question here. The briefing itself stays a pure function:
:func:`lane_briefing.build_briefing` takes the answers as plain inputs
(``lane_routing``, ``lead_order``, ``exploit_gate``, ``fact_jev``), and
:func:`run_model_passes` is the shell that asks. With ``TYPESAFE_API_KEY``
unset nothing here runs and the briefing is byte-identical.
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import Noul, Score
from audit_core.phases.p4_manual_review.jev_support import askable, output_root, stamp, tri_state

# ── thresholds (all provisional until measured on bugbench, §2.7) ───────────

#: P(fact) at or above which the model emits a structural fact. Precision and
#: recall are to be measured on bugbench at 0.3 / 0.5 / 0.7 before this is
#: fixed (docs/jev-integration.md §2.7). (#3910)
FACT_THRESHOLD = 0.5

#: P(lane) at or above which a lane Noul routes a locus to that lane, and the
#: confidence the primary-lane Choice must clear. The same provisional values
#: the p2 producer of this shared answer (2.16) reads it at. (#3912)
LANE_THRESHOLD = 0.5
PRIMARY_LANE_CONFIDENCE = jev.DEFAULT_CHOICE_CONFIDENCE

#: P(worth the lane's pass) that decides a known-exploit match into the lane
#: (and ``1 - x`` out of it); between them the upstream confidence gate stands.
#: Provisional (§2.7). (#3914)
GATE_THRESHOLD = 0.7

#: The per-lead read-order Score, lowest rung first.
READ_ORDER_LEVELS: tuple[str, ...] = (
    "background: read if time allows",
    "normal: read in turn",
    "early: likely to yield a finding in this lane",
    "first: the lane should start here",
)

#: Feeds whose lane comes from a substring table, i.e. the leads 4.16 reroutes.
#: Every other feed names its lane from what it is (the read-only-reentrancy
#: map belongs to reentrancy, a reconstructed policy to spec-conformance), so
#: there is no guess for the model to replace.
TABLE_ROUTED_KINDS = frozenset({
    "surface-sweep", "async-boundary", "known-exploit", "taint-flow",
    "prior-audit-fix", "missing-mechanism",
})

#: Structural fact kinds whose ``line`` is the line of the function they are
#: about (the others point at a state declaration, where no function state
#: exists to route by).
FUNCTION_LINE_KINDS = frozenset({
    "unbounded-iteration", "asset-id-pair", "attacker-controlled-call",
    "allowance-around-call", "multi-path-payout", "aa-validation",
    "aa-module-install", "aa-delegated-eoa", "ledger-write",
})

#: Function-body characters one read-order request carries in all. A lane's
#: leads are one request; past this, a lead goes without its body rather than
#: pushing the whole lane over the state cap.
_ORDER_BODY_BUDGET = 60_000

_BRIEFING = "p4_manual_review/lane-briefing.json"


# ── 4.15: one Noul per (function, fact) ─────────────────────────────────────

_FACT_QUESTIONS: dict[str, str] = {
    "caller-growable-collection": (
        "Can an arbitrary caller grow the collection in '{subject}' through this "
        "function, with no bound or cost that stops it?"),
    "unbounded-iteration": (
        "Does this function iterate a collection whose length an arbitrary "
        "caller can grow ({subject})?"),
    "asset-id-pair": (
        "Does this function pay out while more than one distinct asset "
        "identifier is in scope, so that paying in the wrong one is possible "
        "({detail})?"),
    "attacker-controlled-call": (
        "Does this function let its caller choose the address called in "
        "'{subject}': is the call target a parameter, or derived from one, "
        "rather than a constant, an immutable or an admin-set address?"),
    "allowance-around-call": (
        "Does this function grant a token allowance and then make an external "
        "call, so that the allowance can outlive a failed or partial path?"),
    "multi-path-payout": (
        "Can this function move value on more than one path through its "
        "try/catch, so the payout count differs between the success and "
        "failure branches?"),
    "aa-validation": (
        "Does this function sit on the ERC-4337 validation / execution split, "
        "deciding who pays for a user operation?"),
    "aa-module-install": (
        "Does this function change a smart account's module wiring (install, "
        "uninstall or replace a validator, executor, hook or fallback)?"),
    "aa-delegated-eoa": (
        "Does this function touch an EIP-7702 delegation of an externally "
        "owned account?"),
    "ledger-write": (
        "Can an external caller mutate the ledger in '{subject}' through this "
        "function?"),
}


def fact_question(cand: Any) -> Noul:
    fields = dict(cand.fields)
    text = _FACT_QUESTIONS.get(
        cand.kind, "Is this true of this function: {detail}?")
    return Noul(text.format(subject=fields.get("subject", ""),
                            detail=fields.get("detail", "")))


def fact_requests(repo: Path | str, cands: list) -> list[tuple[dict, dict, dict[str, int], str]]:
    """``(state, questions, name → candidate index, consumer)`` per function.

    All fact kinds about one function go in one request. A declaration-level
    candidate (no function) is not asked, and its hint-word verdict stands.
    """
    from audit_core.jev_state import function_state

    groups: dict[tuple[str, str, int], list[int]] = {}
    for i, c in enumerate(cands):
        if c.function and c.functionLine:
            groups.setdefault((str(dict(c.fields).get("file") or ""), c.function,
                               c.functionLine), []).append(i)
    out = []
    for (file, fn, line), idxs in groups.items():
        state = function_state(repo, file, line)
        if not askable(state):
            continue
        qs, names = {}, {}
        for j, i in enumerate(idxs):
            qs[f"f{j}"] = fact_question(cands[i])
            names[f"f{j}"] = i
        out.append((state, qs, names, f"{_BRIEFING}#structuralFacts[{file}:{fn}]"))
    return out


def select_facts(cands: list, answers: dict[int, Any]) -> tuple[list, dict, list[dict]]:
    """``(facts, provenance by fact id, dropped)`` from candidates and answers. Pure.

    A candidate the model answered is emitted iff ``P ≥ FACT_THRESHOLD``; one it
    did not answer keeps its hint-word verdict. A fact the hint words emit keeps
    the id it would have had without the model (``SF-nnn``), so an id never
    changes meaning between a keyed and an unkeyed run; one only the model
    emits gets ``SF-Jnnn``. Every answered candidate carries its hint verdict as
    ``heuristicValue``; the ones the model dropped are returned, not lost.
    """
    from audit_core.phases.p4_manual_review.lane_briefing import _cap_by_kind

    facts, prov, dropped = [], {}, []
    n = m = 0
    for i, c in enumerate(cands):
        fid = ""
        if c.heuristic:
            n += 1
            fid = f"SF-{n:03d}"
        ans = answers.get(i)
        keep = c.heuristic if ans is None else ans.holds(FACT_THRESHOLD)
        if not fid:
            if not keep:
                if ans is not None:
                    dropped.append({**asdict(c.fact("")), "jev": {"emitted": stamp(
                        ans, False, value=False, applied=True)}})
                continue
            m += 1
            fid = f"SF-J{m:03d}"
        fact = c.fact(fid)
        rec = stamp(ans, c.heuristic, value=keep, applied=True) if ans is not None else None
        if rec is not None:
            prov[fid] = {"emitted": rec}
        if keep:
            facts.append(fact)
        else:
            dropped.append({**asdict(fact), "jev": {"emitted": rec}})
    return _cap_by_kind(facts), prov, dropped


# ── 4.16: route a locus by the shared 2.16 lane answer ──────────────────────


def shared_lane_facts() -> Any:
    """The p2 builder of the facts the shared lane state carries, or ``None``.

    ``jev_questions.review_lane_request`` puts the p1/p2 facts INTO the state, so
    this consumer shares p2's decision (2.16) only when it passes the identical
    facts. p2 owns that builder (``review_allocation.lane_facts``, #3802); a
    locally assembled copy would fork one decision into two that can disagree,
    so without it the table routing stands and the skip is recorded.
    """
    try:
        from audit_core.phases.p2_threat_modeling.review_allocation import (  # type: ignore[attr-defined]
            lane_facts,
        )
    except ImportError:
        return None
    return lane_facts


SKIP_NO_LANE_FACTS = (
    "Jev lane routing (4.16) did not run. The shared 2.16 lane-facts builder "
    "(review_allocation.lane_facts) is not available, and a locally built fact "
    "set would fork the shared decision. The table routing stands."
)


def routing_from_answers(answers: dict | None) -> dict | None:
    """``{"lanes": [...], "provenance": {...}}`` from a 2.16 answer, or ``None``. Pure.

    The primary Choice leads when it clears its confidence; the lanes whose
    Noul clears :data:`LANE_THRESHOLD` follow, most probable first. ``None``
    when nothing clears either bar: the table's answer then stands rather than
    an empty routing.
    """
    from audit_core.jev_questions import REVIEW_LANES

    if not answers:
        return None
    lanes: list[str] = []
    prov: dict = {}
    primary = answers.get("primaryLane")
    if primary is not None:
        label = primary.label(PRIMARY_LANE_CONFIDENCE)
        if label in REVIEW_LANES:
            lanes.append(label)
            prov = stamp(primary)
    nouls = sorted(
        ((lane, answers[lane]) for lane in REVIEW_LANES if lane in answers),
        key=lambda kv: -float(kv[1].value))
    for lane, a in nouls:
        if a.holds(LANE_THRESHOLD) and lane not in lanes:
            lanes.append(lane)
            if not prov:
                prov = stamp(a)
    if not lanes:
        return None
    return {"lanes": lanes, "provenance": prov}


def _locus_key(file: str, line: int) -> str:
    return f"{file}:{int(line)}"


def lead_locus(lead: dict) -> str:
    ev = (lead.get("evidence") or [{}])[0] or {}
    file, line = str(ev.get("file") or ""), int(ev.get("line") or 0)
    return _locus_key(file, line) if file and line > 0 else ""


def reroute_leads(wired: list[dict], routing: dict[str, dict]) -> list[dict]:
    """Route each table-routed lead to the lane the model chose for its locus. Pure.

    A single-lane lead moves to the first model lane. A fan-out lead (one
    surface-sweep entrypoint briefed to every lane owning one of its sinks) is
    re-fanned over the model's lanes. The table's lane(s) stay beside it as
    ``heuristicValue``; a lead with no answered locus is untouched.
    """
    out: list[dict] = []
    groups: dict[tuple[str, str], list[dict]] = {}
    order: list[tuple[str, str] | int] = []
    for i, lead in enumerate(wired):
        key = lead_locus(lead)
        if lead.get("factKind") not in TABLE_ROUTED_KINDS or key not in routing:
            order.append(i)
            continue
        gk = (str(lead.get("factKind")), str(lead.get("leadId")))
        if gk not in groups:
            order.append(gk)
        groups.setdefault(gk, []).append(lead)
    for o in order:
        if isinstance(o, int):
            out.append(wired[o])
            continue
        group = groups[o]
        route = routing[lead_locus(group[0])]
        table = [str(g.get("lane") or "") for g in group]
        lanes = route["lanes"] if len(group) > 1 else route["lanes"][:1]
        for lane in lanes:
            lead = {k: v for k, v in group[0].items() if k != "lane"}
            lead["lane"] = lane
            lead["jev"] = {**dict(group[0].get("jev") or {}), "lane": {
                **route["provenance"], "value": lane, "applied": True,
                "heuristicValue": table if len(group) > 1 else table[0]}}
            out.append(lead)
    return out


def routed_fact_leads(facts: list, routing: dict[str, dict], routes: tuple) -> list[dict]:
    """A lead in the model's primary lane for a fact the tables never send there. Pure.

    ``ROUTES`` keeps briefing every lane it names, with the lane-specific
    question it was written with; this adds the lane the model chose when the
    table has no row for it, which is how a fact reaches the reentrancy,
    spec-conformance or AA lane that #3413 found unreachable.
    """
    table: dict[str, list[str]] = {}
    for r in routes:
        table.setdefault(r.kind, []).append(r.lane)
    out: list[dict] = []
    for f in facts:
        if f.kind not in FUNCTION_LINE_KINDS:
            continue
        route = routing.get(_locus_key(f.file, f.line))
        if not route:
            continue
        lane = route["lanes"][0]
        if lane in table.get(f.kind, []):
            continue
        out.append({
            "lane": lane,
            "leadId": f"L-{lane}-jev-{f.id}",
            "question": (
                f"The lane-routing model placed this function in the {lane} lane. "
                f"Read {f.subject} through this lane's lens: {f.detail}."),
            "why": (
                f"a structural fact ({f.kind}) whose table routing never reaches "
                f"this lane, routed here by the shared lane-routing answer for its "
                f"function. A ranking signal, not a verdict"),
            "factKind": f.kind,
            "factIds": [f.id],
            "evidence": [{"file": f.file, "line": f.line, "subject": f.subject,
                          "detail": f.detail, "fragment": f.fragment}],
            "jev": {"lane": {**route["provenance"], "value": lane, "applied": True,
                             "heuristicValue": table.get(f.kind, [])}},
        })
    return out


def lane_loci(briefing: dict, facts: list) -> list[tuple[str, int]]:
    """The ``(file, line)`` loci a routing answer could change. Pure."""
    seen: dict[str, tuple[str, int]] = {}
    for entry in briefing.get("laneBriefings") or []:
        for lead in entry.get("leads") or []:
            key = lead_locus(lead)
            if key and lead.get("factKind") in TABLE_ROUTED_KINDS:
                ev = lead["evidence"][0]
                seen.setdefault(key, (str(ev["file"]), int(ev["line"])))
    for f in facts:
        if f.kind in FUNCTION_LINE_KINDS and f.file and f.line:
            seen.setdefault(_locus_key(f.file, f.line), (f.file, f.line))
    return list(seen.values())


# ── 4.17: read order and gate inside a lane ────────────────────────────────


def exploit_lane(m: dict) -> str:
    from audit_core.phases.p4_manual_review.lane_briefing import _EXPLOIT_LANE, _lane_for

    return _lane_for(f"{m.get('bugClass', '')} {m.get('pattern', '')}", _EXPLOIT_LANE,
                     "business-logic")


def match_key(m: dict, i: int) -> str:
    return str(m.get("matchId") or f"#{i}")


def order_requests(repo: Path | str, briefing: dict, known_exploits: dict | None
                   ) -> list[tuple[dict, dict, dict, dict]]:
    """``(state, questions, consumers, names)`` per lane: every lead and gate in one."""
    from audit_core.jev_state import function_state
    from audit_core.phases.p4_manual_review.lane_briefing import _as_rows

    matches = list(enumerate(_as_rows(known_exploits, "matches")))
    out = []
    for entry in briefing.get("laneBriefings") or []:
        lane = str(entry.get("lane") or "")
        leads = [x for x in entry.get("leads") or [] if isinstance(x, dict)]
        cands = [(i, m) for i, m in matches if exploit_lane(m) == lane]
        if not leads and not cands:
            continue
        bodies: dict[str, str] = {}
        budget = _ORDER_BODY_BUDGET
        lead_rows = []
        qs: dict[str, Any] = {}
        cons: dict[str, str] = {}
        names: dict[str, tuple[str, str]] = {}
        where = f"{_BRIEFING}#laneBriefings[{lane}]"
        for k, lead in enumerate(leads):
            key = lead_locus(lead)
            if key and key not in bodies:
                ev = lead["evidence"][0]
                st = function_state(repo, ev["file"], int(ev["line"]))
                body = str(st.get("function") or "") if askable(st) else ""
                if body and len(body) <= budget:
                    bodies[key] = body
                    budget -= len(body)
            lead_rows.append({
                "id": f"L{k}", "leadId": lead.get("leadId"), "factKind": lead.get("factKind"),
                "question": lead.get("question"), "why": lead.get("why"),
                "evidence": (lead.get("evidence") or [])[:3],
                "function": bodies.get(key, "") if key else "",
            })
            qs[f"L{k}.readFirst"] = Score(
                f"How much should the {lane} lane read lead L{k} first, given its "
                f"evidence and the code it points at?", READ_ORDER_LEVELS)
            qs[f"L{k}.worthPass"] = Noul(
                f"Is lead L{k} worth the {lane} lane's review pass: does its evidence "
                f"point at code where a {lane} bug can plausibly live?")
            cons[f"L{k}.readFirst"] = f"{where}.leads[{lead.get('leadId')}].readOrder"
            cons[f"L{k}.worthPass"] = f"{where}.leads[{lead.get('leadId')}].gate"
            names[f"L{k}"] = ("lead", str(lead.get("leadId")))
        exploit_rows = []
        for j, (i, m) in enumerate(cands):
            exploit_rows.append({
                "id": f"X{j}", "exploit": m.get("exploitName"), "bugClass": m.get("bugClass"),
                "precondition": m.get("pattern"), "upstreamConfidence": m.get("confidence"),
                "matchedDetail": m.get("matchedDetail"),
            })
            qs[f"X{j}.worthPass"] = Noul(
                f"Is prior exploit X{j} worth the {lane} lane's pass: is its "
                f"precondition plausibly present in this target?")
            cons[f"X{j}.worthPass"] = f"{where}.knownExploitGate[{match_key(m, i)}]"
            names[f"X{j}"] = ("exploit", match_key(m, i))
        state = {"lane": lane, "leads": lead_rows, "priorExploits": exploit_rows}
        out.append((state, qs, cons, names))
    return out


def fold_order(results: list, reqs: list) -> tuple[dict, dict, list[str]]:
    """``(lead_order, exploit_gate, skips)`` from the per-lane answers. Pure."""
    lead_order: dict[str, dict] = {}
    gate: dict[str, dict] = {}
    skips: list[str] = []
    for (state, _qs, _cons, names), res in zip(reqs, results, strict=True):
        if res.answers is None:
            skips.append(res.skippedReason)
            continue
        lane = state["lane"]
        for short, (what, key) in names.items():
            if what == "lead":
                score = res.answers.get(f"{short}.readFirst")
                worth = res.answers.get(f"{short}.worthPass")
                if score is None and worth is None:
                    continue
                lead_order[f"{lane}|{key}"] = {
                    "level": score.level() if score is not None else None,
                    "worth": float(worth.value) if worth is not None else None,
                    "readOrder": stamp(score) if score is not None else None,
                    "gate": stamp(worth) if worth is not None else None,
                }
            else:
                ans = res.answers.get(f"{short}.worthPass")
                if ans is not None:
                    gate[key] = {"decided": tri_state(ans, GATE_THRESHOLD),
                                 "provenance": stamp(ans)}
    return lead_order, gate, skips


def order_lane(leads: list[dict], lane: str, lead_order: dict) -> list[dict]:
    """Sort one lane's leads by the read-order Score. Pure.

    Scored leads first, most-read-first, ties broken by the gate probability and
    then the feed order; a lead the model did not score keeps its feed position
    after them. The feed position is kept as ``heuristicValue``. Ordering only:
    no lead is added or removed, and the per-feed cap is untouched.
    """
    if not lead_order:
        return leads
    keyed = []
    for pos, lead in enumerate(leads):
        rec = lead_order.get(f"{lane}|{lead.get('leadId')}")
        if rec is not None:
            j = dict(lead.get("jev") or {})
            if rec["readOrder"] is not None:
                j["readOrder"] = {**rec["readOrder"], "value": rec["level"],
                                  "applied": True, "heuristicValue": pos}
            if rec["gate"] is not None:
                j["gate"] = {**rec["gate"], "value": rec["worth"], "applied": False}
            lead["jev"] = j
        level = rec["level"] if rec and rec["level"] is not None else -1
        worth = rec["worth"] if rec and rec["worth"] is not None else 0.0
        keyed.append(((0 if rec else 1, -level, -worth, pos), lead))
    keyed.sort(key=lambda kv: kv[0])
    return [lead for _, lead in keyed]


# ── the shell ───────────────────────────────────────────────────────────────


def run_model_passes(repo: Path, sources: list[tuple[str, str]], output_dir: Path,
                     build: Any, *, fingerprint: dict | None,
                     policies: dict | None, known_exploits: dict | None) -> dict:
    """Ask 4.15, 4.16 and 4.17 in turn and return the final briefing.

    *build* is ``build_briefing`` with every upstream artifact already bound,
    taking ``(facts, **jev_inputs)``. It is pure and cheap, so the shell calls it
    to find what to ask (the loci a routing answer could move, the leads a lane
    holds) and once more with every answer.
    """
    from audit_core.jev_questions import review_lane_request
    from audit_core.jev_state import function_state
    from audit_core.phases.p4_manual_review.lane_briefing import fact_candidates

    skips: list[str] = []
    root = output_root(output_dir)
    with jev.session(root, phase="p4") as js:
        # 4.15: facts.
        cands = fact_candidates(sources)
        freqs = fact_requests(repo, cands)
        fres = js.ask_many([(s, q) for s, q, _n, _c in freqs],
                           consumers=[c for *_x, c in freqs])
        answers: dict[int, Any] = {}
        for (_s, _q, names, _c), res in zip(freqs, fres, strict=True):
            if res.answers is None:
                skips.append(res.skippedReason)
                continue
            for short, idx in names.items():
                if short in res.answers:
                    answers[idx] = res.answers[short]
        facts, fact_jev, dropped = select_facts(cands, answers)

        # 4.16: route by the shared 2.16 answer at every locus a table routed.
        routing: dict[str, dict] = {}
        builder = shared_lane_facts()
        if builder is None:
            skips.append(SKIP_NO_LANE_FACTS)
        else:
            first = build(facts)
            items, keys, dedup = [], [], {}
            for file, line in lane_loci(first, facts):
                base = function_state(repo, file, line)
                if not askable(base):
                    continue
                fkey = f"{file}:{base.get('line')}"
                if fkey in dedup:
                    dedup[fkey].append(_locus_key(file, line))
                    continue
                lf = builder(str(base.get("name") or ""), fingerprint=fingerprint,
                             expected_policies=policies)
                state, qs = review_lane_request(repo, file, line, lf)
                if not askable(state):
                    continue
                dedup[fkey] = [_locus_key(file, line)]
                items.append((state, qs))
                keys.append(fkey)
            lres = js.ask_many(items, consumers=[
                f"{_BRIEFING}#laneBriefings[*].leads[{k}].lane" for k in keys])
            for fkey, res in zip(keys, lres, strict=True):
                if res.answers is None:
                    skips.append(res.skippedReason)
                    continue
                route = routing_from_answers(res.answers)
                if route:
                    for lk in dedup[fkey]:
                        routing[lk] = route

        # 4.17: the read order and the gate, one request per lane.
        second = build(facts, lane_routing=routing or None)
        oreqs = order_requests(repo, second, known_exploits)
        ores = js.ask_many([(s, q) for s, q, _c, _n in oreqs],
                           consumers=[c for _s, _q, c, _n in oreqs])
        lead_order, gate, oskips = fold_order(ores, oreqs)
        skips += oskips

    result = build(facts, lane_routing=routing or None, lead_order=lead_order or None,
                   exploit_gate=gate or None, fact_jev=fact_jev or None)
    if dropped:
        result["jevDroppedFacts"] = dropped
    uniq = sorted({s for s in skips if s})
    if uniq:
        result["jevSkippedReasons"] = uniq
    return result


__all__ = [
    "FACT_THRESHOLD", "GATE_THRESHOLD", "LANE_THRESHOLD", "PRIMARY_LANE_CONFIDENCE",
    "READ_ORDER_LEVELS", "fact_requests", "fold_order", "order_lane", "reroute_leads",
    "routed_fact_leads", "routing_from_answers", "run_model_passes", "select_facts",
]
