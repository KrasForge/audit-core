"""Phase 4.17 — the derived briefing every review lane receives. (#3298)

On the Connext NXTP run the Phase-4 lanes found every Critical and every High;
the automated surface — 96 analyzer/detector runs, 393 findings — found none of
them. So the lanes are the engine. What actually made them work was **structural
leads pasted into each prompt by hand**, seven times:

* accounting lane — *"this contract juggles two asset ids and two sides; for
  EVERY transfer check the asset id matches the side being settled"* → found the
  wrong-asset drain (``cancel()`` pays the relayer fee in ``receivingAssetId`` on
  the sending chain).
* reentrancy lane — *"trace the ``addFunds``/``execute`` try/catch blocks
  statement by statement; what is the state of the allowance along each path?"* →
  found the 2–3× double payout.

Lanes given only the generic "hunt for X" prompt found materially less. The
leverage is not in the lane prompt — it is in **what the pipeline hands the
lane**, and it handed it nothing usable: ``value-flow.json``'s custody field is a
display string, ``expected-policies.json`` is NatSpec prose, so the protocol
model was retyped by hand into all seven prompts.

This producer derives that briefing. Two halves:

1. **Protocol model** — assembled from artifacts that already exist (fingerprint,
   actors, value-flow custody, expected-policies, recon).
2. **Structural facts** — read out of the source: value ledgers, caller-growable
   collections, asset-id pairs reaching one transfer helper, attacker-controlled
   external-call targets, allowance grants around external calls, try/catch
   blocks that move value on more than one path.

Leads are **routed from the facts**, never templated. A lead exists only because
a fact fired, and carries that fact's ``file:line`` and source fragment — so the
briefing can never name state the target does not have, which is the failure mode
that made ``cross-instance-invariants`` prose worthless. A target with no
caller-growable collection gets no unbounded-growth lead; it does not get a
hedged one.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.runner import log

PHASE = "4.17"

_MAX_FACTS_PER_KIND = 40
_FRAGMENT_CHARS = 160


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── structural facts ────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class StructuralFact:
    """One thing that is *true of this target's source*, with its evidence.

    Value objects: constructed by the extractors and only read afterwards. The
    ``fragment`` is the actual source line, so a lead can never be prose about
    state the target lacks — the evidence is the code.
    """

    id: str = ""
    kind: str = ""
    file: str = ""
    line: int = 0
    subject: str = ""
    detail: str = ""
    fragment: str = ""


_FUNC_DECL = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)\{")
# `mapping(address => uint256) ... balances;` — a per-account value ledger.
_LEDGER_MAPPING = re.compile(
    r"\bmapping\s*\(\s*address\s*=>\s*(?:mapping\s*\(\s*address\s*=>\s*)?"
    r"uint\d*\s*\)\s*\)?\s*(?:public|internal|private)?\s*(\w+)\s*;",
)
# `mapping(K => T[]) ... name;` / `T[] public name;` — a collection a caller can
# grow. Growth is only interesting when an external path pushes onto it.
_COLLECTION_DECL = re.compile(
    r"\bmapping\s*\([^)]*=>\s*[\w.]+\[\]\s*\)\s*(?:public|internal|private)?\s*(\w+)\s*;"
    r"|\b([\w.]+)\[\]\s+(?:public|internal|private)\s+(\w+)\s*;",
)
_PUSH = re.compile(r"\b(\w+)\s*(?:\[[^\]]*\]\s*)*\.push\s*\(")
# The *collection* name in a `for (…; i < name[k].length; …)` bound. Capturing
# the last identifier before `.length` picks up the mapping KEY (`user`), not the
# collection, so the fact never joined back to a declared collection and the
# unbounded-iteration lead never fired.
_LENGTH_LOOP = re.compile(
    r"\bfor\s*\([^;]*;[^;]*?\b(\w+)\s*(?:\[[^\]]*\]\s*)*\.length[^;]*;"
)
# Any identifier that names an asset/token *choice* carried in state or calldata.
_ASSET_ID = re.compile(r"\b(\w*(?:[Aa]ssetId|[Tt]okenAddress|[Tt]okenId|Asset|Token))\b")
_TRANSFER_CALL = re.compile(
    r"\b((?:\w+\s*\.\s*)?_?\w*(?:[Tt]ransfer|[Pp]ayout|[Dd]isburse|[Rr]efund)\w*)\s*\("
)
# A call that hands control to another contract. Three forms, all of which give
# attacker code the CPU when the callee address is caller-chosen:
#   `target.call{...}(…)` / `.delegatecall(…)` / `.staticcall(…)`  — low-level
#   `IFulfillHelper(callTo).addFunds(…)`                            — interface cast
# The cast form is the one that matters most in practice (it is the Connext
# `fulfill()` shape) and a low-level-only pattern misses it entirely.
_EXTERNAL_CALL = re.compile(
    r"\b(\w+)\s*\.\s*call\s*[{(]"
    r"|\b(\w+)\s*\.\s*(?:delegatecall|staticcall)\s*\("
    r"|\b[A-Z]\w*\s*\(\s*(\w+)\s*\)\s*\.\s*\w+\s*\("
)
# Any call whose name says "approve" — the grant is just as real when it is
# wrapped (`LibAsset.approveERC20`, `_grantApproval`) as when it is a bare
# `token.approve`, and the wrapped form is the common one in the codebases where
# this bug lives.
_APPROVE = re.compile(r"\b\w*[Aa]pprove\w*\s*\(|\bincreaseAllowance\s*\(")
_TRY = re.compile(r"\btry\b")
_EMIT = re.compile(r"\bemit\s+$")

#: Parameter/state names that mean "the caller chose this address", i.e. an
#: external-call target the attacker controls.
_ATTACKER_TARGET_HINTS = (
    "callto", "target", "to", "receiver", "recipient", "spender", "router",
    "callee", "executor", "adapter", "handler", "destination", "dest",
)


def _fragment(line: str) -> str:
    return line.strip()[:_FRAGMENT_CHARS]


def _blank_comments(text: str) -> str:
    """Blank comments while preserving offsets, so line numbers stay true."""
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    return re.sub(r"//[^\n]*", _blank, re.sub(r"/\*.*?\*/", _blank, text, flags=re.S))


def _brace_block(text: str, start: int) -> tuple[str, int]:
    """Body between braces starting at ``start`` (the ``{``), plus its end index."""
    depth = 0
    i = start
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1: i], i
        i += 1
    return text[start + 1:], len(text)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def extract_structural_facts(
    sources: list[tuple[str, str]],
) -> list[StructuralFact]:
    """Read the facts the lane leads are routed from. Pure.

    ``sources`` is ``(repo-relative path, text)``. Every fact carries the file,
    line and source fragment that produced it — the briefing is evidence, not
    description.
    """
    facts: list[StructuralFact] = []
    counter = 0

    def add(**kw: object) -> None:
        nonlocal counter
        counter += 1
        facts.append(StructuralFact(id=f"SF-{counter:03d}", **kw))  # type: ignore[arg-type]

    for rel, raw in sources:
        text = _blank_comments(raw)

        # ── declarations ------------------------------------------------
        ledgers: set[str] = set()
        for m in _LEDGER_MAPPING.finditer(text):
            ledgers.add(m.group(1))
            add(
                kind="value-ledger", file=rel, line=_line_of(text, m.start()),
                subject=m.group(1),
                detail="per-account value ledger: every credit and debit must "
                       "balance against what actually moved",
                fragment=_fragment(m.group(0)),
            )

        collections: dict[str, int] = {}
        for m in _COLLECTION_DECL.finditer(text):
            name = m.group(1) or m.group(3) or ""
            if name:
                collections[name] = _line_of(text, m.start())

        # ── per-function analysis ---------------------------------------
        for fm in _FUNC_DECL.finditer(text):
            fname, params, quals = fm.group(1), fm.group(2), fm.group(3)
            body, _end = _brace_block(text, fm.end() - 1)
            fline = _line_of(text, fm.start())
            external = bool(re.search(r"\b(external|public)\b", quals))

            # 1. Caller-growable collection: an external path pushes onto a
            #    declared collection, and something iterates its length.
            for pm in _PUSH.finditer(body):
                name = pm.group(1)
                if name in collections and external:
                    add(
                        kind="caller-growable-collection", file=rel,
                        line=collections[name], subject=f"{name} written by {fname}()",
                        detail=f"{fname}() is externally callable and pushes onto "
                               f"{name}; anything that iterates it inherits that "
                               f"growth",
                        fragment=_fragment(pm.group(0)),
                    )

            for lm in _LENGTH_LOOP.finditer(body):
                name = lm.group(1)
                if name in collections:
                    add(
                        kind="unbounded-iteration", file=rel,
                        line=fline, subject=f"{fname}() over {name}",
                        detail=f"{fname}() iterates {name}.length, whose size a "
                               f"caller controls",
                        fragment=_fragment(lm.group(0)),
                    )

            # 2. Two distinct asset ids reaching one transfer helper — the
            #    Connext C-01 shape (`cancel()` settles the relayer fee in
            #    `receivingAssetId` while standing on the sending chain).
            transfers = list(_TRANSFER_CALL.finditer(body))
            transfers = [
                t for t in transfers
                if not _EMIT.search(body[max(0, t.start() - 12):t.start()])
            ]
            assets = {
                a.group(1) for a in _ASSET_ID.finditer(params + " " + body)
            }
            # Only *distinct* ids count: one asset id used twice is not a choice.
            distinct = sorted({a for a in assets if len(a) > 5})
            if transfers and len(distinct) >= 2:
                add(
                    kind="asset-id-pair", file=rel, line=fline, subject=fname,
                    detail=f"{fname}() reaches "
                           f"{transfers[0].group(1)}() while {len(distinct)} "
                           f"distinct asset identifiers are in scope: "
                           f"{', '.join(distinct[:4])}",
                    fragment=_fragment(transfers[0].group(0)),
                )

            # 3. Attacker-controlled external-call target.
            param_names = {
                p.strip().split()[-1].lower()
                for p in params.split(",") if p.strip() and " " in p.strip()
            }
            for em in _EXTERNAL_CALL.finditer(body):
                receiver = (em.group(1) or em.group(2) or em.group(3) or "").lower()
                controlled = receiver in param_names or any(
                    h in receiver for h in _ATTACKER_TARGET_HINTS
                )
                if not controlled:
                    continue
                in_try = bool(_TRY.search(body))
                add(
                    kind="attacker-controlled-call", file=rel, line=fline,
                    subject=f"{fname}() calls {em.group(1) or em.group(2) or em.group(3)}",
                    detail=(
                        f"{fname}() calls out to a caller-chosen address"
                        + (" inside a try/catch, so there is more than one "
                           "path through the payout" if in_try else "")
                    ),
                    fragment=_fragment(em.group(0)),
                )

            # 4. Allowance granted around an external call.
            if _APPROVE.search(body) and (
                _EXTERNAL_CALL.search(body) or len(transfers) > 1
            ):
                am = _APPROVE.search(body)
                add(
                    kind="allowance-around-call", file=rel, line=fline,
                    subject=fname,
                    detail=f"{fname}() grants an allowance and then calls out; "
                           f"the allowance's state on each return path is the "
                           f"question",
                    fragment=_fragment(am.group(0) if am else ""),
                )

            # 5. try/catch with value movement on more than one branch — the
            #    Connext C-02 shape (`fulfill()` pays `toSend` 2–3×).
            if _TRY.search(body) and len(transfers) >= 2:
                add(
                    kind="multi-path-payout", file=rel, line=fline,
                    subject=fname,
                    detail=f"{fname}() has a try/catch and {len(transfers)} "
                           f"value-moving call(s); the payout count differs "
                           f"between the success and failure paths",
                    fragment=_fragment(
                        ", ".join(t.group(1) for t in transfers[:4])
                    ),
                )

            # 6. A ledger written in an externally reachable function.
            for led in sorted(ledgers):
                if external and re.search(
                    rf"\b{re.escape(led)}\b\s*(?:\[[^\]]*\]\s*)+[-+]?=", body,
                ):
                    add(
                        kind="ledger-write", file=rel, line=fline,
                        subject=f"{led} written by {fname}()",
                        detail=f"{fname}() is externally callable and mutates the "
                               f"{led} ledger",
                        fragment=_fragment(f"{led}[...] updated in {fname}()"),
                    )

    return _cap_by_kind(facts)


def _cap_by_kind(facts: list[StructuralFact]) -> list[StructuralFact]:
    """Cap each fact kind so one repetitive pattern cannot flood the briefing.

    Capping *per kind* rather than overall keeps a rare, high-value fact (one
    asset-id pair) from being pushed out by a common one (forty ledger writes).
    """
    kept: list[StructuralFact] = []
    seen: dict[str, int] = {}
    for f in facts:
        n = seen.get(f.kind, 0)
        if n >= _MAX_FACTS_PER_KIND:
            continue
        seen[f.kind] = n + 1
        kept.append(f)
    return kept


# ── fact → lane lead routing ────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class _Route:
    kind: str
    lane: str
    question: str
    why: str


#: One row per (fact kind → lane). A fact can brief more than one lane; each
#: lane gets the question *its* lens should ask about that fact. The wording is
#: fixed, the fact is not — which is what makes this derivation rather than a
#: template: no fact, no lead.
ROUTES: tuple[_Route, ...] = (
    _Route(
        "asset-id-pair", "accounting",
        "For EVERY transfer in this function, check the asset id matches the "
        "side being settled, not merely that some asset id is passed.",
        "More than one asset identifier is in scope at a single payout, so "
        "picking the wrong one is a silent drain rather than a revert.",
    ),
    _Route(
        "asset-id-pair", "cross-chain",
        "Which chain is this code standing on, and which side escrowed the "
        "asset it is paying out? Settle-side and escrow-side must agree.",
        "Two asset ids in one settlement path is the sending/receiving pair; "
        "a cross-domain contract can pay from the wrong side's balance.",
    ),
    _Route(
        "multi-path-payout", "reentrancy-composition",
        "Trace this try/catch statement by statement and enumerate the payout "
        "count along EACH success and failure path.",
        "A try/catch with more than one value-moving call can pay out on both "
        "the try and the catch branch.",
    ),
    _Route(
        "multi-path-payout", "accounting",
        "Does the ledger debit once per payout, or once per call? Count both "
        "along the failure path.",
        "Multiple payout sites under one accounting update is how a double "
        "payout stays balanced on paper.",
    ),
    _Route(
        "attacker-controlled-call", "reentrancy-composition",
        "Assume this callee is attacker-written. What state is mid-update when "
        "control leaves, and what can it call back into?",
        "The call target is chosen by the caller, so the callee's behaviour is "
        "an attacker input, not an integration assumption.",
    ),
    _Route(
        "attacker-controlled-call", "business-logic",
        "What does the code assume the callee did on return, and what happens "
        "if it did nothing, reverted, or consumed all the gas?",
        "A caller-chosen callee can return successfully having done nothing.",
    ),
    _Route(
        "allowance-around-call", "reentrancy-composition",
        "What is the state of the allowance along each return path: success, "
        "revert, and caught-revert?",
        "An allowance granted before an external call and reset only on the "
        "happy path leaves a standing approval on every other path.",
    ),
    _Route(
        "allowance-around-call", "access-control",
        "Who ends up able to spend this allowance, and for how long?",
        "A residual approval is an authorisation the access model never "
        "granted explicitly.",
    ),
    _Route(
        "caller-growable-collection", "business-logic",
        "Cost the growth of this collection and check recoverability: can a "
        "caller grow it until the exit path no longer fits in a block?",
        "The collection is grown from an externally callable function, so its "
        "size is an attacker input.",
    ),
    _Route(
        "unbounded-iteration", "business-logic",
        "What is the largest this loop can get, who pays for it, and is there "
        "any path that still works once it is too large?",
        "The loop bound is a collection length a caller controls.",
    ),
    _Route(
        "unbounded-iteration", "mev-ordering",
        "Can an attacker inflate this loop cheaply to block someone else's "
        "exit at a moment of their choosing?",
        "Growth an attacker controls plus an iteration on an exit path is a "
        "timed griefing primitive.",
    ),
    _Route(
        "value-ledger", "accounting",
        "For this ledger: does every credit correspond to value that actually "
        "arrived, and every debit to value that actually left?",
        "A per-account ledger is the protocol's claim about who owns what; a "
        "credit without an arrival is unbacked.",
    ),
    _Route(
        "ledger-write", "access-control",
        "Who may reach this ledger write, and does the check bind the caller "
        "to the account being credited?",
        "An externally reachable ledger mutation is where authorisation and "
        "accounting meet.",
    ),
)


def route_leads(facts: list[StructuralFact]) -> list[dict]:
    """Group the routed leads by lane. Pure.

    Returns one entry per lane that has at least one lead. A lane with no facts
    is **absent**, not present-and-empty with hedged prose: a briefing that names
    state the target lacks is worse than no briefing, because the lane spends its
    budget looking for it.
    """
    by_lane: dict[str, list[dict]] = {}
    for route in ROUTES:
        matched = [f for f in facts if f.kind == route.kind]
        if not matched:
            continue
        leads = by_lane.setdefault(route.lane, [])
        leads.append({
            "leadId": f"L-{route.lane}-{len(leads) + 1:02d}",
            "question": route.question,
            "why": route.why,
            "factKind": route.kind,
            "factIds": [f.id for f in matched[:12]],
            "evidence": [
                {
                    "file": f.file,
                    "line": f.line,
                    "subject": f.subject,
                    "detail": f.detail,
                    "fragment": f.fragment,
                }
                for f in matched[:12]
            ],
        })
    return [
        {"lane": lane, "leadCount": len(leads), "leads": leads}
        for lane, leads in sorted(by_lane.items())
    ]


# ── protocol model ──────────────────────────────────────────────────────


def build_protocol_model(
    *,
    fingerprint: dict | None = None,
    actors: dict | None = None,
    value_flow: dict | None = None,
    policies: dict | None = None,
    recon: dict | None = None,
) -> dict:
    """Assemble the protocol model from artifacts that already exist.

    Every field records where it came from and is omitted when its source is
    absent — the model must never assert what no upstream artifact said. The
    ``missing`` list names the artifacts that were not available, so a lane can
    tell a thin briefing from a simple protocol.
    """
    fp = fingerprint if isinstance(fingerprint, dict) else {}
    ac = actors if isinstance(actors, dict) else {}
    vf = value_flow if isinstance(value_flow, dict) else {}
    ep = policies if isinstance(policies, dict) else {}
    rc = recon if isinstance(recon, dict) else {}

    missing = [
        name for name, present in (
            ("fingerprint.json", bool(fp)), ("actors.json", bool(ac)),
            ("value-flow.json", bool(vf)), ("expected-policies.json", bool(ep)),
            ("recon.json", bool(rc)),
        ) if not present
    ]

    custody = vf.get("valueCustody") if isinstance(vf.get("valueCustody"), dict) else {}
    # `valueCustody.direct` entries are display strings ("path (bridge custody:
    # relayer)"); strip the annotation so the model names files, not captions.
    def _paths(key: str) -> list[str]:
        raw = (custody or {}).get(key) or []
        out: list[str] = []
        for e in raw if isinstance(raw, list) else []:
            if isinstance(e, str) and e.strip():
                out.append(e.split(" (")[0].split(" → ")[0].split(": ")[0].strip())
        return out

    actor_rows = [
        {
            "name": a.get("name", ""),
            "trustLevel": a.get("trustLevel", ""),
            "powers": [p for p in (a.get("powers") or []) if isinstance(p, str)][:6],
        }
        for a in (ac.get("actors") or [])
        if isinstance(a, dict) and a.get("name")
    ]

    value_policies = [
        {
            "id": p.get("id", ""),
            "function": p.get("function", ""),
            "locus": p.get("locus", ""),
            "statement": p.get("statement", ""),
            "checkHint": p.get("checkHint", ""),
        }
        for p in (ep.get("policies") or [])
        if isinstance(p, dict) and p.get("valueAffecting")
    ][:25]

    model: dict = {
        "protocol": fp.get("protocol", ""),
        "category": fp.get("category", ""),
        "framework": fp.get("framework", ""),
        "upgradeModel": fp.get("upgradeModel", ""),
        "ercs": [e for e in (fp.get("ercsDetected") or []) if isinstance(e, str)],
        "custodyFiles": _paths("direct"),
        "externalCustody": _paths("external"),
        "accountingModel": vf.get("accountingModel", ""),
        "actors": actor_rows,
        "trustBoundaries": [
            b for b in (ac.get("trustBoundaries") or []) if isinstance(b, str)
        ][:12],
        "authModel": ac.get("authModel", ""),
        # The authors' own words about what the code is *meant* to do. This is
        # the only statement of intent in the pipeline, and it is what a
        # spec-conformance bug is measured against.
        "statedIntent": value_policies,
        "specDrift": [
            d for d in (rc.get("specDrift") or []) if isinstance(d, dict)
        ][:10],
        "sources": [
            name for name, present in (
                ("fingerprint.json", bool(fp)), ("actors.json", bool(ac)),
                ("value-flow.json", bool(vf)),
                ("expected-policies.json", bool(ep)), ("recon.json", bool(rc)),
            ) if present
        ],
        "missing": missing,
    }
    # Drop empty fields rather than shipping a model full of blanks that reads
    # as "this protocol has no actors" instead of "actors.json was absent".
    return {k: v for k, v in model.items() if v or k in {"sources", "missing"}}


def build_briefing(
    facts: list[StructuralFact],
    protocol_model: dict,
    *,
    surface_sweep: dict | None = None,
    async_composition: dict | None = None,
    known_exploits: dict | None = None,
    adversary: dict | None = None,
    taint: dict | None = None,
    privilege: dict | None = None,
    allocation: dict | None = None,
    read_only_reentrancy: dict | None = None,
) -> dict:
    """The whole ``lane-briefing.json`` payload. Pure.

    The briefing is the hub for the upstream producers that were each computing
    the right thing and being read by nothing (#3316–#3319, #3324, the two p2
    optimizers #3377/#3378, and the read-only-reentrancy map #3391). Their leads
    are merged into the same per-lane structure as the structural ones and carry
    the same evidence contract, so a lane cannot tell — and should not need to —
    whether a lead came from the source walk or from an upstream artifact.
    """
    lanes = route_leads(facts)
    kinds: dict[str, int] = {}
    for f in facts:
        kinds[f.kind] = kinds.get(f.kind, 0) + 1

    wired = [
        *surface_sweep_leads(surface_sweep),
        *async_boundary_leads(async_composition),
        *adversary_hypothesis_leads(adversary),
        *taint_flow_leads(taint),
        *privilege_leads(privilege),
        *allocation_leads(allocation),
        *ro_reentrancy_leads(read_only_reentrancy),
    ]
    prior_leads, prior_appendix = known_exploit_leads(known_exploits)
    wired.extend(prior_leads)

    by_lane = {entry["lane"]: entry for entry in lanes}
    for lead in wired:
        lane = lead.pop("lane")
        entry = by_lane.setdefault(lane, {"lane": lane, "leadCount": 0, "leads": []})
        entry["leads"].append(lead)
    for entry in by_lane.values():
        entry["leadCount"] = len(entry["leads"])
    lanes = [by_lane[k] for k in sorted(by_lane)]

    sources_used = {
        "surface-sweep": len(surface_sweep_leads(surface_sweep)),
        "async-composition": len(async_boundary_leads(async_composition)),
        "adversary-hypotheses": len(adversary_hypothesis_leads(adversary)),
        "taint-flows": len(taint_flow_leads(taint)),
        "known-exploits": len(prior_leads),
        "excessive-privilege": len(privilege_leads(privilege)),
        "review-allocation": len(allocation_leads(allocation)),
        "read-only-reentrancy": len(ro_reentrancy_leads(read_only_reentrancy)),
    }

    notes: list[str] = []
    if not facts and not wired:
        notes.append(
            "no structural fact fired and no upstream artifact contributed, so the "
            "lanes get the protocol model only. This is 'nothing was derived', "
            "not 'the target is simple'; check that the in-scope sources were "
            "found and that the p1-p3 producers ran."
        )
    if protocol_model.get("missing"):
        notes.append(
            "protocol model is partial. Absent upstream artifact(s): "
            + ", ".join(protocol_model["missing"])
        )
    absent = [k for k, v in sources_used.items() if v == 0]
    if absent:
        notes.append(
            "contributed no lead: " + ", ".join(sorted(absent))
            + ". Either the producer did not run, or it genuinely found nothing. "
            "Read its own artifact to tell those apart; the briefing does not "
            "invent a lead to fill the gap."
        )
    return {
        "protocolModel": protocol_model,
        "structuralFacts": [asdict(f) for f in facts],
        "laneBriefings": lanes,
        # Low-confidence prior art, kept out of the lanes so it cannot crowd the
        # briefing, but not discarded. (#3318)
        "priorArtAppendix": prior_appendix,
        # Quantifiable deviation hypotheses for the p6 ledger. (#3319)
        "profitabilitySeeds": profitability_seeds(adversary),
        "summary": {
            "factCount": len(facts),
            "factKinds": dict(sorted(kinds.items())),
            "lanesBriefed": [entry["lane"] for entry in lanes],
            "leadCount": sum(entry["leadCount"] for entry in lanes),
            "wiredLeadCount": len(wired),
            "leadsBySource": sources_used,
            "notes": notes,
        },
    }


# ── shell ───────────────────────────────────────────────────────────────


@dataclass  # mutable builder: accumulates the scoped source list
class _Sources:
    rows: list[tuple[str, str]] = field(default_factory=list)


def collect_sources(repo: Path, scope: dict | None) -> list[tuple[str, str]]:
    """Read the in-scope Solidity sources as ``(rel, text)``."""
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _collect_source_files,
    )

    in_scope = [
        s for s in ((scope or {}).get("inScope") or []) if isinstance(s, str) and s
    ]
    out_scope = [
        s for s in ((scope or {}).get("outOfScope") or []) if isinstance(s, str) and s
    ]
    acc = _Sources()
    for f in _collect_source_files(repo):
        rel = str(f.relative_to(repo))
        if in_scope and not any(rel.startswith(s) for s in in_scope):
            continue
        if any(rel.startswith(s) for s in out_scope):
            continue
        try:
            acc.rows.append((rel, f.read_text(errors="replace")))
        except OSError:
            continue
    return acc.rows


def run_lane_briefing(
    repo: Path,
    *,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    actors: dict | None = None,
    value_flow: dict | None = None,
    policies: dict | None = None,
    recon: dict | None = None,
    surface_sweep: dict | None = None,
    async_composition: dict | None = None,
    known_exploits: dict | None = None,
    adversary: dict | None = None,
    taint: dict | None = None,
    privilege: dict | None = None,
    allocation: dict | None = None,
    read_only_reentrancy: dict | None = None,
    output_dir: Path | None = None,
) -> dict:
    """Derive the Phase-4 lane briefing and write ``lane-briefing.json``."""
    _log("deriving lane briefing from source + upstream artifacts")
    facts = extract_structural_facts(collect_sources(repo, scope))
    model = build_protocol_model(
        fingerprint=fingerprint, actors=actors, value_flow=value_flow,
        policies=policies, recon=recon,
    )
    result = build_briefing(
        facts, model,
        surface_sweep=surface_sweep, async_composition=async_composition,
        known_exploits=known_exploits, adversary=adversary, taint=taint,
        privilege=privilege, allocation=allocation,
        read_only_reentrancy=read_only_reentrancy,
    )
    _log(
        f"{result['summary']['factCount']} structural fact(s) produced "
        f"{result['summary']['leadCount']} lead(s) across "
        f"{len(result['summary']['lanesBriefed'])} lane(s)"
    )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "lane-briefing.json", json.dumps(result, indent=2) + "\n",
        )
    return result


def briefing_for_lane(briefing: dict, lane: str) -> dict:
    """The slice one lane receives: the protocol model plus that lane's leads.

    The lead subagent hands this to each specialist, so a lane needs no
    hand-written target context — which is the acceptance test for #3298.
    """
    entry = next(
        (
            e for e in (briefing.get("laneBriefings") or [])
            if isinstance(e, dict) and e.get("lane") == lane
        ),
        {"lane": lane, "leadCount": 0, "leads": []},
    )
    return {
        "lane": lane,
        "protocolModel": briefing.get("protocolModel", {}),
        "leads": entry.get("leads", []),
        "leadCount": entry.get("leadCount", 0),
        "note": (
            "no structural lead routed to this lane. Work the generic lens; "
            "the absence is derived, not an omission"
            if not entry.get("leadCount") else ""
        ),
    }


# ── upstream artifacts routed into the briefing ─────────────────────────
#
# Eight producers computed exactly the right thing and nothing read it. Each is
# routed to the lane that owns its hazard, carrying its own evidence — the same
# fact-not-prose rule the structural leads follow, so a feed that produced
# nothing contributes nothing rather than a hedged lead.
# (#3316–#3319, #3324, #3377, #3378, #3391)


#: consequence kind → the lane that owns that sink. A multi-consequence
#: entrypoint is briefed to *every* owning lane, which is the point: the
#: under-enumeration gap is one input with a second consequence nobody looked at.
_CONSEQUENCE_LANE: dict[str, str] = {
    "external-call": "reentrancy-composition",
    "delegatecall": "upgradeability",
    "value-transfer": "accounting",
    "mint-burn": "accounting",
    "state-write": "business-logic",
    "access-check": "access-control",
    "selfdestruct": "business-logic",
}

#: async-composition hazard → the lane that owns it.
_HAZARD_LANE: dict[str, tuple[str, ...]] = {
    "reentrancy": ("reentrancy-composition",),
    "stale-read": ("reentrancy-composition",),
    "ordering": ("cross-chain", "mev-ordering"),
    "double-claim": ("cross-chain", "mev-ordering"),
}

#: taint sink label → the lane that owns the sink it reaches.
_TAINT_SINK_LANE: tuple[tuple[str, str], ...] = (
    ("value-payout", "accounting"),
    ("payout", "accounting"),
    ("ledger", "accounting"),
    ("balance", "accounting"),
    ("transfer", "accounting"),
    ("state-key", "business-logic"),
    ("approve", "access-control"),
    ("allowance", "access-control"),
)

#: A known-exploit bug class → the lane that owns the mechanism.
_EXPLOIT_LANE: tuple[tuple[str, str], ...] = (
    ("bridge", "cross-chain"), ("cross-chain", "cross-chain"),
    ("message", "cross-chain"), ("root", "cross-chain"),
    ("reentran", "reentrancy-composition"), ("callback", "reentrancy-composition"),
    ("oracle", "oracle-pricing"), ("price", "oracle-pricing"),
    ("access", "access-control"), ("privilege", "access-control"),
    ("rounding", "accounting"), ("accounting", "accounting"),
    ("upgrade", "upgradeability"), ("proxy", "upgradeability"),
)


def _lane_for(text: str, table: tuple[tuple[str, str], ...], default: str) -> str:
    low = (text or "").lower()
    for needle, lane in table:
        if needle in low:
            return lane
    return default


def _as_rows(artifact: dict | None, key: str) -> list[dict]:
    rows = (artifact or {}).get(key)
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def surface_sweep_leads(sweep: dict | None) -> list[dict]:
    """Per-entrypoint consequence lists as lane leads. (#3316)

    ``surface_sweep`` exists because the pipeline finds *one* consequence of an
    attacker-controlled input and stops. On the Connext run both Criticals were
    second consequences of an already-flagged input — ``fulfill``'s ``callTo``
    gave the double payout *and* the never-revoked allowance — and this artifact
    named them while nothing read it.

    A multi-consequence entrypoint is routed to every lane owning one of its
    sinks, so the "enumerate all of them" instruction reaches each of them.
    """
    out: list[dict] = []
    for ep in _as_rows(sweep, "entrypoints"):
        consequences = [c for c in (ep.get("consequences") or []) if isinstance(c, dict)]
        if len(consequences) < 2:
            continue  # a single consequence is not the under-enumeration gap
        fn = str(ep.get("function") or "")
        kinds = [str(c.get("kind") or "") for c in consequences]
        for lane in sorted({_CONSEQUENCE_LANE.get(k, "business-logic") for k in kinds}):
            out.append({
                "lane": lane,
                "leadId": f"L-sweep-{fn}",
                "question": (
                    f"`{fn}` has {len(consequences)} distinct consequences, so "
                    f"enumerate ALL of them, not just the first: "
                    f"{', '.join(sorted(set(kinds)))}."
                ),
                "why": (
                    "one attacker-controlled input with more than one sink is the "
                    "under-enumeration gap: a flagship finding on the first sink "
                    "leaves the rest unreviewed"
                ),
                "factKind": "surface-sweep",
                "factIds": [],
                "evidence": [
                    {
                        "file": str(ep.get("file") or ""),
                        "line": int(c.get("line") or ep.get("line") or 0),
                        "subject": f"{fn} reaches {c.get('kind', '')}",
                        "detail": str(c.get("note") or c.get("snippet") or ""),
                        "fragment": str(c.get("snippet") or ""),
                    }
                    for c in consequences[:8]
                ],
            })
    return out


def async_boundary_leads(async_composition: dict | None) -> list[dict]:
    """Async boundaries routed to the lane that owns their hazard. (#3317)

    Each item already carries the invariant that must hold across the gap and a
    reviewer prompt; the artifact was simply never read. On Connext the single
    ordering boundary is the mechanism behind H-02, which a lane re-derived from
    scratch.

    A boundary whose hazard matches no lane is emitted to business-logic with the
    hazard named, rather than dropped.
    """
    out: list[dict] = []
    for item in _as_rows(async_composition, "items"):
        hazard = str(item.get("hazard") or "").strip().lower()
        lanes = _HAZARD_LANE.get(hazard, ("business-logic",))
        invariant = str(item.get("invariant") or "")
        prompt = str(item.get("reviewerPrompt") or "")
        for lane in lanes:
            out.append({
                "lane": lane,
                "leadId": f"L-async-{item.get('id', '')}-{lane}",
                "question": prompt or (
                    f"Check the {hazard or 'composition'} hazard across this "
                    f"async boundary."
                ),
                "why": (
                    f"async boundary at the {item.get('lifecyclePhase', '')} phase "
                    f"invites a {hazard or 'composition'} hazard"
                    + (f"; the invariant that must hold across the gap: {invariant}"
                       if invariant else "")
                    + ("" if hazard in _HAZARD_LANE else
                       ", and no lane owns this hazard by name, so it is briefed "
                       "here rather than dropped")
                ),
                "factKind": "async-boundary",
                "factIds": [str(item.get("id") or "")],
                "evidence": [{
                    "file": (list(item.get("files") or []) or [""])[0],
                    "line": 0,
                    "subject": str(item.get("site") or ""),
                    "detail": invariant or prompt,
                    "fragment": str(item.get("site") or ""),
                }],
            })
    return out


def known_exploit_leads(matches: dict | None) -> tuple[list[dict], list[dict]]:
    """High-confidence prior art as leads; the rest as an appendix. (#3318)

    A match is a *prior* — "this target resembles a protocol that was drained
    this way; check the specific precondition" — and is only useful if it reaches
    the person reading the code.

    Confidence gates it, or every bridge is told it looks like Nomad and the
    briefing fills with noise. Returns ``(leads, appendix)``.
    """
    leads: list[dict] = []
    appendix: list[dict] = []
    for m in _as_rows(matches, "matches"):
        confidence = str(m.get("confidence") or "").strip().lower()
        name = str(m.get("exploitName") or "")
        bug_class = str(m.get("bugClass") or "")
        row = {
            "exploit": name,
            "protocol": str(m.get("protocol") or ""),
            "bugClass": bug_class,
            "confidence": confidence,
            "reference": str(m.get("reference") or ""),
        }
        if confidence != "high":
            appendix.append(row)
            continue
        lane = _lane_for(f"{bug_class} {m.get('pattern', '')}", _EXPLOIT_LANE,
                         "business-logic")
        leads.append({
            "lane": lane,
            "leadId": f"L-prior-{m.get('matchId', '')}",
            "question": (
                f"{name} was drained via {bug_class or 'this mechanism'}. The "
                f"precondition that made it work: {m.get('pattern', '')}. Verify "
                f"whether that precondition holds here."
            ),
            "why": (
                f"prior art, not a similarity score: {row['protocol']} lost "
                f"{m.get('lossUsd', 'funds')} to this mechanism, and this target "
                f"matched on {m.get('matchedArtifact', 'an artifact')}"
            ),
            "factKind": "known-exploit",
            "factIds": [str(m.get("matchId") or "")],
            "evidence": [{
                "file": str(m.get("matchedArtifact") or ""),
                "line": 0,
                "subject": name,
                "detail": str(m.get("matchedDetail") or ""),
                "fragment": str(m.get("reference") or ""),
            }],
        })
    return leads, appendix


def adversary_hypothesis_leads(hypotheses: dict | None) -> list[dict]:
    """Deviation hypotheses routed to the lane that can check them. (#3319)

    The producer's own docstring says these should "route into manual review
    (and, where quantifiable, hand off to the profitability ledger)". Neither
    hand-off existed. Each hypothesis becomes a lead carrying the actor, the
    deviation and the payoff claim to check.
    """
    out: list[dict] = []
    for h in _as_rows(hypotheses, "hypotheses"):
        lens = str(h.get("lens") or "")
        bug_class = str(h.get("bugClass") or "")
        actors = ", ".join(str(a) for a in (h.get("actors") or [])[:4])
        lane = "mev-ordering" if "order" in f"{lens}{bug_class}".lower() else (
            "business-logic"
        )
        out.append({
            "lane": lane,
            "leadId": f"L-adv-{h.get('id', '')}",
            "question": (
                f"Can {actors or 'this actor'} profit by deviating: "
                f"{h.get('strategy', '')}? Check the payoff claim "
                f"({h.get('estProfit', 'unquantified')}) and the preconditions."
            ),
            "why": (
                f"{lens or 'adversary'} lens, plausibility "
                f"{h.get('plausibility', '?')}. Decision support, not a verdict: "
                f"the lane decides whether the deviation is reachable"
            ),
            "factKind": "adversary-hypothesis",
            "factIds": [str(h.get("id") or "")],
            "evidence": [{
                "file": str(h.get("reviewRef") or ""),
                "line": 0,
                "subject": f"{actors}: {bug_class}",
                "detail": str(h.get("rationale") or h.get("strategy") or ""),
                "fragment": ", ".join(
                    str(p) for p in (h.get("preconditions") or [])[:3]
                ),
            }],
        })
    return out


def taint_flow_leads(taint: dict | None) -> list[dict]:
    """Attacker-controlled input reaching a sensitive sink. (#3324)

    Each flow carries why-provenance (the ``assign``/``source``/``sink`` facts
    along the path). A value-payout or ledger sink reached from attacker input
    goes to the accounting lane; a state-key sink to business-logic. Flows are
    only emitted when the run was actually decidable — an UNDECIDED taint pass
    contributes nothing, rather than an empty lead that reads as "checked".
    """
    if not (taint or {}).get("ran") or (taint or {}).get("status") != "run":
        return []
    out: list[dict] = []
    for flow in _as_rows(taint, "flows"):
        sink = str(flow.get("sink") or "")
        variable = str(flow.get("variable") or "")
        lane = _lane_for(sink, _TAINT_SINK_LANE, "business-logic")
        out.append({
            "lane": lane,
            "leadId": f"L-taint-{variable}-{sink}".replace(" ", ""),
            "question": (
                f"`{variable}` is attacker-influenced and reaches `{sink}`. "
                f"Follow that path and decide what a chosen value does to it."
            ),
            "why": (
                "an inter-procedural data-dependency path, not regex proximity: "
                "the source actually reaches the sink"
            ),
            "factKind": "taint-flow",
            "factIds": [],
            "evidence": [{
                "file": "", "line": 0,
                "subject": f"{variable} to {sink}",
                "detail": " to ".join(str(p) for p in (flow.get("path") or [])[:6]),
                "fragment": " to ".join(str(p) for p in (flow.get("path") or [])[:3]),
            }],
        })
    return out


def privilege_leads(privilege: dict | None) -> list[dict]:
    """Excessive role grants as access-control lane leads. (#3377)

    ``privilege_minimization`` computes exactly what the access-control lane is
    asked to find by hand: a role that holds a capability no code-enforced path
    requires. The excess is a *lead* and not a finding, because "no guard ties
    this power to this role" can also mean the power is granted somewhere the
    scan does not read. Only the code-enforced roles reach here; a declared-only
    role contributes nothing, because its whole grant set would otherwise arrive
    as excess and bury the real ones.

    An excess that reaches an *upgrade* is briefed to the upgradeability lane as
    well, because that is where a rewrite of the implementation every other
    guard lives in gets judged. A value-reaching one stays with access-control:
    "who is allowed to move this" is that lane's question.
    """
    if not isinstance(privilege, dict) or privilege.get("status") != "run":
        return []
    out: list[dict] = []
    for grant in _as_rows(privilege, "excessiveGrants"):
        reach = [str(r) for r in (grant.get("blastRadius") or [])]
        role = str(grant.get("role") or "")
        capability = str(grant.get("capability") or "")
        lanes = ["access-control"]
        if "upgrade" in reach:
            lanes.append("upgradeability")
        for lane in lanes:
            out.append({
                "lane": lane,
                "leadId": f"L-priv-{grant.get('id', '')}-{lane}",
                "question": (
                    f"`{role}` holds `{capability}` and no code path was found "
                    f"that requires `{role}` for it. Decide whether the grant is "
                    f"needed, or whether it is a privilege the role should not "
                    f"have."
                ),
                "why": (
                    "least-privilege minimization over the control-plane scan: "
                    "the grant is in the role's power set and carries no guard "
                    "attributing it to that role"
                    + (f". It reaches {', '.join(reach)}" if reach else
                       ". No reach was recorded for it, so the impact is unknown")
                    + (", and the role acts instantly with no timelock"
                       if grant.get("instant") and not grant.get("timelocked")
                       else "")
                ),
                "factKind": "excessive-privilege",
                "factIds": [str(grant.get("id") or "")],
                "evidence": [{
                    "file": "",
                    "line": 0,
                    "subject": f"{role}: {capability}",
                    "detail": str(grant.get("rationale") or ""),
                    "fragment": capability,
                }],
            })
    return out


def allocation_leads(allocation: dict | None) -> list[dict]:
    """The per-lane review budget as a lane lead. (#3378)

    One lead per funded lane, naming the hours that lane holds and the loci to
    work first, so the manual pass is budget-aware without the reviewer opening
    a second artefact. A lane with no funded locus contributes nothing rather
    than a hedged lead, which is the briefing's own contract.
    """
    if not isinstance(allocation, dict) or allocation.get("status") != "run":
        return []
    by_lane: dict[str, list[dict]] = {}
    for row in _as_rows(allocation, "allocations"):
        if not row.get("funded"):
            continue
        by_lane.setdefault(str(row.get("lane") or "business-logic"), []).append(row)

    hours_by_lane = {
        str(b.get("lane") or ""): int(b.get("hours") or 0)
        for b in _as_rows(allocation, "laneBudget")
    }
    deferred = [str(d) for d in (allocation.get("deferred") or [])]

    out: list[dict] = []
    for lane in sorted(by_lane):
        loci = sorted(
            by_lane[lane],
            key=lambda r: (-float(r.get("riskDensity") or 0),
                           str(r.get("entryPoint") or "")),
        )
        out.append({
            "lane": lane,
            "leadId": f"L-budget-{lane}",
            "question": (
                f"This lane holds {hours_by_lane.get(lane, 0)} of the "
                f"engagement's {allocation.get('budgetHours', 0)} budgeted "
                f"hour(s) across {len(loci)} locus/loci. Work them highest "
                f"risk-density first: "
                + ", ".join(str(r.get("entryPoint") or "") for r in loci[:6])
                + "."
            ),
            "why": (
                "the allocation maximises risk-weighted coverage under a finite "
                "budget, so this order is where the hours buy the most"
                + (f". {len(deferred)} locus/loci are deferred and stay "
                   f"unreviewed unless the budget rises" if deferred else "")
            ),
            "factKind": "review-allocation",
            "factIds": [str(r.get("entryPoint") or "") for r in loci],
            "evidence": [
                {
                    "file": "",
                    "line": 0,
                    "subject": str(r.get("entryPoint") or ""),
                    "detail": (
                        f"risk {r.get('risk', 0)} over {r.get('hours', 0)} "
                        f"hour(s): "
                        + "; ".join(str(d) for d in (r.get("drivers") or []))
                    ),
                    "fragment": str(r.get("entryPoint") or ""),
                }
                for r in loci[:8]
            ],
        })
    return out


def ro_reentrancy_leads(read_only_reentrancy: dict | None) -> list[dict]:
    """The read-only-reentrancy surface map as reentrancy-lane leads. (#3391)

    p1 builds a map of view functions whose backing storage is dirty while an
    external call is in flight, naming the mutating function, the call in the
    window and the slots written on each side of it. That map is *for* the
    reentrancy-composition lane, and the lane never received it: the artifact was
    surfaced as an ``audit://`` resource and nothing routed it, so whether the
    lane saw it rested on the agent choosing to pull the resource.

    Every entry goes to ``reentrancy-composition`` — the lane that owns this
    hazard by name — so there is no lane table to route through and no default
    to fall back to. Risk rides along in ``why`` rather than gating the lead: a
    ``medium`` read-only-reentrancy surface is still the lane's own subject, and
    dropping it would hide exactly the map the lane came for.
    """
    out: list[dict] = []
    for entry in _as_rows(read_only_reentrancy, "readOnlyReentrancy"):
        view_fn = str(entry.get("viewFunction") or "")
        window = entry.get("dirtyDuring")
        window = window if isinstance(window, dict) else {}
        mutating = str(window.get("mutatingFunction") or "")
        external_call = str(window.get("externalCallInWindow") or "")
        slots = [str(s) for s in (entry.get("readsSlots") or []) if s]
        before = [
            str(s) for s in (window.get("slotsModifiedBeforeCall") or []) if s
        ]
        after = [
            str(s) for s in (window.get("slotsModifiedAfterCall") or []) if s
        ]
        risk = str(entry.get("risk") or "")
        out.append({
            "lane": "reentrancy-composition",
            "leadId": f"L-roreentrancy-{view_fn or mutating}".replace(" ", ""),
            "question": (
                f"`{view_fn or 'this view'}` reads "
                f"{', '.join(slots) or 'protocol state'} that "
                f"`{mutating or 'a mutating function'}` leaves dirty across "
                f"`{external_call or 'an external call'}`. Reenter through that "
                f"call and decide what an integrator reading "
                f"`{view_fn or 'the view'}` mid-window is told."
            ),
            "why": (
                f"read-only reentrancy, risk {risk or 'unrated'}: the view is not "
                f"the bug, the half-applied write is. Slots written before the "
                f"call: {', '.join(before) or 'none recorded'}; after: "
                f"{', '.join(after) or 'none recorded'}"
            ),
            "factKind": "read-only-reentrancy",
            "factIds": [],
            "evidence": [{
                "file": str(entry.get("sourceFile") or ""),
                "line": 0,
                "subject": f"{view_fn} dirty during {mutating}",
                "detail": str(entry.get("note") or ""),
                "fragment": external_call,
            }],
        })
    return out


def profitability_seeds(hypotheses: dict | None) -> list[dict]:
    """Quantifiable hypotheses as ``profitability_ledger`` rows. (#3319)

    The second hand-off the producer documents and never made: "is this deviation
    actually profitable" answered with the ledger's cost/profit machinery rather
    than left as prose. Only hypotheses carrying a profit estimate seed a row —
    an unquantified one has nothing for the ledger to work with, and inventing a
    number would be the defect this pipeline keeps fixing.
    """
    seeds: list[dict] = []
    for h in _as_rows(hypotheses, "hypotheses"):
        profit = h.get("estProfit")
        if profit in (None, "", 0, "0"):
            continue
        seeds.append({
            "id": f"adv-{h.get('id', '')}",
            "source": "adversary-hypotheses",
            "actor": ", ".join(str(a) for a in (h.get("actors") or [])[:2]),
            "strategy": str(h.get("strategy") or ""),
            "estProfit": profit,
            "plausibility": h.get("plausibility", ""),
            "preconditions": [str(p) for p in (h.get("preconditions") or [])],
        })
    return seeds
