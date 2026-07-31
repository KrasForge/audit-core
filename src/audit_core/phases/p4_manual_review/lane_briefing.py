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
                detail="per-account value ledger — every credit and debit must "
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
                        line=collections[name], subject=f"{name} ← {fname}()",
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
                    subject=f"{fname}() → {em.group(1) or em.group(2) or em.group(3)}",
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
                        subject=f"{led} ← {fname}()",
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
        "side being settled — not merely that some asset id is passed.",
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
        "What does the code assume the callee did on return — and what happens "
        "if it did nothing, reverted, or consumed all the gas?",
        "A caller-chosen callee can return successfully having done nothing.",
    ),
    _Route(
        "allowance-around-call", "reentrancy-composition",
        "What is the state of the allowance along each return path — success, "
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
) -> dict:
    """The whole ``lane-briefing.json`` payload. Pure."""
    lanes = route_leads(facts)
    kinds: dict[str, int] = {}
    for f in facts:
        kinds[f.kind] = kinds.get(f.kind, 0) + 1

    notes: list[str] = []
    if not facts:
        notes.append(
            "no structural fact fired — the lanes get the protocol model only. "
            "This is 'nothing was derived', not 'the target is simple'; check "
            "that the in-scope sources were found."
        )
    if protocol_model.get("missing"):
        notes.append(
            "protocol model is partial — absent upstream artifact(s): "
            + ", ".join(protocol_model["missing"])
        )
    return {
        "protocolModel": protocol_model,
        "structuralFacts": [asdict(f) for f in facts],
        "laneBriefings": lanes,
        "summary": {
            "factCount": len(facts),
            "factKinds": dict(sorted(kinds.items())),
            "lanesBriefed": [entry["lane"] for entry in lanes],
            "leadCount": sum(entry["leadCount"] for entry in lanes),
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
    output_dir: Path | None = None,
) -> dict:
    """Derive the Phase-4 lane briefing and write ``lane-briefing.json``."""
    _log("deriving lane briefing from source + upstream artifacts")
    facts = extract_structural_facts(collect_sources(repo, scope))
    model = build_protocol_model(
        fingerprint=fingerprint, actors=actors, value_flow=value_flow,
        policies=policies, recon=recon,
    )
    result = build_briefing(facts, model)
    _log(
        f"{result['summary']['factCount']} structural fact(s) → "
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
            "no structural lead routed to this lane — work the generic lens; "
            "the absence is derived, not an omission"
            if not entry.get("leadCount") else ""
        ),
    }
