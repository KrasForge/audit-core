"""Phase 5B — consolidate every invariant the earlier phases already stated.

By the time phase 5 runs, the pipeline has stated the protocol's invariants four
separate times in four artefacts, and nothing merged them. ``gen_invariants``
read exactly one (``p2_threat_modeling/invariants.json``) and ignored the two
richest sources: the properties a *reviewer* recorded by hand as untested
(``p4_manual_review/untested-invariants.json``) and the ones a *passing PoC*
already proved violable (``invariantViolated`` on the p6 validated findings).
Measured over one engagement that is 46 read against 216 available, with the 34
best-evidenced of them thrown away.

This module is the single merge point. It normalises each source into one entry
shape, dedups, and ranks what survives by **how the property is known**, not by
which artefact it came from.

The dedup pass is a guard, not the point. Measured across the four sources on a
real engagement, cross-source overlap was **zero** even at a loose 0.5 Jaccard
threshold: the artefacts state genuinely different properties rather than
restating each other, so consolidation is addition (46 → 133), not compaction.
The pass stays because re-running a phase re-emits its entries, and because two
sources agreeing about one property is exactly the case worth merging when it
does occur.

The evidence tiers:

``proven-violable``  a p6 finding whose PoC reproduces. The property does not
                     hold; the witness is a runnable test. This is a regression
                     suite that already exists.
``hand-recorded``    a review lane wrote it down *and* flagged that nothing
                     tests it. Human-stated, unverified: the highest-value
                     target for a harness.
``model-verified``   the design-level model checker *established* the property on
                     the abstract model (#3362). Like a hand-recorded one it is
                     stated with real backing and unverified against the code,
                     which is why it ranks alongside rather than above: a
                     property that holds in the model and fails on the code is
                     the finding, so the design verdict is evidence, not a pass.
``source-derived``   extracted from the code by p2/p5 (modifiers, roles,
                     lifecycle), or lowered from a design-level property the
                     checker did not establish (``design-stated``). Accurate but
                     mechanical.

Three upstream artefacts are deliberately **not** adopted, and say so in
``excluded`` rather than silently inflating the count: ``assumption-liveness``
holds environmental assumptions ("Polygon reorgs and cheap gas enable spam"),
``composability-assumptions`` holds unchecked-return-value defects, and
``expected-policies`` is a **phase-4** artefact — a spec-conformance worklist of
natspec/doc prose whose every entry carries a ``checkHint`` addressed to a
person, consumed by ``spec-conformance-reviewer`` for exactly that job.

None is a protocol state predicate. Adopting the 52 policies alongside 26
reviewer-authored invariants was the same mistake this module exists to fix,
committed inside the fix: volume standing in for checkability, and it diluted
the very ranking the tiers exist to provide. An artefact having useful content
is not a reason to consolidate it *here* — the question is whether it states a
property a harness could assert.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from audit_core.models import (
    ConsolidatedInvariant,
    ConsolidatedInvariants,
)

PHASE = "5B"

#: Evidence tiers, strongest first. The rank is what survives a merge: an entry
#: seen in several artefacts keeps the best evidence any of them offered.
EVIDENCE_RANK: dict[str, int] = {
    "proven-violable": 4,
    "hand-recorded": 3,
    # A design-level checker held it on the abstract model (#3362). Same rank as
    # hand-recorded for the same reason: real backing, still unverified against
    # the code. `design-stated` is the residue the checker did not establish, so
    # it sits with the other mechanically-derived entries.
    "model-verified": 3,
    "source-derived": 2,
    "design-stated": 2,
}

#: Upstream artefacts that carry statements which are not protocol invariants.
#: Recorded with a reason so "why is my assumption not in here" has an answer.
NOT_INVARIANT_SOURCES: tuple[tuple[str, str, str], ...] = (
    (
        "p2_threat_modeling/assumption-liveness.json",
        "ledger",
        "environmental/liveness assumptions about operators, chains and "
        "dependencies, not state predicates over the target",
    ),
    (
        "p1_fingerprinting/composability-assumptions.json",
        "returnValueAssumptions",
        "unchecked external-call return values, which are defects to report "
        "rather than properties to assert",
    ),
    (
        "p2_threat_modeling/expected-policies.json",
        "policies",
        "a phase-4 spec-conformance worklist, not a phase-5 invariant source: "
        "the statements are natspec/doc prose (25 natspec, 26 doc, 1 code TODO "
        "on the reference target) and every one carries a checkHint addressed "
        "to a human -- \"open setCardLimit() and confirm its implementation "
        "realises this stated policy\". spec-conformance-reviewer consumes it "
        "for exactly that",
    ),
)

#: The per-finding prefix `regression_properties` prepends to a family text.
#: A finding title can itself contain parentheses ("fulfill() pays toSend
#: twice"), so match lazily up to the real "):" terminator rather than to the
#: first close-paren.
_REGRESSION_PREFIX_RE = re.compile(r"^Regression net for [\w.-]+ \(.*?\):\s*")

_PUNCT_RE = re.compile(r"[^a-z0-9 ]+")
_WS_RE = re.compile(r"\s+")


def dedup_key(description: str, category: str = "") -> str:
    """A normalised key for matching the same property across artefacts.

    Deliberately coarse: the same authorisation property is phrased "Only
    default-admin can setTokenURI (contracts/…)" by p2 and "setTokenURI must
    revert for a non-admin caller" by a p4 lane. Matching on lowercased
    alphanumerics collapses punctuation, path suffixes and casing, which is
    what makes the cross-source merge find anything at all. Over-merging is the
    safer failure here: two properties that collapse into one still get
    asserted, while a duplicate pair gets harnessed twice and read as coverage.
    """
    text = _PUNCT_RE.sub(" ", (description or "").lower())
    text = _WS_RE.sub(" ", text).strip()
    return f"{(category or '').strip().lower()}|{text}" if text else ""


@dataclass(frozen=True, slots=True)
class Candidate:
    """One invariant statement as a single upstream artefact stated it."""

    description: str
    category: str = ""
    expression: str = ""
    evidence: str = "source-derived"
    artifact: str = ""
    source_id: str = ""
    locus: str = ""
    witness: str = ""
    related: tuple[str, ...] = ()
    handler_accessors: tuple[str, ...] = ()


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _entries(data: object, key: str) -> list[dict]:
    """The list at *key*, or ``[]`` — never raises on a shape it did not expect."""
    if not isinstance(data, dict):
        return []
    got = data.get(key)
    return [e for e in got if isinstance(e, dict)] if isinstance(got, list) else []


def merge_expression_receipt(data: object, receipt: object) -> dict:
    """p2 ``invariants.json`` with the apply RECEIPT's expressions folded in.

    Defence in depth for #3506, which is the same failure this module's own
    docstring records ("983 invariants carried 2 expressions, so Phase 5 encoded
    0 of 2705 properties"). On one target p2 authored 67 compilable expressions,
    `apply_invariant_expressions` reported `applied: 67, inserted: 67`, and they
    landed only in `invariant-expression-apply.json` -- so `consolidate` saw 1
    of 59 machine-checkable and `formal_verify` said "0 of 59 carried a
    machine-checkable expression". Technically true, causally wrong: the
    expressions were on disk, in the same directory, written by the tool whose
    job is to author them. Read by hand and encoded they produced 99 executable
    properties, 99 decided.

    Two independent failures had to line up, and each is silent alone. #3506
    fixes the write; this fixes the read, so the properties survive the next
    time the write regresses. The receipt is authoritative for `expression`;
    `invariants.json` is authoritative for everything else. (#3526)
    """
    if not isinstance(data, dict):
        data = {}
    by_id = _receipt_expressions(receipt)
    if not by_id:
        return dict(data)
    out = dict(data)
    for family in ("accounting", "authorization", "lifecycle", "economic"):
        rows = out.get(family)
        if not isinstance(rows, list):
            continue
        merged = []
        for row in rows:
            if not isinstance(row, dict):
                merged.append(row)
                continue
            row = dict(row)
            expr = by_id.get(_text(row.get("id")))
            if expr and not _text(row.get("expression")):
                row["expression"] = expr
            merged.append(row)
        out[family] = merged
    return out


def _receipt_expressions(receipt: object) -> dict[str, str]:
    """``{invariantId: expression}`` from an apply receipt. Never raises."""
    if not isinstance(receipt, dict):
        return {}
    out: dict[str, str] = {}
    for key in ("applied", "inserted"):
        for row in receipt.get(key) or []:
            if not isinstance(row, dict):
                continue
            inv_id = _text(row.get("invariantId"))
            expr = _text(row.get("expression"))
            if inv_id and expr:
                out.setdefault(inv_id, expr)
    proposals = receipt.get("proposals")
    if isinstance(proposals, dict):
        for inv_id, fields in proposals.items():
            if not isinstance(fields, dict):
                continue
            expr = _text(fields.get("expression"))
            if expr:
                out.setdefault(_text(inv_id), expr)
    return out


def from_p2_invariants(data: object) -> list[Candidate]:
    """p2 ``invariants.json`` — family-keyed lists, so there is no ``invariants`` key."""
    out: list[Candidate] = []
    if not isinstance(data, dict):
        return out
    for family in ("accounting", "authorization", "lifecycle", "economic"):
        for e in _entries(data, family):
            desc = _text(e.get("description"))
            if not desc:
                continue
            out.append(Candidate(
                description=desc,
                category=_text(e.get("category")) or family,
                expression=_text(e.get("expression")),
                evidence="source-derived",
                artifact="p2_threat_modeling/invariants.json",
                source_id=_text(e.get("id")),
                related=tuple(
                    r for r in (e.get("related") or []) if isinstance(r, str)),
            ))
    return out


def from_p4_untested(data: object) -> list[Candidate]:
    """p4 ``untested-invariants.json`` — recorded by a review lane, by hand.

    The ``expression`` is carried through. It used to be dropped on the floor
    here, which made the Phase-4 authoring cycle unreachable twice over: the
    field did not exist on the record, and this reader would not have read it if
    it had. A hand-recorded property is the best-evidenced statement in the
    pipeline short of a reproducing PoC, and it arrived at the harness generator
    as prose every time. (#3705)
    """
    return [
        Candidate(
            description=_text(e.get("description")),
            category=_text(e.get("category")),
            expression=_text(e.get("expression")),
            evidence="hand-recorded",
            artifact="p4_manual_review/untested-invariants.json",
            source_id=_text(e.get("id")),
            locus=_text(e.get("source")),
        )
        for e in _entries(data, "invariants")
        if _text(e.get("description"))
    ]


def from_p5_derivation(data: object) -> list[Candidate]:
    """p5 ``invariant-derivation.json`` — the one source that carries expressions."""
    return [
        Candidate(
            description=_text(e.get("description")) or _text(e.get("id")),
            category=_text(e.get("family")),
            expression=_text(e.get("expression")),
            evidence="source-derived",
            artifact="p5_dynamic_analysis/invariant-derivation.json",
            source_id=_text(e.get("id")),
            locus=_text(e.get("contract")),
        )
        for e in _entries(data, "candidateInvariants")
        if _text(e.get("description")) or _text(e.get("id"))
    ]


def from_p6_violated(data: object) -> list[Candidate]:
    """p6 validated findings — ``invariantViolated`` with a PoC that reproduces.

    The strongest evidence in the pipeline and previously unused by p5: the
    property is known false and a runnable test demonstrates it. Phase order is
    why it was missed — p6 runs after p5 — so these only appear on a re-run,
    which is exactly when they are wanted (a regression suite for the fix).
    """
    out: list[Candidate] = []
    for f in _entries(data, "findings"):
        statement = _text(f.get("invariantViolated"))
        if not statement:
            continue
        poc = f.get("poc")
        out.append(Candidate(
            description=statement,
            category=_text(f.get("classification")),
            evidence="proven-violable",
            artifact="p6_exploit_development/validated-findings.json",
            source_id=_text(f.get("id")),
            witness=_text(poc.get("file")) if isinstance(poc, dict) else "",
        ))
    return out


def from_temporal_invariants(data: object) -> list[Candidate]:
    """p5 ``temporal-invariants.json`` — the design-level properties, lowered (#3355).

    The design-vs-code edge. Without a declared consumer here the lowering would
    be another producer with no reader, which is the exact failure the whole
    model-checking track suffered (#3362). ``evidence`` travels through unchanged
    so a ``model-verified`` entry outranks a mechanically-derived one, and the
    handler-maintained ``aggregate`` recipe rides in the description because a
    temporal property with no ground expression still has to tell the harness
    author what to maintain.
    """
    out: list[Candidate] = []
    for e in _entries(data, "invariants"):
        desc = _text(e.get("description"))
        if not desc:
            continue
        aggregate = _text(e.get("aggregate"))
        out.append(Candidate(
            description=f"{desc} [{aggregate}]" if aggregate else desc,
            category=_text(e.get("kind")),
            expression=_text(e.get("expression")),
            evidence=_text(e.get("evidence")) or "design-stated",
            artifact="p5_dynamic_analysis/temporal-invariants.json",
            source_id=_text(e.get("id")),
            locus=_text(e.get("machine")),
        ))
    return out


#: A member call on ``target`` inside an expression or a ghost accessor.
_TARGET_MEMBER_RE = re.compile(r"\btarget\s*\.\s*([A-Za-z_]\w*)\s*\(")

#: How the target declares something an accessor may actually *call*. Only an
#: externally reachable declaration counts.
#:
#: The first cut also accepted a bare ``{name};``, which matched
#: ``mapping(address => uint256) timeHeld;`` **inside a struct** — a private
#: field with no getter — so the property bound to a member that cannot be
#: called at all, and the harness failed with a wrong-argument-count error one
#: layer further down. Visibility is what makes a member callable, so require
#: it. (#3313)
_DECLARED_RE = (
    r"function\s+{name}\s*\([^)]*\)[^;{{]*\b(?:public|external)\b",  # function
    r"\bpublic\b[^;()]*\b{name}\s*[;=]",           # public state variable
    r"mapping\s*\(.*?\)\s*public\s+{name}\s*[;=]",  # public mapping getter
)


def unbound_members(text: str, source_text: str) -> list[str]:
    """Members *text* calls on ``target`` that the sources never declare.

    ``regression_properties`` instantiates a structural family against the
    concatenated repo source and hands back ghost accessors, but nothing checked
    that the members those accessors call actually exist. On the reference target
    the ``fam-bounded-growth`` accessor calls ``target.getLeaderboardLength()``,
    which is declared **nowhere in the protocol** — so the property was reported
    ``machineCheckable`` and could not compile under any target typing.

    This is the same guard ``invariant_harness._uncallable_members`` applies to
    p2-derived expressions (#3301, after an ERC-4626 expression was emitted onto
    a contract implementing none of it and broke ``forge build`` for the whole
    repository). It was never applied to the regression path.

    Deliberately conservative, matching that precedent: demote only what is
    **provably absent** from every source. A member on a different-but-real
    contract still binds once the harness targets it, and demoting a genuinely
    checkable property would trade one silent wrongness for another. (#3313)
    """
    if not source_text:
        return []
    missing = []
    for name in sorted(set(_TARGET_MEMBER_RE.findall(text))):
        pattern = "|".join(p.format(name=re.escape(name)) for p in _DECLARED_RE)
        if not re.search(pattern, source_text, re.DOTALL):
            missing.append(name)
            continue
        # Existing is not the same as callable *as written*. On the reference
        # target `timeHeld` binds through IRCMarket, which declares it with two
        # parameters, while the generated accessor calls it with one — so the
        # property passed an existence check and then failed the build with
        # "Wrong argument count for function call: 1 arguments given but
        # expected 2". A call whose arity cannot match is not machine-checkable.
        want = declared_arity(source_text, name)
        got = call_arity(text, name)
        if want is not None and got is not None and want != got:
            missing.append(f"{name} (called with {got} arg(s), declared {want})")
    return missing


def _args_at_depth_zero(argstring: str) -> int:
    """Argument count for a call's parenthesised body."""
    body = argstring.strip()
    if not body:
        return 0
    depth = 0
    count = 1
    for ch in body:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            count += 1
    return count


def call_arity(text: str, member: str) -> int | None:
    """How many arguments *text* passes to ``target.<member>(…)``."""
    m = re.search(
        rf"\btarget\s*\.\s*{re.escape(member)}\s*\(", text)
    if not m:
        return None
    depth, start = 1, m.end()
    for i in range(start, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return _args_at_depth_zero(text[start:i])
    return None


def declared_arity(source_text: str, member: str) -> int | None:
    """Parameters *member* is declared with, or ``None`` when undeterminable.

    A public mapping's generated getter takes one argument per key, so
    ``mapping(uint256 => mapping(address => uint256)) public timeHeld`` is a
    two-argument getter.
    """
    fn = re.search(
        rf"function\s+{re.escape(member)}\s*\(([^)]*)\)", source_text)
    if fn:
        return _args_at_depth_zero(fn.group(1))
    # No `;` may fall between the mapping and its name, or the pattern spans
    # two declarations: `mapping(...) public routerBalances; IERC20 public
    # token;` then reported `token` as a one-key getter and demoted a property
    # that binds perfectly well.
    mp = re.search(
        rf"(mapping\s*\([^;]*?)\bpublic\s+{re.escape(member)}\s*[;=]",
        source_text)
    if mp:
        return mp.group(1).count("mapping")
    return None


def from_regression_properties(
    findings: object, source_text: str,
) -> list[Candidate]:
    """Confirmed p4 findings turned into properties that carry an *expression*.

    The one route in the pipeline that produces machine-checkable properties at
    any scale. Every other source states invariants as prose, so 983 p2
    invariants across 18 targets yielded 2 expressions; this maps a finding's
    mechanism onto a structural family already shipped in ``invariant_families``
    and instantiates it against the target, which is exactly what makes the
    property fail pre-fix and pass post-fix.

    It reached nothing before: the only caller was ``gen_invariants``, whose
    removal orphaned it. Wiring it here is what takes the reference target from
    1 encodable property to 3, and each of the three comes from a real finding
    rather than a generic token bound. (#3304, #3313)
    """
    from audit_core.phases.p5_dynamic_analysis.regression_properties import (
        regression_properties,
    )

    rows = findings.get("findings") if isinstance(findings, dict) else None
    rows = [f for f in rows if isinstance(f, dict)] if isinstance(rows, list) else []
    if not rows:
        return []
    props, _unmapped = regression_properties(rows, source_text)
    out: list[Candidate] = []
    for p in props:
        # An expression whose accessors call members the target never declares
        # is not machine-checkable, whatever the family says. Keep the property
        # as prose so the reviewer still sees it; drop the claim.
        probe = p.expression + "\n" + "\n".join(p.handler_accessors)
        missing = unbound_members(probe, source_text)
        out.append(Candidate(
            # Strip the per-finding prefix before it reaches the dedup key.
            # `regression_properties` prepends "Regression net for F-003 (…): "
            # to the family's own text, which made 40 findings that all map to
            # one solvency property look like 40 distinct invariants: the
            # descriptions differed only by the finding id. The ids are not
            # lost — every merged entry lists them in `sources`. (#3313)
            description=_REGRESSION_PREFIX_RE.sub(
                "", p.description or p.findingTitle).strip(),
            category=p.family,
            expression="" if missing else p.expression,
            # A property derived from a *confirmed* finding is as well-evidenced
            # as the pipeline gets: the finding is the witness.
            evidence="proven-violable",
            artifact="p4_manual_review/findings.json",
            source_id=p.findingId,
            witness=p.provenance,
            handler_accessors=() if missing else tuple(p.handler_accessors),
        ))
    return out


#: Artefacts whose entries are statements about an abstract MODEL rather than
#: predicates over the code. Kept in step with the harness generator's copy;
#: both answer the same question at their own end of the pipeline. (#3705)
DESIGN_LEVEL_ARTIFACTS = frozenset({
    "p5_dynamic_analysis/temporal-invariants.json",
})


def _no_expression_authored(entries: list[ConsolidatedInvariant]) -> int:
    """Expression-less entries that state a property about the CODE. (#3705)"""
    n = 0
    for e in entries:
        if e.machineCheckable:
            continue
        artifacts = {
            str(s.get("artifact") or "") for s in e.sources if isinstance(s, dict)
        }
        if not (artifacts and artifacts <= DESIGN_LEVEL_ARTIFACTS):
            n += 1
    return n


def _merge(into: ConsolidatedInvariant, cand: Candidate) -> None:
    """Fold *cand* into an entry that already matched its key."""
    into.sources.append({
        "artifact": cand.artifact, "id": cand.source_id, "evidence": cand.evidence,
    })
    if EVIDENCE_RANK.get(cand.evidence, 0) > EVIDENCE_RANK.get(into.evidence, 0):
        into.evidence = cand.evidence
        # The better-evidenced phrasing is the one worth reading.
        into.description = cand.description
    # A single expression anywhere makes the property machine-checkable, and a
    # later source must never blank one an earlier source supplied.
    if cand.expression and not into.expression:
        into.expression = cand.expression
    if cand.locus and not into.locus:
        into.locus = cand.locus
    if cand.witness and not into.witness:
        into.witness = cand.witness
    if cand.category and not into.category:
        into.category = cand.category
    if cand.related and not into.related:
        into.related = list(cand.related)
    for accessor in cand.handler_accessors:
        if accessor not in into.handlerAccessors:
            into.handlerAccessors.append(accessor)


def consolidate(candidates: list[Candidate]) -> list[ConsolidatedInvariant]:
    """Dedup *candidates* across artefacts and rank by evidence, then category."""
    merged: dict[str, ConsolidatedInvariant] = {}
    order: list[str] = []
    for cand in candidates:
        key = dedup_key(cand.description, cand.category)
        if not key:
            continue
        existing = merged.get(key)
        if existing is None:
            entry = ConsolidatedInvariant(
                id="",
                description=cand.description,
                category=cand.category,
                expression=cand.expression,
                evidence=cand.evidence,
                locus=cand.locus,
                witness=cand.witness,
                related=list(cand.related),
                handlerAccessors=list(cand.handler_accessors),
                sources=[{
                    "artifact": cand.artifact, "id": cand.source_id,
                    "evidence": cand.evidence,
                }],
            )
            merged[key] = entry
            order.append(key)
        else:
            _merge(existing, cand)

    entries = [merged[k] for k in order]
    entries.sort(key=lambda e: (
        -EVIDENCE_RANK.get(e.evidence, 0), e.category, e.description[:80],
    ))
    for i, entry in enumerate(entries, start=1):
        entry.id = f"INV-{i:03d}"
        entry.machineCheckable = bool(entry.expression)
        entry.sourceCount = len(entry.sources)
    return entries


# ── typed-model ordering and merge proposals (#3731) ────────────────────────
#
# The tier stays deterministic: it is how the property is KNOWN, and a model
# has no business promoting a source-derived guess over a proven-violable one.
# Inside a tier the order used to be the description's first 80 characters,
# which ranks by the alphabet. A per-entry Score replaces that key, for order
# only. And the same property arriving from p2 and p4 in different words was
# never merged (cross-source overlap measured zero at Jaccard 0.5), so a "same
# property?" Noul over each cross-source pair inside a contract records a merge
# PROPOSAL on both rows. Nothing is merged silently: over-merging two different
# properties would stop one of them being asserted at all.

#: Cross-source pairs asked about in one request per contract. Provisional:
#: a contract with more candidates than this sends its first pairs only.
MAX_SAME_PROPERTY_PAIRS = 60


def reorder_within_tiers(
    entries: list[ConsolidatedInvariant], scores: Mapping[str, tuple[float, dict]],
) -> list[ConsolidatedInvariant]:
    """*entries* re-ranked inside each evidence tier by *scores*. Pure.

    *scores* maps an entry's heuristic id to ``(normalized score, provenance)``.
    The tier is the first key and is never touched; an entry the model did not
    score keeps its heuristic place after the scored ones of its tier. Ids are
    re-issued in the new order, and each scored entry records the id it had
    under the heuristic order as ``heuristicValue``.
    """
    if not scores:
        return entries

    def key(e: ConsolidatedInvariant) -> tuple:
        hit = scores.get(e.id)
        return (
            -EVIDENCE_RANK.get(e.evidence, 0),
            0 if hit else 1,
            -(hit[0] if hit else 0.0),
            e.category, e.description[:80],
        )

    ranked = sorted(entries, key=key)
    for i, entry in enumerate(ranked, start=1):
        hit = scores.get(entry.id)
        if hit:
            entry.jev = {**entry.jev,
                         "order": {**hit[1], "heuristicValue": entry.id}}
        entry.id = f"INV-{i:03d}"
    return ranked


def _entry_record(entry: ConsolidatedInvariant) -> dict:
    return {"locus": entry.locus, "related": list(entry.related)}


def _source_artifacts(entry: ConsolidatedInvariant) -> frozenset[str]:
    return frozenset(
        str(s.get("artifact") or "") for s in entry.sources if isinstance(s, Mapping))


def same_property_pairs(
    entries: list[ConsolidatedInvariant],
) -> dict[str, list[tuple[int, int]]]:
    """Cross-source candidate pairs, grouped by the contract file. Pure.

    Only a pair whose entries came from different artefacts is a candidate:
    two statements from one artefact were already deduped against each other
    by that artefact's own producer.
    """
    from audit_core.phases.p5_dynamic_analysis.jev_dynamic import group_key

    groups: dict[str, list[int]] = {}
    for i, e in enumerate(entries):
        groups.setdefault(group_key(_entry_record(e)), []).append(i)
    out: dict[str, list[tuple[int, int]]] = {}
    for group, idx in groups.items():
        pairs = [
            (a, b) for n, a in enumerate(idx) for b in idx[n + 1:]
            if _source_artifacts(entries[a]) != _source_artifacts(entries[b])
        ][:MAX_SAME_PROPERTY_PAIRS]
        if pairs:
            out[group] = pairs
    return out


def jev_rank_and_pair(
    result: ConsolidatedInvariants, *, repo: Path | None, output_dir: Path | None,
) -> str:
    """Ask the 5.3 Score and "same property?" Nouls; fold them in. Shell.

    Returns the skip reason when the model did not run, in which case the
    artefact is left exactly as :func:`build` produced it.
    """
    from audit_core.phases.p5_dynamic_analysis import jev_dynamic as jd

    entries = list(result.invariants)
    if not entries:
        return ""
    base = "p5_dynamic_analysis/invariants-consolidated.json"
    proposals: list[dict] = []
    with jd.session(output_dir) as js:
        if not js.enabled:
            return js.skippedReason
        items = [
            (jd.record_state(repo, _entry_record(e), {
                "property": e.description, "category": e.category,
                "evidence": e.evidence, "expression": e.expression,
                "sources": [s.get("artifact") for s in e.sources if isinstance(s, Mapping)],
            }), {"priority": jd.FUZZ_PRIORITY})
            for e in entries
        ]
        results = js.ask_many(items, consumers=[
            f"{base}#invariants[{e.id}].order" for e in entries])
        scores = {}
        for e, res in zip(entries, results, strict=True):
            ans = res.get("priority")
            if ans is not None:
                scores[e.id] = (ans.normalized(), jd.stamp(
                    ans, answer=jd.FUZZ_PRIORITY.levels[ans.level()]))
        entries = reorder_within_tiers(entries, scores)
        for group, pairs in same_property_pairs(entries).items():
            involved = sorted({i for pair in pairs for i in pair})
            state = {"contract": group, "invariants": [
                {"id": entries[i].id, "description": entries[i].description,
                 "category": entries[i].category,
                 "sources": sorted(_source_artifacts(entries[i]))}
                for i in involved]}
            names = {f"{entries[a].id}~{entries[b].id}": (a, b) for a, b in pairs}
            res = js.ask(state, {
                name: jd.same_property_question(entries[a].id, entries[b].id)
                for name, (a, b) in names.items()},
                consumer=f"{base}#mergeProposals")
            for name, (a, b) in names.items():
                ans = res.get(name)
                if ans is None or not ans.holds(jd.SAME_PROPERTY_TAU):
                    continue
                prov = jd.stamp(ans)
                proposals.append({
                    "ids": [entries[a].id, entries[b].id],
                    "sources": [*entries[a].sources, *entries[b].sources],
                    **prov,
                })
                for i in (a, b):
                    entries[i].jev = {**entries[i].jev, "mergeProposals": [
                        *entries[i].jev.get("mergeProposals", []), prov["jevDecisionId"]]}
    result.invariants = entries
    result.mergeProposals = proposals
    return next((r.skippedReason for r in results if not r.answers), "")


def build(sources: Mapping[str, object]) -> ConsolidatedInvariants:
    """The pure core: upstream artefact dicts in, one consolidated artefact out."""
    candidates: list[Candidate] = []
    # First: the only source that yields expressions at any scale.
    candidates += from_regression_properties(
        sources.get("findings"), str(sources.get("source_text") or ""))
    candidates += from_p6_violated(sources.get("validated_findings"))
    candidates += from_p4_untested(sources.get("untested_invariants"))
    # The receipt's expressions are merged over the p2 records BEFORE the
    # candidates are built, so a write-back that regressed does not cost the
    # whole generated-suite lane. (#3506, #3526)
    candidates += from_p2_invariants(merge_expression_receipt(
        sources.get("invariants"), sources.get("invariant_expression_apply")))
    candidates += from_p5_derivation(sources.get("invariant_derivation"))
    candidates += from_temporal_invariants(sources.get("temporal_invariants"))

    entries = consolidate(candidates)

    by_evidence: dict[str, int] = {}
    for entry in entries:
        by_evidence[entry.evidence] = by_evidence.get(entry.evidence, 0) + 1
    by_source: dict[str, int] = {}
    for cand in candidates:
        by_source[cand.artifact] = by_source.get(cand.artifact, 0) + 1

    excluded = [
        {"artifact": artifact, "key": key, "reason": reason,
         "count": len(_entries(sources.get(_SOURCE_OF.get(artifact, ""), {}), key))}
        for artifact, key, reason in NOT_INVARIANT_SOURCES
    ]

    checkable = sum(1 for e in entries if e.machineCheckable)
    proven = by_evidence.get("proven-violable", 0)
    notes = ""
    # Flag a strict *minority*, not only zero — matching the precedent in
    # `invariant_harness._family_gap`. Requiring checkable == 0 let a single
    # trivial expression (1 of 133 on the reference run) mask a lane that
    # asserts nothing in practice.
    if entries and checkable * 2 < len(entries):
        notes = (
            f"only {checkable} of {len(entries)} consolidated invariant(s) "
            f"CLAIM a machine-checkable expression (verified by invariant_suite), "
            f"so a generated harness can "
            f"assert {'NOTHING' if not checkable else 'almost nothing'}. An "
            f"absence of fuzz violations is UNKNOWN, not clean. Author "
            f"`expression` on the best-evidenced entries first: the {proven} "
            f"proven-violable one(s) already have a PoC witness to encode "
            f"against, then the {by_evidence.get('hand-recorded', 0)} "
            f"hand-recorded one(s) a reviewer flagged as untested. "
            f"{_no_expression_authored(entries)} of the un-encoded entries "
            f"state a property about the CODE and are a closable gap "
            f"(invariant_expressions_prepare for p2, "
            f"untested_invariant_expressions_prepare for p4); the rest are "
            f"design-level model statements that were never code assertions."
        )

    return ConsolidatedInvariants(
        invariants=entries,
        totalCandidates=len(candidates),
        deduped=len(candidates) - len(entries),
        byEvidence=by_evidence,
        bySource=by_source,
        coverage={
            "total": len(entries),
            # CLAIMED, not verified: an expression exists. Whether it binds and
            # compiles against this target is decided by invariant_suite, which
            # reports `verifiedProperties`. Conflating the two is how #3301
            # reported 1 encodable when the truth was 0.
            "machineCheckableClaimed": checkable,
            "descriptiveOnly": len(entries) - checkable,
            # The two halves of `descriptiveOnly`, which need opposite actions.
            # A design-level model statement was never going to be a code
            # assertion and costs nothing; a property stated about the CODE with
            # no expression is a coverage hole somebody can close. Pooling them
            # under one label meant an auditor who trusted it discarded both,
            # and on the reference run the 20 in the second group held the
            # encodable forms of four confirmed findings. (#3705)
            "noExpressionAuthored": _no_expression_authored(entries),
            "notAStatePredicate": (
                len(entries) - checkable - _no_expression_authored(entries)),
            "provenViolable": proven,
            "regressionReady": sum(1 for e in entries if e.witness),
        },
        excluded=excluded,
        notes=notes,
    )


#: Which loader key holds each not-adopted artefact, for the ``excluded`` count.
_SOURCE_OF: dict[str, str] = {
    "p2_threat_modeling/assumption-liveness.json": "assumption_liveness",
    "p1_fingerprinting/composability-assumptions.json": "composability_assumptions",
    "p2_threat_modeling/expected-policies.json": "expected_policies",
}


def run_consolidate_invariants(
    repo: Path,
    sources: Mapping[str, object],
    *,
    output_dir: Path | None = None,
) -> ConsolidatedInvariants:
    """Shell: build the artefact from already-loaded upstream dicts.

    The consolidation is a pure function of the upstream artefacts; *repo* is
    read only to give the typed model an entry's code, when the key is set.
    """
    from audit_core.runner import log

    result = build(sources)
    # Tier membership stays deterministic; only the order inside a tier and a
    # merge proposal come from the model, and only when it ran. (#3731)
    skipped = jev_rank_and_pair(result, repo=repo, output_dir=output_dir)
    if skipped:
        log(PHASE, f"consolidated order kept its heuristic sort: {skipped}")
    log(PHASE, (
        f"consolidated {result.coverage['total']} invariant(s) from "
        f"{result.totalCandidates} candidate(s) across {len(result.bySource)} "
        f"artefact(s); {result.coverage['machineCheckableClaimed']} claiming a "
        f"machine-checkable expression, "
        f"{result.coverage['provenViolable']} proven violable"
    ))
    return result
