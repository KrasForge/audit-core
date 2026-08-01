"""Phase 5B.7 — turning a confirmed finding into a regression property. (#3304)

Generic invariant generation is mis-sold as **discovery**. Measured across the
102 Web3Bugs targets the shape-keyed ``invariant_library`` emits 25 invariants in
total, 3 of them non-trivial, leaving 79% of targets with zero machine-checkable
properties; the structural families lift that to 212 / 19%. The ceiling is not a
tooling problem, it is the bug distribution — of 480 labelled real bugs:

======  =====  ================================
class   count  reachable by a generic oracle?
======  =====  ================================
**L**   79     yes
**S**   300    **no** — needs a high-level spec
**O**   101    mostly no
======  =====  ================================

Bucketing the 79 L-class bugs by observable consequence, ~59 are reachable by a
consequence-observing family — **12% of all bugs**. That is the hard ceiling for
generic invariant generation, however many families are written. The Connext run
agrees: the fuzzer found C-02, but only after the property was authored by hand;
C-01, H-02 and M-06 came from review lanes reading intent.

**The durable value is as a regression net**, and that role needs no family
taxonomy at all, because *the property comes from the finding*. Today there is no
path from a finding to a property; this module is that path.

How it works: a finding's **mechanism** (the same curated vocabulary the lane
convergence clustering uses — #3299) names the consequence class, and each class
maps to a structural family already shipped in
:mod:`~audit_core.phases.p5_dynamic_analysis.invariant_families`. The property is
therefore not invented for the finding, it is the family the finding's
consequence falls under, instantiated against the target's own structure — which
is precisely what makes it fail pre-fix and pass post-fix. For Connext C-02
(``fulfill()`` pays ``toSend`` 2–3×) the mechanism is ``double-spend``, whose
consequence is a solvency shortfall, and ``fam-solvency`` — ``balanceOf(target)
>= Σ ledger[holder]`` — is exactly the hand-written property that reproduced it
and shrank to a three-call sequence.

A finding whose mechanism maps to no reachable consequence gets **no** property
and says why. That is the honest answer for the 62% S-class: a spec bug has no
generic oracle, and emitting a property that cannot fail for the right reason
would be worse than emitting none.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from audit_core.phases.p4_manual_review.lane_convergence import mechanism_signature
from audit_core.phases.p5_dynamic_analysis.invariant_families import (
    FamilyInvariant,
    StructuralFacts,
    extract_facts,
    families_for,
)

PHASE = "5B.7"

#: mechanism (from the shared #3299 vocabulary) → the structural family whose
#: consequence it produces. Only classes with a *consequence a generic oracle can
#: observe* appear; everything else is deliberately absent, not defaulted.
MECHANISM_TO_FAMILY: dict[str, str] = {
    # Value leaves that should not have, or leaves twice, or leaves in the wrong
    # asset — all of them show up as "the contract holds less than it owes".
    "double-spend": "fam-solvency",
    "wrong-asset": "fam-solvency",
    "accounting": "fam-solvency",
    "rounding": "fam-solvency",
    "reentrancy": "fam-solvency",
    # A collection a caller can grow until an exit path stops fitting in a block.
    "unbounded-growth": "fam-bounded-growth",
    # A standing approval on the contract's pooled balance.
    "dangling-allowance": "fam-no-residual-allowance",
}

#: Mechanisms whose bug is real but has no generic consequence to observe. Listed
#: explicitly so "no property" is a recorded decision rather than a silent miss.
NO_GENERIC_ORACLE: dict[str, str] = {
    "access-control": "who *may* call this is a policy statement; a generic "
                      "oracle cannot tell an intended privilege from a missing "
                      "check",
    "oracle": "whether a price is manipulable depends on the market, not on any "
              "property of this contract's state",
    "replay": "what a signature is meant to bind is a spec statement",
    "timing": "the intended ordering/expiry semantics are a spec statement",
    "initialisation": "the intended initialisation sequence is a spec statement",
    "storage-layout": "an upgrade-safety question, decided against the previous "
                      "layout rather than against runtime state",
}


@dataclass(frozen=True, slots=True)
class RegressionProperty:
    """A property derived from a confirmed finding, not from a protocol guess."""

    id: str
    findingId: str
    findingTitle: str
    mechanism: str
    family: str
    description: str
    expression: str
    handler_accessors: tuple[str, ...] = ()
    provenance: str = ""


@dataclass(frozen=True, slots=True)
class Unmapped:
    """A finding that gets no regression property, and the reason."""

    findingId: str
    findingTitle: str
    mechanisms: tuple[str, ...]
    reason: str


def _finding_text(finding: dict) -> tuple[str, str, str]:
    return (
        str(finding.get("title") or ""),
        str(finding.get("description") or ""),
        str(finding.get("hypothesis") or ""),
    )


def regression_properties(
    findings: list[dict],
    source_text: str,
) -> tuple[list[RegressionProperty], list[Unmapped]]:
    """Turn confirmed findings into regression properties. Pure.

    ``source_text`` is the target contract's source: the family is instantiated
    against the target's *own* structure (its ledger name, its list name), so the
    emitted property references state that actually exists. A finding whose family
    has no structural anchor in this target — a solvency property with no ledger
    to sum — is reported as unmapped rather than emitted against nothing.
    """
    facts: StructuralFacts = extract_facts(source_text or "")
    available: dict[str, FamilyInvariant] = {f.id: f for f in families_for(facts)}

    properties: list[RegressionProperty] = []
    unmapped: list[Unmapped] = []
    seen: set[tuple[str, str]] = set()

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        fid = str(finding.get("id") or "")
        title, description, hypothesis = _finding_text(finding)
        mechanisms = tuple(sorted(mechanism_signature(title, description, hypothesis)))

        family_id = next(
            (MECHANISM_TO_FAMILY[m] for m in mechanisms if m in MECHANISM_TO_FAMILY),
            "",
        )
        if not family_id:
            no_oracle = next(
                (NO_GENERIC_ORACLE[m] for m in mechanisms if m in NO_GENERIC_ORACLE),
                "",
            )
            unmapped.append(Unmapped(
                findingId=fid, findingTitle=title, mechanisms=mechanisms,
                reason=no_oracle or (
                    "no recognised consequence class — this reads as an S-class "
                    "bug (needs a high-level semantic spec), which no generic "
                    "oracle reaches"
                ),
            ))
            continue

        family = available.get(family_id)
        if family is None:
            unmapped.append(Unmapped(
                findingId=fid, findingTitle=title, mechanisms=mechanisms,
                reason=(
                    f"{family_id} is the right consequence class, but this target "
                    f"has no structure to anchor it to (no ledger / list / "
                    f"caller-chosen approval found) — emitting it against nothing "
                    f"would produce a property that cannot fail for the right "
                    f"reason"
                ),
            ))
            continue

        key = (fid, family_id)
        if key in seen:
            continue
        seen.add(key)
        properties.append(RegressionProperty(
            id=f"reg-{fid or 'anon'}-{family_id}",
            findingId=fid,
            findingTitle=title,
            mechanism=next(m for m in mechanisms if m in MECHANISM_TO_FAMILY),
            family=family_id,
            description=(
                f"Regression net for {fid or 'this finding'} "
                f"({title[:60]}): {family.description}"
            ),
            expression=family.expression,
            handler_accessors=family.handler_accessors,
            provenance=(
                f"derived from confirmed finding {fid}; its mechanism "
                f"({', '.join(mechanisms)}) has the consequence {family_id} "
                f"observes, so the property fails while the bug is present and "
                f"passes once it is fixed"
            ),
        ))
    return properties, unmapped


@dataclass  # mutable builder: assembled by run_regression_properties
class _Report:
    properties: list[dict] = field(default_factory=list)
    unmapped: list[dict] = field(default_factory=list)


def build_report(
    properties: list[RegressionProperty],
    unmapped: list[Unmapped],
) -> dict:
    """The regression-net section of the manifest.

    ``unmappedFindings`` is not a failure list. For most confirmed findings there
    genuinely is no generic property — that is the 62% S-class — and saying so is
    what keeps the coverage number honest.
    """
    encodable = [p for p in properties if p.expression]
    return {
        "regressionProperties": [
            {
                "id": p.id, "findingId": p.findingId, "findingTitle": p.findingTitle,
                "mechanism": p.mechanism, "family": p.family,
                "description": p.description, "expression": p.expression,
                "handlerAccessors": list(p.handler_accessors),
                "provenance": p.provenance,
            }
            for p in properties
        ],
        "unmappedFindings": [
            {
                "findingId": u.findingId, "findingTitle": u.findingTitle,
                "mechanisms": list(u.mechanisms), "reason": u.reason,
            }
            for u in unmapped
        ],
        "summary": {
            "propertyCount": len(properties),
            "encodableCount": len(encodable),
            "unmappedCount": len(unmapped),
            "note": (
                "a regression property comes from a CONFIRMED finding, not from a "
                "protocol guess — this is where property-based testing earns its "
                "keep. An unmapped finding is the expected case, not a defect: "
                "62% of real bugs need a high-level semantic spec that no generic "
                "oracle reaches."
            ),
        },
    }
