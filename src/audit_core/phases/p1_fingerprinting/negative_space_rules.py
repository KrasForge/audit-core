"""Phase 1 — Negative-space detection as declarative closed-world rules (#1990).

A declarative re-expression of the ``value_flow_completeness`` (#1980) templates —
sink-no-drain, lock-never-cleared, write-only-mapping — whose defect is the
*absence* of a mechanism. "No draining function exists" is exactly Datalog's
negation-as-failure (``not has_drain(N)``), so the templates move from imperative
``if not …: continue`` control flow into the editable
``logic/rules/negative_space.dl`` ruleset. Adding a missing-mechanism template
(e.g. required-post-condition-not-performed) becomes adding a rule.

Facts come from the value-flow graph; the intent signal (#1979) suppresses
deliberate sinks. Output reuses the #1980 :class:`NegativeSpaceFinding` shape, so
this is a drop-in alternative producer, and each finding carries the sites that
credited it (why-provenance, #1989).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from audit_core.logic import Datalog
from audit_core.logic.rules import load as load_ruleset
from audit_core.models import NegativeSpaceFinding

RULESET = "negative_space"

_TEMPLATE_SEVERITY: dict[str, tuple[str, str]] = {
    "sink-no-drain": ("high", "low"),
    "lock-never-cleared": ("high", "low"),
    "write-only-mapping": ("medium", "low"),
}


@dataclass
class NegativeSpaceFacts:
    """The value-flow facts the rules reason over (each row is a fact tuple)."""

    inflow: list[tuple[str, str]] = field(default_factory=list)       # (node, site)
    outflow: list[tuple[str, str]] = field(default_factory=list)      # (node, site)
    intentional_sink: list[str] = field(default_factory=list)         # node
    sets_lock: list[tuple[str, str]] = field(default_factory=list)    # (site, lock)
    clears_lock: list[tuple[str, str]] = field(default_factory=list)  # (site, lock)
    writes: list[tuple[str, str]] = field(default_factory=list)       # (site, mapping)
    reads: list[tuple[str, str]] = field(default_factory=list)        # (site, mapping)


def _engine(facts: NegativeSpaceFacts) -> Datalog:
    eng = Datalog().add_rules(load_ruleset(RULESET))
    for node, site in facts.inflow:
        eng.add_fact("inflow", (node, site))
    for node, site in facts.outflow:
        eng.add_fact("outflow", (node, site))
    for node in facts.intentional_sink:
        eng.add_fact("intentional_sink", (node,))
    for site, lock in facts.sets_lock:
        eng.add_fact("sets_lock", (site, lock))
    for site, lock in facts.clears_lock:
        eng.add_fact("clears_lock", (site, lock))
    for site, mp in facts.writes:
        eng.add_fact("writes", (site, mp))
    for site, mp in facts.reads:
        eng.add_fact("reads", (site, mp))
    return eng


def derive_negative_space(facts: NegativeSpaceFacts) -> list[NegativeSpaceFinding]:
    """Derive the negative-space findings for *facts*, declaratively.

    Returns findings (and, with ``intentSuppressed=True``, the deliberate sinks a
    policy marks) in the #1980 shape. Each ``sink-no-drain`` finding lists the
    inflow sites that credited the node — its provenance.
    """
    model = _engine(facts).run()
    inflow_sites: dict[str, list[str]] = {}
    for node, site in facts.inflow:
        inflow_sites.setdefault(node, []).append(site)

    findings: list[NegativeSpaceFinding] = []

    for (raw,) in model.query("sink_no_drain"):
        n = str(raw)
        credits = sorted(set(inflow_sites.get(n, [])))
        sev, conf = _TEMPLATE_SEVERITY["sink-no-drain"]
        findings.append(NegativeSpaceFinding(
            template="sink-no-drain", node=n, inflows=credits, outflows=[],
            severity=sev, confidence=conf,
            rationale=(
                f"'{n}' is credited by {credits} but no site anywhere in scope "
                f"drains it (no decrement, reset, delete, or transfer). If the "
                f"value is meant to be recoverable this is a permanent fund lock; "
                f"confirm recoverability."),
        ))

    for (raw,) in model.query("suppressed_sink"):
        n = str(raw)
        credits = sorted(set(inflow_sites.get(n, [])))
        sev, conf = _TEMPLATE_SEVERITY["sink-no-drain"]
        findings.append(NegativeSpaceFinding(
            template="sink-no-drain", node=n, inflows=credits, outflows=[],
            severity=sev, confidence=conf, intentSuppressed=True,
            rationale=(
                f"'{n}' has no drain, but a documented policy marks it an "
                f"intentional sink (burn/donation/protocol-owned) — surfaced as "
                f"suppressed, confirm the policy is authoritative."),
        ))

    for (lock,) in model.query("lock_never_cleared"):
        sev, conf = _TEMPLATE_SEVERITY["lock-never-cleared"]
        findings.append(NegativeSpaceFinding(
            template="lock-never-cleared", node=str(lock), severity=sev,
            confidence=conf,
            rationale=(
                f"toggle flag '{lock}' is set but never reset/deleted anywhere in "
                f"scope — a path that sets it and reverts/returns before clearing "
                f"leaves it stuck, a permanent lock/freeze. Confirm every set has a "
                f"matching clear."),
        ))

    for (mp,) in model.query("write_only_mapping"):
        sev, conf = _TEMPLATE_SEVERITY["write-only-mapping"]
        findings.append(NegativeSpaceFinding(
            template="write-only-mapping", node=str(mp), severity=sev,
            confidence=conf,
            rationale=(
                f"mapping '{mp}' is written but never read on any key anywhere in "
                f"scope — a dead write, often a mis-keyed accounting bug. Confirm "
                f"the intended reader exists and uses the same key."),
        ))

    findings.sort(key=lambda f: (f.template, f.node))
    return findings
