"""Datalog-driven review-lane routing (p2 → p4) (#2073).

Phase 4 fans out to review lanes selected from what p1/p2 found. That routing was
procedural; expressing it as rules over fingerprint/threat *facts*
(``logic/rules/review_lanes.dl``) makes lane selection auditable — each selected
lane carries the signals that selected it (why-provenance) — and easy to extend
(add a rule, not a branch). :func:`signals_from_fingerprint` distills a
fingerprint/threat artifact into the ``signal(...)`` facts the rules consume.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.logic import Datalog
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset

RULESET = "review_lanes"


@dataclass(frozen=True, slots=True)
class LaneDecision:
    """A review lane that should run, and the signals that selected it."""

    lane: str
    because: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"lane": self.lane, "because": list(self.because)}


def route_lanes(signals: set[str]) -> list[LaneDecision]:
    """Run the routing rules over *signals* and return the selected lanes."""
    engine = Datalog().add_rules(load_ruleset(RULESET))
    for s in sorted(signals):
        engine.add_fact("signal", (s,))
    model = engine.run(provenance=True)
    decisions: list[LaneDecision] = []
    for (lane,) in model.query("lane"):
        why = leaf_facts(model.why("lane", (lane,)))
        decisions.append(LaneDecision(str(lane), tuple(why)))
    decisions.sort(key=lambda d: d.lane)
    return decisions


# Fingerprint/threat fields → routing signals. Each entry is a
# (signal, predicate-over-the-artifact) the distiller checks.
def signals_from_fingerprint(fingerprint: dict, threat: dict | None = None) -> set[str]:
    """Distill the ``signal(...)`` set from a fingerprint (+ optional threat) artifact."""
    fp = fingerprint or {}
    th = threat or {}
    signals: set[str] = set()

    def blob() -> str:
        import json
        return (json.dumps(fp) + json.dumps(th)).lower()

    text = blob()
    ercs = {str(e).lower() for e in (fp.get("ercs") or fp.get("standards") or [])}

    if fp.get("contracts") or fp.get("contractCount") or ercs:
        signals.add("contracts")
    if "oracle" in text or fp.get("usesOracle"):
        signals.add("oracle")
    if "amm" in text or "uniswap" in text or "curve" in text or "swap" in text:
        signals.add("amm")
    if "external" in text and "call" in text:
        signals.add("external-call")
    if "callback" in text or "hook" in text:
        signals.add("callback")
    if fp.get("upgradeModel") not in (None, "", "immutable") or "proxy" in text or "upgradeable" in text:
        signals.add("upgradeable")
    if "delegatecall" in text:
        signals.add("delegatecall")
    if "bridge" in text:
        signals.add("bridge")
    if "layerzero" in text or "ccip" in text or "cross-chain" in text or "crosschain" in text:
        signals.add("cross-chain-messaging")
    if "auction" in text:
        signals.add("auction")
    if "liquidat" in text:
        signals.add("liquidation")
    if "erc4626" in ercs or "erc-4626" in text or "4626" in text:
        signals.add("erc4626")
    if "fee" in text:
        signals.add("fees")
    if "share" in text:
        signals.add("shares")
    if "role" in text or "owner" in text or "onlyowner" in text or "access" in text:
        signals.add("privileged-role")
    if fp.get("hasSpec") or "spec" in text:
        signals.add("spec")
    return signals


def route_from_artifacts(fingerprint: dict, threat: dict | None = None) -> list[LaneDecision]:
    """Distill signals from the artifacts and route the review lanes."""
    return route_lanes(signals_from_fingerprint(fingerprint, threat))
