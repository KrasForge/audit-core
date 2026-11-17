"""Datalog-driven review-lane routing (p2 → p4) (#2073).

Phase 4 fans out to review lanes selected from what p1/p2 found. That routing was
procedural; expressing it as rules over fingerprint/threat *facts*
(``logic/rules/review_lanes.dl``) makes lane selection auditable — each selected
lane carries the signals that selected it (why-provenance) — and easy to extend
(add a rule, not a branch). :func:`signals_from_fingerprint` distills a
fingerprint/threat artifact into the ``signal(...)`` facts the rules consume, and
:func:`lane_routing_block` is the artifact-facing entry point a Phase-4 producer
records in ``review-prep.json`` so the selected lanes — and the signals behind
them — travel with the audit rather than living only in the reviewer's head.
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
#: ERCs/EIPs whose presence means an account-abstraction surface, normalised
#: to ``erc<NNNN>`` (``ERC-4337``, ``eip-7702`` and ``ERC4337`` all match).
_AA_ERCS = frozenset({"erc4337", "erc6900", "erc7579", "erc7702"})
#: Vocabulary specific to the AA standards, matched in the lowercased values.
_AA_TOKENS = (
    "erc-4337", "erc4337", "erc-7579", "erc7579", "erc-6900", "erc6900",
    "eip-7702", "eip7702", "useroperation", "validateuserop", "paymaster",
    "entrypoint",
)


def signals_from_fingerprint(fingerprint: dict, threat: dict | None = None) -> set[str]:
    """Distill the ``signal(...)`` set from a fingerprint (+ optional threat) artifact."""
    fp = fingerprint or {}
    th = threat or {}
    signals: set[str] = set()

    def _values(obj: object, out: list[str]) -> None:
        """Collect only the *values* of an artifact, never its key names."""
        if isinstance(obj, dict):
            for v in obj.values():
                _values(v, out)
        elif isinstance(obj, (list, tuple, set)):
            for v in obj:
                _values(v, out)
        elif isinstance(obj, str):
            out.append(obj)
        elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
            out.append(str(obj))

    def blob() -> str:
        """Lowercased text of every *value* in the two artifacts.

        Previously this `json.dumps`ed the whole objects, so **key names**
        were part of the haystack and declared-but-empty schema fields selected
        lanes on any target: `testScan.formalSpecs`/`specialistModule` contain
        "spec" → lane `spec-conformance`; threat-model's `accessControl` key →
        `privileged-role` → lane `access-control`; its `externalCalls`/`calls`
        keys satisfied `"external" in text and "call" in text` →
        `reentrancy-composition`. Three lanes were therefore selected for the
        *golden empty templates* — a target where nothing was found — and the
        module's advertised why-provenance attributed the choice to facts that
        came from empty scaffolding. (#2363)
        """
        parts: list[str] = []
        _values(fp, parts)
        _values(th, parts)
        return " ".join(parts).lower()

    text = blob()
    # Read the fields the real `models.Fingerprint` actually emits. `ercs`,
    # `standards`, `contracts`, `contractCount`, `usesOracle` and `hasSpec` are
    # on no model and in no golden artifact — the contract list lives at
    # `scope.contracts` and the ERC list at `ercsDetected` — so the `contracts`
    # signal never fired on real pipeline data, and with it the rule the ruleset
    # calls "the always-on default lane whenever there is code to review"
    # (`lane("business-logic") :- signal("contracts")`) could never fire. (#2365)
    raw_scope = fp.get("scope")
    scope: dict = raw_scope if isinstance(raw_scope, dict) else {}
    contracts = (
        fp.get("contracts")
        or fp.get("contractCount")
        or scope.get("contracts")
        or scope.get("sourceContracts")
    )
    ercs = {
        str(e).lower()
        for e in (
            fp.get("ercsDetected") or fp.get("ercs") or fp.get("standards") or []
        )
    }

    if contracts or ercs:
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
    # Account abstraction. Keyed on the standards' numbers and their own
    # vocabulary, never on generic words like "module" or "account", which
    # every target has. This used to have no fingerprint signal at all, so the
    # lane was reachable only through the typed model. (see review_lanes.dl)
    if _AA_ERCS & {e.replace("-", "").replace("eip", "erc") for e in ercs} or any(
            tok in text for tok in _AA_TOKENS):
        signals.add("account-abstraction")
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


# ── the p4 hand-off ─────────────────────────────────────────────────────
#
# The router had no artifact-facing half at all: nothing outside this module
# and its own tests called `route_from_artifacts`, so no audit ever recorded a
# `LaneDecision`, the routing rules were never evaluated on real pipeline data,
# and the p4 fan-out stayed procedural prose — the auditable why-provenance the
# module exists to provide was never realised. (That is also why #2363 and
# #2365 above survived: only synthetic inputs ever reached the distiller.)
# `lane_routing_block` is the shape a Phase-4 producer records under
# `LANE_ROUTING_KEY` in `review-prep.json`, so a reviewer reads each selected
# lane next to the signals that selected it. (#2415)

LANE_ROUTING_KEY = "laneRouting"


def _routing_skip(reason: str) -> dict:
    """A ``laneRouting`` block for routing that did not run, carrying why. (#2415)"""
    return {"signals": [], "lanes": [], "skippedReason": reason}


def lane_routing_block(
    fingerprint: dict | None,
    threat: dict | None = None,
    *,
    output_dir=None,
) -> dict:
    """The ``laneRouting`` block for ``review-prep.json``.

    Carries the distilled ``signals``, one ``{lane, because}`` entry per selected
    lane, and a ``skippedReason`` that is empty exactly when routing was actually
    evaluated. Empty ≠ clean applies to lane selection too: handed no p1/p2
    artifact the router selects nothing, and a bare empty ``lanes`` list would
    tell a p4 reader "no review lane applies to this target" — the opposite of
    the truth, which is that lane selection never ran. A ruleset/engine failure
    degrades the same way instead of taking the phase down with it; a lane hint
    is not worth failing an audit over. (#2415)
    """
    fp = fingerprint or {}
    th = threat or {}
    if not fp and not th:
        return _routing_skip(
            "no fingerprint/threat-model artifact available. Review lanes were "
            "not routed (an empty lane list here is 'not evaluated', not "
            "'no lane applies')"
        )
    try:
        signals = signals_from_fingerprint(fp, th)
        decisions = route_lanes(signals)
    except Exception as exc:  # ruleset missing/malformed, engine failure
        return _routing_skip(f"review-lane routing failed: {exc}")
    block: dict = {
        "signals": sorted(signals),
        "lanes": [d.to_dict() for d in decisions],
        "skippedReason": "",
    }
    # The substring distiller decides from words in the artifact values, so a
    # lane whose surface the target has but whose keyword it never spells is
    # never routed. With the typed model on, one Noul per lane over the
    # fingerprint adds a `model:<lane>` signal on a confident yes. The rules
    # are monotone in the signal set, so a lane the distiller selected is
    # never removed, and the distilled signals stay as `heuristicValue`.
    # (#3856)
    from audit_core.phases.p4_manual_review import jev_review

    extra, records = jev_review.lane_signals(
        fp, th, {d.lane for d in decisions}, output_dir=output_dir)
    if records:
        block["jev"] = {"lanes": records, "heuristicValue": sorted(signals)}
    if extra:
        try:
            decisions = route_lanes(signals | extra)
        except Exception:  # noqa: BLE001 - keep the distiller's routing
            return block
        block["signals"] = sorted(signals | extra)
        block["lanes"] = [d.to_dict() for d in decisions]
    return block
