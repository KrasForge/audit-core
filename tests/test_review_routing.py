"""Datalog-driven review-lane routing (p2 → p4) (#2073)."""

from __future__ import annotations

from audit_core.review_routing import (
    route_from_artifacts,
    route_lanes,
    signals_from_fingerprint,
)


def _lanes(signals):
    return {d.lane for d in route_lanes(set(signals))}


class TestRouting:
    def test_oracle_selects_oracle_pricing(self):
        assert "oracle-pricing" in _lanes({"oracle"})

    def test_amm_selects_oracle_and_mev(self):
        lanes = _lanes({"amm"})
        assert {"oracle-pricing", "mev-ordering"} <= lanes

    def test_upgradeable_selects_upgradeability(self):
        assert "upgradeability" in _lanes({"upgradeable"})

    def test_bridge_selects_cross_chain(self):
        assert "cross-chain" in _lanes({"bridge"})

    def test_contracts_always_gets_business_logic(self):
        assert "business-logic" in _lanes({"contracts"})

    def test_no_signals_no_lanes(self):
        assert route_lanes(set()) == []


class TestProvenance:
    def test_decision_carries_selecting_signal(self):
        decisions = route_lanes({"oracle"})
        oracle = next(d for d in decisions if d.lane == "oracle-pricing")
        assert any("oracle" in fact for fact in oracle.because)

    def test_to_dict(self):
        d = route_lanes({"bridge"})[0].to_dict()
        assert set(d) == {"lane", "because"}


class TestSignalDistillation:
    def test_signals_from_fingerprint_erc4626(self):
        # NOTE (#2365): this is a hand-invented shape the pipeline never
        # produces — the real Fingerprint carries scope.contracts /
        # ercsDetected. The legacy keys are still read as aliases, so this
        # remains valid coverage of that tolerance; the real-model path is
        # pinned by test_business_logic_lane_fires_on_a_real_fingerprint.
        fp = {"contracts": ["Vault"], "ercs": ["ERC4626"], "usesOracle": True}
        signals = signals_from_fingerprint(fp)
        assert {"erc4626", "oracle", "contracts"} <= signals

    def test_upgrade_model_signal(self):
        fp = {"upgradeModel": "transparent-proxy", "contracts": ["P"]}
        assert "upgradeable" in signals_from_fingerprint(fp)

    def test_immutable_is_not_upgradeable(self):
        fp = {"upgradeModel": "immutable", "contracts": ["C"]}
        assert "upgradeable" not in signals_from_fingerprint(fp)

    def test_end_to_end_routing_from_artifacts(self):
        fp = {"contracts": ["Vault"], "ercs": ["ERC4626"], "notes": "uses a bridge"}
        lanes = {d.lane for d in route_from_artifacts(fp)}
        assert {"accounting", "cross-chain", "business-logic"} <= lanes


# ── #2363 / #2365 — lane routing must read values, and the real fields ──


def test_empty_golden_templates_select_no_lanes() -> None:
    """#2363: `blob()` json.dumps'ed the whole artifacts, so **key names** were
    part of the haystack and declared-but-empty schema fields selected lanes on
    every target: `formalSpecs`/`specialistModule` → "spec" → spec-conformance;
    `accessControl` → privileged-role → access-control; `externalCalls`/`calls`
    → reentrancy-composition. Three lanes were chosen for a target where
    nothing was found."""
    import json as _json
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent / "src" / "audit_core" / "json"
    fp = _json.loads((root / "p1_fingerprinting" / "fingerprint.json").read_text())
    th = _json.loads((root / "p2_threat_modeling" / "threat-model.json").read_text())

    assert signals_from_fingerprint(fp) == set()
    assert signals_from_fingerprint(fp, th) == set()
    assert [d.lane for d in route_from_artifacts(fp, th)] == []


def test_business_logic_lane_fires_on_a_real_fingerprint() -> None:
    """#2365: the `contracts` signal gated on `fp.get("contracts")` /
    `contractCount` / `ercs` / `standards` — none of which the real
    `models.Fingerprint` emits (the contract list lives at `scope.contracts`,
    the ERC list at `ercsDetected`). So the rule the ruleset calls "the
    always-on default lane whenever there is code to review" could never
    fire."""
    from audit_core.models import Fingerprint

    fp = Fingerprint()
    fp.scope.contracts = ["Vault.sol", "Router.sol"]
    fp.ercsDetected = ["ERC20", "ERC4626"]
    fp.category = "lending"

    signals = signals_from_fingerprint(fp.to_dict())
    assert "contracts" in signals, signals
    assert "business-logic" in [d.lane for d in route_from_artifacts(fp.to_dict())]


def test_values_not_key_names_drive_signals() -> None:
    # A value mentioning an oracle routes; a *key* named for one does not.
    assert "oracle" in signals_from_fingerprint({"category": "chainlink oracle feed"})
    assert "oracle" not in signals_from_fingerprint({"oracleRisks": []})
