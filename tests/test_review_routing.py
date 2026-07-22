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
