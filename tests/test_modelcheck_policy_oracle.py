"""Model as intended-policy oracle for the p4 spec-conformance lane (#2086)."""

from __future__ import annotations

from audit_core.modelcheck.policy_oracle import (
    check_conformance,
    conforms,
    divergences_by_scenario,
)


class TestConformance:
    def test_matching_policy_conforms(self):
        model = {"redeem": {"payTo": "caller", "amount": 100}}
        impl = {"redeem": {"payTo": "caller", "amount": 100}}
        assert conforms(model, impl)
        assert check_conformance(model, impl) == []

    def test_wrong_party_divergence(self):
        # The classic wrong-policy bug: loss/reward to the wrong party.
        model = {"redeem": {"payTo": "caller"}}
        impl = {"redeem": {"payTo": "protocol"}}  # implements the wrong policy
        divs = check_conformance(model, impl)
        assert len(divs) == 1
        d = divs[0]
        assert d.field == "payTo" and d.expected == "caller" and d.actual == "protocol"
        assert not conforms(model, impl)

    def test_wrong_amount_basis(self):
        model = {"reward": {"basis": "shares"}}
        impl = {"reward": {"basis": "assets"}}
        assert any(d.field == "basis" for d in check_conformance(model, impl))

    def test_missing_field_is_divergence(self):
        model = {"s": {"fee": 5}}
        impl = {"s": {}}
        divs = check_conformance(model, impl)
        assert divs[0].actual == "<missing>"

    def test_unshared_scenario_skipped(self):
        model = {"only_model": {"x": 1}}
        impl = {"only_impl": {"y": 2}}
        assert check_conformance(model, impl) == []  # no ground truth to compare


class TestGrouping:
    def test_group_by_scenario(self):
        model = {"a": {"x": 1, "y": 2}, "b": {"z": 3}}
        impl = {"a": {"x": 9, "y": 8}, "b": {"z": 3}}
        grouped = divergences_by_scenario(check_conformance(model, impl))
        assert set(grouped) == {"a"}
        assert len(grouped["a"]) == 2

    def test_to_dict(self):
        model = {"s": {"f": 1}}
        impl = {"s": {"f": 2}}
        d = check_conformance(model, impl)[0].to_dict()
        assert set(d) == {"scenario", "field", "expected", "actual"}
