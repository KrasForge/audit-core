"""One resolver for the phase-6 economics parameters (#3436, #3435).

Phase 6 has three economics tools whose docstrings all promise the same
`scope.economics` block and which each read a different, incompatible set of
locations. An auditor who supplied economics in the documented place got one
tool that half-read it, one that ignored it, and no diagnostic from either.
"""

from __future__ import annotations

from audit_core.phases.p6_exploit_development.economics_scope import (
    parse_usd,
    resolve_value_at_risk,
)


class TestOneEconomicsResolver:
    """#3436 — three tools read value-at-risk from three incompatible places."""

    def test_the_documented_economics_block_is_read(self):
        got = resolve_value_at_risk({"economics": {"tvlUsd": 1_000_000}})
        assert got.known and got.usd == 1_000_000.0
        assert got.source == "economics.tvlUsd"

    def test_custodied_value_is_an_alias_of_tvl(self):
        # profitability_ledger's name and economic_modeling's name for the same
        # number, so an auditor who picks either gets both tools.
        assert resolve_value_at_risk(
            {"economics": {"custodiedValueUsd": 5}}).usd == 5.0
        assert resolve_value_at_risk({"economics": {"tvl": "$5M"}}).usd == 5_000_000.0

    def test_every_legacy_location_still_resolves(self):
        for scope, expected in (
            ({"tvl": "$1M"}, 1_000_000.0),
            ({"valueAtRisk": 250}, 250.0),
            ({"scope": {"tvl": "$2M"}}, 2_000_000.0),
            ({"target": {"tvl": "$3M"}}, 3_000_000.0),
            ({"chains": [{"name": "eth", "tvl": "$4M"}]}, 4_000_000.0),
        ):
            assert resolve_value_at_risk(scope).usd == expected, scope

    def test_the_economics_block_wins(self):
        got = resolve_value_at_risk({"economics": {"tvlUsd": 7}, "tvl": "$1M"})
        assert got.usd == 7.0

    def test_a_block_that_names_nothing_useful_is_flagged(self):
        got = resolve_value_at_risk(
            {"economics": {"gasPriceGwei": 30, "ethPriceUsd": 3000}})
        assert not got.known
        assert "gasPriceGwei" in got.limitation
        assert "custodiedValueUsd" in got.limitation

    def test_no_economics_at_all_is_silent(self):
        got = resolve_value_at_risk({})
        assert not got.known and got.limitation == ""

    def test_zero_is_a_number_and_absent_is_not(self):
        # The distinction the whole module exists for: coercing "nobody said"
        # to 0 on the profit side turns an unknown into evidence of safety.
        assert resolve_value_at_risk({"economics": {"tvlUsd": 0}}).known is True
        assert resolve_value_at_risk({"economics": {"tvlUsd": None}}).known is False
        assert parse_usd("") is None
        assert parse_usd("not a number") is None
        assert parse_usd(True) is None

    def test_malformed_input_does_not_crash(self):
        for bad in (None, [], "nope", {"economics": "nope"}, {"chains": "nope"}):
            assert resolve_value_at_risk(bad).known is False
