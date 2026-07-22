"""Type-checked SpecIR emit — resolve accessors against real getters (#2065)."""

from __future__ import annotations

from audit_core.specir import ge, get, land, old
from audit_core.specir_resolve import (
    check_emittable,
    getters_from_sources,
    resolve,
    resolve_against_sources,
)

# The target: totalAssets is a public getter (function), owner is a public state
# var (implicit getter). totalBorrows is INTERNAL — not a getter (the #1803 bug).
TARGET = """
contract Vault {
    address public owner;
    uint256 internal totalBorrows;

    function totalAssets() external view returns (uint256) { return 1; }
    function _helper() internal view returns (uint256) { return 2; }
}
"""
SOURCES = [("Vault.sol", TARGET)]

GOOD = ge(get("Vault", "totalAssets"), old(get("Vault", "totalAssets")))
GOOD_STATEVAR = ge(get("Vault", "owner"), get("Vault", "owner"))
# References totalBorrows() — an internal member, not a getter → the build-break class.
BAD = ge(get("Vault", "totalAssets"), get("Vault", "totalBorrows"))


class TestGetterSet:
    def test_public_function_and_state_var_are_getters(self):
        getters = getters_from_sources(SOURCES)
        assert getters["Vault"] == {"totalAssets", "owner"}

    def test_internal_members_excluded(self):
        getters = getters_from_sources(SOURCES)
        assert "totalBorrows" not in getters["Vault"]
        assert "_helper" not in getters["Vault"]


class TestResolve:
    def test_good_term_resolves(self):
        result = resolve_against_sources(GOOD, SOURCES)
        assert result.ok
        assert ("Vault", "totalAssets") in result.resolved

    def test_public_state_var_getter_resolves(self):
        assert resolve_against_sources(GOOD_STATEVAR, SOURCES).ok

    def test_non_getter_is_unresolved(self):
        result = resolve_against_sources(BAD, SOURCES)
        assert not result.ok
        assert ("Vault", "totalBorrows") in result.unresolved
        assert "Vault.totalBorrows()" in result.reason()

    def test_unknown_target_resolves_permissively(self):
        # An abstract "target" alias not present in sources is not a hard failure.
        term = ge(get("target", "totalAssets"), get("target", "x"))
        assert resolve(term, getters_from_sources(SOURCES)).ok


class TestCheckEmittable:
    def test_good_is_emittable(self):
        ok, reason = check_emittable(GOOD, SOURCES)
        assert ok and reason == ""

    def test_bad_is_flagged_before_lowering(self):
        ok, reason = check_emittable(BAD, SOURCES)
        assert not ok
        assert "totalBorrows" in reason

    def test_compound_flags_if_any_accessor_bad(self):
        ok, _ = check_emittable(land(GOOD, BAD), SOURCES)
        assert not ok
