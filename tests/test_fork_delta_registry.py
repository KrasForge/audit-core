"""Tests for the fork-base registry (#226)."""

from __future__ import annotations

from audit_core.keccak import function_selector
from audit_core.phases.p1_fingerprinting.fork_delta import (
    fork_base_index,
    load_fork_bases,
)


def test_registry_loads_known_bases():
    bases = load_fork_bases()
    assert len(bases) >= 3
    keys = {b.key for b in bases}
    assert "uniswap-v2-core@1.0.0" in keys
    assert "openzeppelin-contracts@4.9" in keys
    assert "solmate@6" in keys


def test_keys_are_unique():
    keys = [b.key for b in load_fork_bases()]
    assert len(keys) == len(set(keys))


def test_each_base_has_per_version_selector_sets():
    for b in load_fork_bases():
        assert b.contracts, f"{b.key} has no contracts"
        assert b.selectors, f"{b.key} has an empty selector union"
        for c in b.contracts:
            assert c.selectors, f"{b.key}:{c.name} has no selectors"
            # selectors are the de-duplicated derivation of the signatures
            assert len(c.selectors) <= len(c.signatures)


def test_selectors_are_canonical_8hex():
    for b in load_fork_bases():
        for sel in b.selectors:
            assert len(sel) == 8
            int(sel, 16)  # raises if not hex


def test_known_selectors_present():
    idx = fork_base_index()
    uni = idx["uniswap-v2-core@1.0.0"]
    assert function_selector("transfer(address,uint256)") in uni.selectors
    assert function_selector("swap(uint256,uint256,address,bytes)") in uni.selectors
    oz = idx["openzeppelin-contracts@4.9"]
    assert function_selector("deposit(uint256,address)") in oz.selectors


def test_to_dict_round_trips_shape():
    base = load_fork_bases()[0]
    d = base.to_dict()
    assert d["name"] and d["version"]
    assert isinstance(d["contracts"], list) and d["contracts"]
    assert set(d["contracts"][0]) == {"name", "signatures", "selectors", "sourceHash", "path"}
