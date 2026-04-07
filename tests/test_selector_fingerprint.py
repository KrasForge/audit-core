"""Tests for Phase 1.3.2 — Interface & Selector Fingerprinting."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
    _ERC20_SELECTORS,
    _ERC721_SELECTORS,
    _ERC1155_SELECTORS,
    _ERC4626_SELECTORS,
    _KNOWN_INTERFACES,
    _PROXY_SELECTORS,
    _extract_addresses,
    _find_foundry_artifacts,
    extract_selectors_from_bytecode,
    extract_selectors_from_foundry_artifact,
    match_candidate_interfaces,
    resolve_selectors_offline,
    run_selector_fingerprint,
)
from audit_core.models import CandidateInterface, DetectedSelector, SelectorFingerprint


# ── EVM bytecode test vectors ──────────────────────────────────────────────
# Minimal dispatch tables with PUSH4 <selector> patterns.

# ERC-20 token dispatch table (9 selectors)
ERC20_BYTECODE = (
    "608060405263a9059cbb14610100576323b872dd1461012057"
    "63095ea7b3146101405763dd62ed3e14610160576370a08231"
    "14610180576318160ddd146101a0576306fdde03146101c057"
    "6395d89b41146101e05763313ce567146102005700"
)

# Contract with only 2 ERC-20 selectors (low match)
PARTIAL_BYTECODE = (
    "608060405263a9059cbb14610100576370a08231146101205700"
)

# Contract with proxy selectors
PROXY_BYTECODE = (
    "6080604052635c60da1b1461010057633659cfe614610120"
    "57634f1ef2861461014057"
)

# Empty / minimal bytecode
EMPTY_BYTECODE = "6080604052"


# ── selector extraction tests ──────────────────────────────────────────────


class TestSelectorExtraction:
    def test_extract_erc20_selectors(self):
        sels = extract_selectors_from_bytecode(ERC20_BYTECODE)
        assert "a9059cbb" in sels  # transfer
        assert "70a08231" in sels  # balanceOf
        assert "18160ddd" in sels  # totalSupply
        assert "095ea7b3" in sels  # approve
        assert len(sels) == 9

    def test_extract_with_0x_prefix(self):
        sels = extract_selectors_from_bytecode("0x" + ERC20_BYTECODE)
        assert "a9059cbb" in sels

    def test_extract_partial(self):
        sels = extract_selectors_from_bytecode(PARTIAL_BYTECODE)
        assert "a9059cbb" in sels
        assert "70a08231" in sels
        assert len(sels) == 2

    def test_extract_proxy(self):
        sels = extract_selectors_from_bytecode(PROXY_BYTECODE)
        assert "5c60da1b" in sels  # implementation()
        assert "3659cfe6" in sels  # upgradeTo

    def test_extract_empty(self):
        sels = extract_selectors_from_bytecode(EMPTY_BYTECODE)
        # 60806040 may partially match but 52 breaks it
        # depends on exact bytecode — just check it doesn't crash
        assert isinstance(sels, list)

    def test_extract_filters_zeros(self):
        # PUSH4 0x00000000 should be filtered out
        bytecode = "63000000001461010057"
        sels = extract_selectors_from_bytecode(bytecode)
        assert "00000000" not in sels

    def test_extract_filters_ffffffff(self):
        bytecode = "63ffffffff1461010057"
        sels = extract_selectors_from_bytecode(bytecode)
        assert "ffffffff" not in sels

    def test_extract_deduplicates(self):
        # Same selector twice
        bytecode = "63a9059cbb1461010057" + "63a9059cbb1461012057"
        sels = extract_selectors_from_bytecode(bytecode)
        assert sels.count("a9059cbb") == 1

    def test_extract_returns_sorted(self):
        sels = extract_selectors_from_bytecode(ERC20_BYTECODE)
        assert sels == sorted(sels)


# ── offline resolution tests ──────────────────────────────────────────────


class TestOfflineResolution:
    def test_resolve_known_selectors(self):
        resolved = resolve_selectors_offline(["a9059cbb", "70a08231"])
        assert "a9059cbb" in resolved
        assert "transfer(address,uint256)" in resolved["a9059cbb"]
        assert "70a08231" in resolved
        assert "balanceOf(address)" in resolved["70a08231"]

    def test_resolve_unknown_selector(self):
        resolved = resolve_selectors_offline(["deadbeef"])
        assert "deadbeef" not in resolved

    def test_resolve_mixed(self):
        resolved = resolve_selectors_offline(
            ["a9059cbb", "deadbeef", "5c60da1b"]
        )
        assert "a9059cbb" in resolved
        assert "deadbeef" not in resolved
        assert "5c60da1b" in resolved
        assert "implementation()" in resolved["5c60da1b"]

    def test_resolve_empty(self):
        resolved = resolve_selectors_offline([])
        assert resolved == {}

    def test_shared_selectors(self):
        # approve() is shared between ERC-20 and ERC-721
        resolved = resolve_selectors_offline(["095ea7b3"])
        assert "095ea7b3" in resolved
        sigs = resolved["095ea7b3"]
        assert "approve(address,uint256)" in sigs


# ── interface matching tests ──────────────────────────────────────────────


class TestInterfaceMatching:
    def test_full_erc20(self):
        sels = list(_ERC20_SELECTORS.keys())
        candidates = match_candidate_interfaces(sels)
        erc20 = next(
            (c for c in candidates if c.name == "ERC-20"), None
        )
        assert erc20 is not None
        assert erc20.confidence == "high"

    def test_partial_erc20(self):
        # Only 2 of 9 selectors → low
        sels = ["a9059cbb", "70a08231"]
        candidates = match_candidate_interfaces(sels)
        erc20 = next(
            (c for c in candidates if c.name == "ERC-20"), None
        )
        assert erc20 is not None
        assert erc20.confidence == "low"

    def test_no_match(self):
        candidates = match_candidate_interfaces(["deadbeef", "cafebabe"])
        assert candidates == []

    def test_proxy_interface(self):
        sels = list(_PROXY_SELECTORS.keys())
        candidates = match_candidate_interfaces(sels)
        proxy = next(
            (c for c in candidates if c.name == "Proxy"), None
        )
        assert proxy is not None
        assert proxy.confidence == "high"

    def test_erc4626_interface(self):
        sels = list(_ERC4626_SELECTORS.keys())
        candidates = match_candidate_interfaces(sels)
        v = next((c for c in candidates if c.name == "ERC-4626"), None)
        assert v is not None
        assert v.confidence == "high"

    def test_multiple_interfaces(self):
        # ERC-20 + Ownable selectors
        sels = list(_ERC20_SELECTORS.keys()) + ["8da5cb5b", "f2fde38b", "715018a6"]
        candidates = match_candidate_interfaces(sels)
        names = [c.name for c in candidates]
        assert "ERC-20" in names
        assert "Ownable" in names

    def test_sorted_by_confidence(self):
        sels = list(_ERC20_SELECTORS.keys()) + ["5c60da1b"]  # 1 proxy selector
        candidates = match_candidate_interfaces(sels)
        if len(candidates) >= 2:
            confs = [c.confidence for c in candidates]
            order = {"high": 0, "medium": 1, "low": 2}
            assert all(
                order[confs[i]] <= order[confs[i + 1]]
                for i in range(len(confs) - 1)
            )

    def test_empty_selectors(self):
        candidates = match_candidate_interfaces([])
        assert candidates == []


# ── Foundry artifact selector extraction ──────────────────────────────────


def _make_foundry_artifact_with_selectors(
    tmp_path: Path, name: str, method_ids: dict
) -> Path:
    out_dir = tmp_path / "out" / f"{name}.sol"
    out_dir.mkdir(parents=True)
    artifact = out_dir / f"{name}.json"
    artifact.write_text(json.dumps({"methodIdentifiers": method_ids}))
    return artifact


class TestFoundryArtifactSelectors:
    def test_extract_basic(self, tmp_path):
        method_ids = {
            "transfer(address,uint256)": "a9059cbb",
            "balanceOf(address)": "70a08231",
        }
        art = _make_foundry_artifact_with_selectors(tmp_path, "Token", method_ids)
        result = extract_selectors_from_foundry_artifact(art)
        assert "a9059cbb" in result
        assert result["a9059cbb"] == "transfer(address,uint256)"
        assert "70a08231" in result

    def test_extract_empty(self, tmp_path):
        art = _make_foundry_artifact_with_selectors(tmp_path, "Empty", {})
        result = extract_selectors_from_foundry_artifact(art)
        assert result == {}

    def test_extract_invalid_json(self, tmp_path):
        art = tmp_path / "bad.json"
        art.write_text("nope")
        result = extract_selectors_from_foundry_artifact(art)
        assert result == {}

    def test_extract_missing_file(self, tmp_path):
        result = extract_selectors_from_foundry_artifact(
            tmp_path / "nonexistent.json"
        )
        assert result == {}

    def test_extract_no_method_identifiers(self, tmp_path):
        art = tmp_path / "nomethods.json"
        art.write_text(json.dumps({"abi": []}))
        result = extract_selectors_from_foundry_artifact(art)
        assert result == {}


# ── known interface integrity ─────────────────────────────────────────────


class TestKnownInterfaces:
    def test_erc20_has_core_selectors(self):
        assert "a9059cbb" in _ERC20_SELECTORS  # transfer
        assert "23b872dd" in _ERC20_SELECTORS  # transferFrom
        assert "095ea7b3" in _ERC20_SELECTORS  # approve
        assert "70a08231" in _ERC20_SELECTORS  # balanceOf
        assert "18160ddd" in _ERC20_SELECTORS  # totalSupply

    def test_erc721_has_core_selectors(self):
        assert "6352211e" in _ERC721_SELECTORS  # ownerOf
        assert "42842e0e" in _ERC721_SELECTORS  # safeTransferFrom

    def test_erc1155_has_core_selectors(self):
        assert "00fdd58e" in _ERC1155_SELECTORS  # balanceOf
        assert "2eb2c2d6" in _ERC1155_SELECTORS  # safeBatchTransferFrom

    def test_all_selectors_are_8_hex_chars(self):
        import re

        for iface_name, sels in _KNOWN_INTERFACES.items():
            for sel in sels:
                assert re.fullmatch(
                    r"[0-9a-f]{8}", sel
                ), f"{iface_name}.{sel} is not valid"

    def test_all_signatures_are_nonempty(self):
        for iface_name, sels in _KNOWN_INTERFACES.items():
            for sel, sig in sels.items():
                assert sig, f"{iface_name} selector {sel} has empty signature"


# ── address extraction ────────────────────────────────────────────────────


class TestAddressExtraction:
    def test_dict_addresses(self):
        scope = {
            "chains": [
                {"chainId": 1, "addresses": {"vault": "0xABC"}}
            ]
        }
        entries = _extract_addresses(scope)
        assert len(entries) == 1
        assert entries[0]["address"] == "0xABC"

    def test_empty_scope(self):
        assert _extract_addresses({}) == []


# ── full orchestration tests ──────────────────────────────────────────────


def test_run_with_foundry_artifacts(tmp_path):
    """Foundry artifacts get parsed for selectors and matched to interfaces."""
    method_ids = {
        "transfer(address,uint256)": "a9059cbb",
        "transferFrom(address,address,uint256)": "23b872dd",
        "approve(address,uint256)": "095ea7b3",
        "allowance(address,address)": "dd62ed3e",
        "balanceOf(address)": "70a08231",
        "totalSupply()": "18160ddd",
        "name()": "06fdde03",
        "symbol()": "95d89b41",
        "decimals()": "313ce567",
    }
    _make_foundry_artifact_with_selectors(tmp_path, "Token", method_ids)

    sfs = run_selector_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) >= 1
    token_sf = sfs[0]
    sel_hexes = [ds.selector for ds in token_sf.detectedSelectors]
    assert "a9059cbb" in sel_hexes

    # Should match ERC-20 with high confidence
    erc20 = next(
        (c for c in token_sf.candidateInterfaces if c.name == "ERC-20"), None
    )
    assert erc20 is not None
    assert erc20.confidence == "high"


def test_run_with_addresses_skip_tools(tmp_path):
    """Addresses in scope but skip_tools=True → entries with no selectors."""
    scope = {
        "chains": [
            {"chainId": 1, "addresses": {"vault": "0xABCDEF"}}
        ]
    }
    sfs = run_selector_fingerprint(
        tmp_path, scope=scope, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) == 1
    assert sfs[0].address == "0xABCDEF"
    assert sfs[0].detectedSelectors == []


def test_run_empty(tmp_path):
    """Empty repo → empty list."""
    sfs = run_selector_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert sfs == []


def test_run_raw_output(tmp_path):
    """Raw output saved for Foundry artifacts."""
    method_ids = {
        "transfer(address,uint256)": "a9059cbb",
        "balanceOf(address)": "70a08231",
    }
    _make_foundry_artifact_with_selectors(tmp_path, "Token", method_ids)

    out = tmp_path / "output"
    run_selector_fingerprint(
        tmp_path,
        scope={},
        fingerprint={},
        environment={},
        output_dir=out,
        skip_tools=True,
    )
    raw = out / "raw"
    assert (raw / "foundry-selectors.txt").exists()
    content = (raw / "foundry-selectors.txt").read_text()
    assert "selectors" in content


def test_run_proxy_artifact(tmp_path):
    """Proxy selectors get identified."""
    method_ids = {
        "implementation()": "5c60da1b",
        "upgradeTo(address)": "3659cfe6",
        "upgradeToAndCall(address,bytes)": "4f1ef286",
        "admin()": "f851a440",
        "changeAdmin(address)": "8f283970",
    }
    _make_foundry_artifact_with_selectors(tmp_path, "Proxy", method_ids)

    sfs = run_selector_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) >= 1
    proxy = next(
        (c for c in sfs[0].candidateInterfaces if c.name == "Proxy"), None
    )
    assert proxy is not None
    assert proxy.confidence == "high"


def test_run_multiple_artifacts(tmp_path):
    """Multiple Foundry artifacts each get their own SelectorFingerprint."""
    _make_foundry_artifact_with_selectors(
        tmp_path, "Token", {"transfer(address,uint256)": "a9059cbb"}
    )
    # Need a different subdir for second artifact
    out2 = tmp_path / "out" / "Vault.sol"
    out2.mkdir(parents=True, exist_ok=True)
    (out2 / "Vault.json").write_text(
        json.dumps(
            {"methodIdentifiers": {"deposit(uint256,address)": "6e553f65"}}
        )
    )

    sfs = run_selector_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) == 2
