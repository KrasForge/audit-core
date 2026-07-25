"""Tests for Phase 1.3.3 — ABI Fingerprinting."""

from __future__ import annotations

import json
from pathlib import Path

import audit_core.phases.p1_fingerprinting.abi_fingerprint as abi_mod
from audit_core.keccak import function_selector, keccak256
from audit_core.models import AbiEntry
from audit_core.phases.p1_fingerprinting.abi_fingerprint import (
    _DIAMOND_SELECTORS,
    _PROXY_SELECTORS,
    _canonical_type,
    _extract_addresses,
    _find_foundry_artifacts,
    _find_hardhat_artifacts,
    _merge_entries,
    _primary_source,
    _score_confidence,
    abi_to_entries,
    compute_mutability_summary,
    detect_proxy_pattern,
    extract_abi_from_foundry_artifact,
    extract_abi_from_hardhat_artifact,
    infer_mutability_from_bytecode,
    run_abi_fingerprint,
    selectors_to_abi_entries,
)

# ── test ABI data ──────────────────────────────────────────────────────────

SAMPLE_ABI = [
    {
        "type": "function",
        "name": "transfer",
        "inputs": [
            {"name": "to", "type": "address"},
            {"name": "amount", "type": "uint256"},
        ],
        "outputs": [{"name": "", "type": "bool"}],
        "stateMutability": "nonpayable",
    },
    {
        "type": "function",
        "name": "balanceOf",
        "inputs": [{"name": "account", "type": "address"}],
        "outputs": [{"name": "", "type": "uint256"}],
        "stateMutability": "view",
    },
    {
        "type": "event",
        "name": "Transfer",
        "inputs": [
            {"name": "from", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": True},
            {"name": "value", "type": "uint256", "indexed": False},
        ],
    },
    {
        "type": "error",
        "name": "InsufficientBalance",
        "inputs": [
            {"name": "available", "type": "uint256"},
            {"name": "required", "type": "uint256"},
        ],
    },
    {
        "type": "constructor",
        "inputs": [{"name": "name", "type": "string"}],
    },
    {
        "type": "receive",
        "stateMutability": "payable",
    },
]

PROXY_ABI = [
    {
        "type": "function",
        "name": "implementation",
        "inputs": [],
        "outputs": [{"name": "", "type": "address"}],
        "stateMutability": "view",
    },
    {
        "type": "function",
        "name": "upgradeTo",
        "inputs": [{"name": "newImplementation", "type": "address"}],
        "outputs": [],
        "stateMutability": "nonpayable",
    },
    {
        "type": "function",
        "name": "upgradeToAndCall",
        "inputs": [
            {"name": "newImplementation", "type": "address"},
            {"name": "data", "type": "bytes"},
        ],
        "outputs": [],
        "stateMutability": "payable",
    },
    {
        "type": "function",
        "name": "admin",
        "inputs": [],
        "outputs": [{"name": "", "type": "address"}],
        "stateMutability": "view",
    },
    {
        "type": "function",
        "name": "changeAdmin",
        "inputs": [{"name": "newAdmin", "type": "address"}],
        "outputs": [],
        "stateMutability": "nonpayable",
    },
]

# Bytecode with SSTORE, CALLVALUE, DELEGATECALL
STATEFUL_BYTECODE = (
    "34"      # CALLVALUE  → hasPayable
    "6001"    # PUSH1 0x01
    "6000"    # PUSH1 0x00
    "55"      # SSTORE     → hasStateWrite (a real opcode, not PUSH data)
    "fa"      # STATICCALL → hasStaticcall
    "00"      # STOP
)

# EIP-1167 minimal proxy bytecode prefix
MINIMAL_PROXY_BYTECODE = (
    "363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe"
    "5af43d82803e903d91602b57fd5bf3"
)

# Clean bytecode — no state changes
PURE_BYTECODE = "608060405260043610"


# ── Foundry artefact ABI extraction ───────────────────────────────────────


def _make_foundry_artifact(tmp_path: Path, name: str, abi: list) -> Path:
    out_dir = tmp_path / "out" / f"{name}.sol"
    out_dir.mkdir(parents=True)
    artifact = out_dir / f"{name}.json"
    artifact.write_text(json.dumps({"abi": abi, "methodIdentifiers": {}}))
    return artifact


def _make_hardhat_artifact(tmp_path: Path, name: str, abi: list) -> Path:
    arts_dir = tmp_path / "artifacts" / "contracts" / f"{name}.sol"
    arts_dir.mkdir(parents=True)
    artifact = arts_dir / f"{name}.json"
    artifact.write_text(json.dumps({"abi": abi}))
    return artifact


class TestFoundryAbiExtraction:
    def test_extract_basic(self, tmp_path):
        art = _make_foundry_artifact(tmp_path, "Token", SAMPLE_ABI)
        result = extract_abi_from_foundry_artifact(art)
        assert len(result) == len(SAMPLE_ABI)
        assert result[0]["name"] == "transfer"

    def test_extract_empty_abi(self, tmp_path):
        art = _make_foundry_artifact(tmp_path, "Empty", [])
        result = extract_abi_from_foundry_artifact(art)
        assert result == []

    def test_extract_no_abi_field(self, tmp_path):
        art = tmp_path / "noabi.json"
        art.write_text(json.dumps({"bytecode": "0x60"}))
        result = extract_abi_from_foundry_artifact(art)
        assert result == []

    def test_extract_invalid_json(self, tmp_path):
        art = tmp_path / "bad.json"
        art.write_text("not json")
        result = extract_abi_from_foundry_artifact(art)
        assert result == []

    def test_extract_missing_file(self, tmp_path):
        result = extract_abi_from_foundry_artifact(tmp_path / "missing.json")
        assert result == []


class TestHardhatAbiExtraction:
    def test_extract_basic(self, tmp_path):
        art = _make_hardhat_artifact(tmp_path, "Token", SAMPLE_ABI)
        result = extract_abi_from_hardhat_artifact(art)
        assert len(result) == len(SAMPLE_ABI)

    def test_extract_empty(self, tmp_path):
        art = _make_hardhat_artifact(tmp_path, "Empty", [])
        result = extract_abi_from_hardhat_artifact(art)
        assert result == []

    def test_extract_invalid(self, tmp_path):
        art = tmp_path / "bad.json"
        art.write_text("nope")
        result = extract_abi_from_hardhat_artifact(art)
        assert result == []


# ── ABI to AbiEntry conversion ────────────────────────────────────────────


class TestAbiToEntries:
    def test_basic_conversion(self):
        entries = abi_to_entries(SAMPLE_ABI, "test")
        # constructor is skipped (not in function/event/error/receive/fallback)
        # Actually constructor IS skipped because type != function/event/error/receive/fallback
        names = [e.name for e in entries]
        assert "transfer" in names
        assert "balanceOf" in names
        assert "Transfer" in names
        assert "InsufficientBalance" in names

    def test_function_entries(self):
        entries = abi_to_entries(SAMPLE_ABI, "foundry-artifact")
        transfer = next(e for e in entries if e.name == "transfer")
        assert transfer.type == "function"
        assert transfer.mutability == "nonpayable"
        assert len(transfer.inputs) == 2
        assert transfer.inputs[0]["type"] == "address"
        assert len(transfer.outputs) == 1
        assert transfer.source == "foundry-artifact"

    def test_view_function(self):
        entries = abi_to_entries(SAMPLE_ABI, "test")
        balance = next(e for e in entries if e.name == "balanceOf")
        assert balance.mutability == "view"

    def test_event_entry(self):
        entries = abi_to_entries(SAMPLE_ABI, "test")
        evt = next(e for e in entries if e.name == "Transfer")
        assert evt.type == "event"
        # topic0 = keccak256("Transfer(address,address,uint256)"), full 32 bytes.
        assert evt.topic0 == (
            "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
        )
        assert evt.selector == ""

    def test_error_entry(self):
        entries = abi_to_entries(SAMPLE_ABI, "test")
        err = next(e for e in entries if e.name == "InsufficientBalance")
        assert err.type == "error"
        assert len(err.inputs) == 2
        # 4-byte selector = keccak256("InsufficientBalance(uint256,uint256)")[:4].
        assert err.selector == "cf479181"
        assert err.topic0 == ""

    def test_function_has_no_topic0(self):
        entries = abi_to_entries(SAMPLE_ABI, "test")
        transfer = next(e for e in entries if e.name == "transfer")
        assert transfer.topic0 == ""

    def test_receive_entry(self):
        entries = abi_to_entries(SAMPLE_ABI, "test")
        recv = [e for e in entries if e.type == "receive"]
        assert len(recv) == 1
        assert recv[0].mutability == "payable"

    def test_empty_abi(self):
        assert abi_to_entries([], "test") == []

    def test_function_stores_real_selector(self):
        # #911: functions must store the 4-byte selector (8 hex chars), not the
        # canonical signature text — otherwise proxy detection never intersects
        # the hex selector tables. keccak256("transfer(address,uint256)")[:4].
        entries = abi_to_entries(SAMPLE_ABI, "test")
        transfer = next(e for e in entries if e.name == "transfer")
        assert transfer.selector == "a9059cbb"

    def test_source_artifact_proxy_detected_via_real_selectors(self):
        # #911: with real selectors, a source-artifact UUPS proxy is detected —
        # it was always "none" while functions stored signature text.
        abi = [{"type": "function", "name": "proxiableUUID", "inputs": [],
                "outputs": [{"type": "bytes32"}], "stateMutability": "view"}]
        entries = abi_to_entries(abi, "foundry-artifact")
        sels = [e.selector for e in entries if e.selector]
        assert "52d1902d" in sels  # keccak256("proxiableUUID()")[:4]
        assert detect_proxy_pattern(sels) == "uups"


# ── selectors to ABI entries ──────────────────────────────────────────────


class TestSelectorsToAbiEntries:
    def test_resolved_selectors(self):
        sfs = [
            {
                "detectedSelectors": [
                    {
                        "selector": "a9059cbb",
                        "signatures": ["transfer(address,uint256)"],
                        "source": "offline",
                    },
                    {
                        "selector": "70a08231",
                        "signatures": ["balanceOf(address)"],
                        "source": "offline",
                    },
                ]
            }
        ]
        entries = selectors_to_abi_entries(sfs)
        assert len(entries) == 2
        transfer = next(e for e in entries if e.selector == "a9059cbb")
        assert transfer.name == "transfer"
        assert len(transfer.inputs) == 2
        assert transfer.inputs[0]["type"] == "address"

    def test_unresolved_selector(self):
        sfs = [
            {
                "detectedSelectors": [
                    {"selector": "deadbeef", "signatures": [], "source": "unknown"}
                ]
            }
        ]
        entries = selectors_to_abi_entries(sfs)
        assert len(entries) == 1
        assert entries[0].selector == "deadbeef"
        assert entries[0].name == ""
        assert entries[0].source == "selector-only"

    def test_deduplication(self):
        sfs = [
            {
                "detectedSelectors": [
                    {"selector": "a9059cbb", "signatures": ["transfer(address,uint256)"], "source": "offline"},
                ]
            },
            {
                "detectedSelectors": [
                    {"selector": "a9059cbb", "signatures": ["transfer(address,uint256)"], "source": "cast"},
                ]
            },
        ]
        entries = selectors_to_abi_entries(sfs)
        assert len(entries) == 1

    def test_empty(self):
        assert selectors_to_abi_entries([]) == []

    def test_no_params_signature(self):
        sfs = [
            {
                "detectedSelectors": [
                    {"selector": "18160ddd", "signatures": ["totalSupply()"], "source": "offline"}
                ]
            }
        ]
        entries = selectors_to_abi_entries(sfs)
        assert len(entries) == 1
        assert entries[0].name == "totalSupply"
        assert entries[0].inputs == []


# ── mutability inference ──────────────────────────────────────────────────


class TestMutabilityInference:
    def test_stateful_bytecode(self):
        result = infer_mutability_from_bytecode(STATEFUL_BYTECODE)
        assert result["hasStateWrite"] is True
        assert result["hasPayable"] is True

    def test_pure_bytecode(self):
        result = infer_mutability_from_bytecode(PURE_BYTECODE)
        assert result["hasStateWrite"] is False
        assert result["hasDelegatecall"] is False

    def test_with_0x_prefix(self):
        result = infer_mutability_from_bytecode("0x" + STATEFUL_BYTECODE)
        assert result["hasStateWrite"] is True

    def test_empty_bytecode(self):
        result = infer_mutability_from_bytecode("")
        assert result["hasStateWrite"] is False

    def test_invalid_hex(self):
        result = infer_mutability_from_bytecode("not-hex-data")
        assert result["hasStateWrite"] is False

    def test_delegatecall_detection(self):
        # f4 = DELEGATECALL opcode
        bytecode = "6080604052f400"
        result = infer_mutability_from_bytecode(bytecode)
        assert result["hasDelegatecall"] is True

    def test_staticcall_detection(self):
        # fa = STATICCALL opcode
        bytecode = "6080604052fa00"
        result = infer_mutability_from_bytecode(bytecode)
        assert result["hasStaticcall"] is True

    def test_push_data_not_misread_as_opcode(self):
        # #908: 0x55/0xf4/0xfa/0x34 bytes inside PUSH immediates are data, not
        # opcodes — the old raw substring scan flagged them as
        # SSTORE/DELEGATECALL/STATICCALL/CALLVALUE (false positives on nearly
        # every real contract).
        result = infer_mutability_from_bytecode("605500")  # PUSH1 0x55; STOP
        assert result["hasStateWrite"] is False
        result = infer_mutability_from_bytecode("60f460fa603400")  # PUSH1 f4/fa/34
        assert result["hasDelegatecall"] is False
        assert result["hasStaticcall"] is False
        assert result["hasPayable"] is False


# ── proxy pattern detection ──────────────────────────────────────────────


class TestProxyPatternDetection:
    def test_transparent_proxy(self):
        sels = list(_PROXY_SELECTORS.keys())
        result = detect_proxy_pattern(sels)
        assert result == "transparent"

    def test_uups_proxy(self):
        sels = ["52d1902d", "3659cfe6", "4f1ef286"]  # proxiableUUID + upgrade
        result = detect_proxy_pattern(sels)
        assert result == "uups"

    def test_diamond_proxy(self):
        sels = list(_DIAMOND_SELECTORS.keys())
        result = detect_proxy_pattern(sels)
        assert result == "diamond"

    def test_beacon_proxy(self):
        # #2753: this used to assert that implementation() *alone* means
        # "beacon" — the old `len(proxy_overlap) <= 1` rule, which fired on
        # every factory with a public `implementation` variable. A beacon now
        # needs a beacon-specific signal: the UpgradeableBeacon triple
        # {implementation(), upgradeTo(address), owner()}.
        sels = ["5c60da1b", "3659cfe6", "8da5cb5b"]
        result = detect_proxy_pattern(sels)
        assert result == "beacon"

    def test_minimal_proxy(self):
        result = detect_proxy_pattern([], MINIMAL_PROXY_BYTECODE)
        assert result == "minimal-proxy"

    def test_no_proxy(self):
        sels = ["a9059cbb", "70a08231"]  # just transfer + balanceOf
        result = detect_proxy_pattern(sels)
        assert result == "none"

    def test_empty_selectors(self):
        result = detect_proxy_pattern([])
        assert result == "none"

    def test_uups_prioritized_over_transparent(self):
        # proxiableUUID present → should be UUPS even with other proxy sels
        sels = ["52d1902d", "5c60da1b", "3659cfe6"]
        result = detect_proxy_pattern(sels)
        assert result == "uups"

    def test_diamond_prioritized(self):
        # Diamond takes priority
        sels = list(_DIAMOND_SELECTORS.keys()) + list(_PROXY_SELECTORS.keys())
        result = detect_proxy_pattern(sels)
        assert result == "diamond"


# ── mutability summary ────────────────────────────────────────────────────


class TestMutabilitySummary:
    def test_basic_summary(self):
        entries = [
            AbiEntry(type="function", mutability="view"),
            AbiEntry(type="function", mutability="view"),
            AbiEntry(type="function", mutability="nonpayable"),
            AbiEntry(type="function", mutability="payable"),
            AbiEntry(type="event"),  # skipped
        ]
        summary = compute_mutability_summary(entries)
        assert summary["view"] == 2
        assert summary["nonpayable"] == 1
        assert summary["payable"] == 1

    def test_empty(self):
        assert compute_mutability_summary([]) == {}

    def test_unknown_mutability(self):
        entries = [AbiEntry(type="function", mutability="")]
        summary = compute_mutability_summary(entries)
        assert summary.get("unknown", 0) == 1


# ── confidence scoring ────────────────────────────────────────────────────


class TestConfidenceScoring:
    def test_high_from_artifact(self):
        entries = [AbiEntry(source="foundry-artifact")]
        assert _score_confidence(entries) == "high"

    def test_high_from_hardhat(self):
        entries = [AbiEntry(source="hardhat-artifact")]
        assert _score_confidence(entries) == "high"

    def test_medium_from_evmole(self):
        entries = [AbiEntry(source="evmole")]
        assert _score_confidence(entries) == "medium"

    def test_medium_from_heimdall(self):
        entries = [AbiEntry(source="heimdall")]
        assert _score_confidence(entries) == "medium"

    def test_low_from_selector_only(self):
        entries = [AbiEntry(source="selector-only")]
        assert _score_confidence(entries) == "low"

    def test_empty(self):
        assert _score_confidence([]) == "low"

    def test_mixed_prefers_highest(self):
        entries = [
            AbiEntry(source="selector-only"),
            AbiEntry(source="foundry-artifact"),
        ]
        assert _score_confidence(entries) == "high"


# ── merge entries ─────────────────────────────────────────────────────────


class TestMergeEntries:
    def test_no_overlap(self):
        existing = [AbiEntry(selector="a9059cbb", name="transfer", source="offline")]
        new = [AbiEntry(selector="70a08231", name="balanceOf", source="evmole")]
        result = _merge_entries(existing, new)
        assert len(result) == 2

    def test_higher_priority_replaces(self):
        existing = [AbiEntry(selector="a9059cbb", name="transfer", source="selector-only")]
        new = [AbiEntry(selector="a9059cbb", name="transfer", source="foundry-artifact", mutability="nonpayable")]
        result = _merge_entries(existing, new)
        assert len(result) == 1
        assert result[0].source == "foundry-artifact"

    def test_lower_priority_no_replace(self):
        existing = [AbiEntry(selector="a9059cbb", name="transfer", source="foundry-artifact")]
        new = [AbiEntry(selector="a9059cbb", name="transfer", source="selector-only")]
        result = _merge_entries(existing, new)
        assert len(result) == 1
        assert result[0].source == "foundry-artifact"

    def test_equal_priority_prefers_more_info(self):
        existing = [AbiEntry(selector="a9059cbb", name="", source="offline")]
        new = [AbiEntry(selector="a9059cbb", name="transfer", source="offline")]
        result = _merge_entries(existing, new)
        assert len(result) == 1
        assert result[0].name == "transfer"

    def test_empty_existing(self):
        new = [AbiEntry(selector="a9059cbb", source="evmole")]
        result = _merge_entries([], new)
        assert len(result) == 1

    def test_empty_new(self):
        existing = [AbiEntry(selector="a9059cbb", source="offline")]
        result = _merge_entries(existing, [])
        assert len(result) == 1


# ── primary source ────────────────────────────────────────────────────────


class TestPrimarySource:
    def test_foundry_artifact(self):
        entries = [AbiEntry(source="foundry-artifact"), AbiEntry(source="selector-only")]
        assert _primary_source(entries) == "foundry-artifact"

    def test_evmole(self):
        entries = [AbiEntry(source="evmole"), AbiEntry(source="offline")]
        assert _primary_source(entries) == "evmole"

    def test_empty(self):
        assert _primary_source([]) == ""


# ── file finders ──────────────────────────────────────────────────────────


class TestFileFinders:
    def test_find_foundry_artifacts(self, tmp_path):
        _make_foundry_artifact(tmp_path, "Token", SAMPLE_ABI)
        arts = _find_foundry_artifacts(tmp_path)
        assert len(arts) == 1
        assert "Token.json" in arts[0].name

    def test_find_foundry_no_out(self, tmp_path):
        assert _find_foundry_artifacts(tmp_path) == []

    def test_find_foundry_skips_dbg(self, tmp_path):
        out = tmp_path / "out" / "Token.sol"
        out.mkdir(parents=True)
        (out / "Token.json").write_text(json.dumps({"abi": []}))
        (out / "Token.dbg.json").write_text("{}")
        arts = _find_foundry_artifacts(tmp_path)
        assert len(arts) == 1
        assert ".dbg." not in arts[0].name

    def test_find_hardhat_artifacts(self, tmp_path):
        _make_hardhat_artifact(tmp_path, "Token", SAMPLE_ABI)
        arts = _find_hardhat_artifacts(tmp_path)
        assert len(arts) == 1

    def test_find_hardhat_no_artifacts(self, tmp_path):
        assert _find_hardhat_artifacts(tmp_path) == []

    def test_find_hardhat_skips_dbg(self, tmp_path):
        arts_dir = tmp_path / "artifacts" / "contracts" / "Token.sol"
        arts_dir.mkdir(parents=True)
        (arts_dir / "Token.json").write_text(json.dumps({"abi": []}))
        (arts_dir / "Token.dbg.json").write_text("{}")
        arts = _find_hardhat_artifacts(tmp_path)
        assert len(arts) == 1
        assert ".dbg." not in arts[0].name


# ── address extraction ────────────────────────────────────────────────────


class TestAddressExtraction:
    def test_dict_addresses(self):
        scope = {"chains": [{"chainId": 1, "addresses": {"vault": "0xABC"}}]}
        entries = _extract_addresses(scope)
        assert len(entries) == 1
        assert entries[0]["address"] == "0xABC"

    def test_list_addresses(self):
        scope = {"chains": [{"chainId": 1, "addresses": ["0xABC", "0xDEF"]}]}
        entries = _extract_addresses(scope)
        assert len(entries) == 2

    def test_empty_scope(self):
        assert _extract_addresses({}) == []

    def test_multiple_chains(self):
        scope = {
            "chains": [
                {"chainId": 1, "addresses": {"a": "0x1"}},
                {"chainId": 137, "addresses": {"b": "0x2"}},
            ]
        }
        entries = _extract_addresses(scope)
        assert len(entries) == 2
        chain_ids = {e["chainId"] for e in entries}
        assert chain_ids == {1, 137}


# ── full orchestration tests ──────────────────────────────────────────────


def test_run_with_foundry_artifacts(tmp_path):
    """Foundry artefacts with ABI get parsed and populated."""
    _make_foundry_artifact(tmp_path, "Token", SAMPLE_ABI)

    afs = run_abi_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(afs) >= 1
    token_af = afs[0]
    assert token_af.confidence == "high"
    assert token_af.source == "foundry-artifact"
    assert len(token_af.recoveredABI) > 0
    names = [e.name for e in token_af.recoveredABI]
    assert "transfer" in names


def test_run_with_hardhat_artifacts(tmp_path):
    """Hardhat artefacts with ABI get parsed."""
    _make_hardhat_artifact(tmp_path, "Token", SAMPLE_ABI)

    afs = run_abi_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(afs) >= 1
    assert afs[0].source == "hardhat-artifact"


def test_run_with_proxy_artifact(tmp_path):
    """Proxy ABI detected correctly."""
    _make_foundry_artifact(tmp_path, "Proxy", PROXY_ABI)

    afs = run_abi_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(afs) >= 1
    # `in ("transparent", "none")` passed both when detection worked and when it
    # was completely broken — including the exact #911 regression this file
    # guards (abi_to_entries no longer deriving real 4-byte selectors), which
    # reverts the verdict to "none". The stale comment claiming "proxy won't be
    # detected from ABI signatures alone" described that broken behaviour.
    # Detection is deterministic here, so pin the verdict. (#3234)
    assert afs[0].proxyPattern == "transparent"


def test_run_with_selector_fingerprints(tmp_path):
    """Selector fingerprints from 1.3.2 are used as input."""
    fingerprint = {
        "selectorFingerprints": [
            {
                "address": "0xABC",
                "chainId": 1,
                "detectedSelectors": [
                    {
                        "selector": "a9059cbb",
                        "signatures": ["transfer(address,uint256)"],
                        "source": "offline",
                    },
                ],
            }
        ]
    }
    scope = {"chains": [{"chainId": 1, "addresses": {"token": "0xABC"}}]}

    afs = run_abi_fingerprint(
        tmp_path, scope=scope, fingerprint=fingerprint, environment={}, skip_tools=True
    )
    assert len(afs) >= 1
    addr_af = next((a for a in afs if a.address == "0xABC"), None)
    assert addr_af is not None
    assert len(addr_af.recoveredABI) >= 1
    transfer = next(
        (e for e in addr_af.recoveredABI if e.selector == "a9059cbb"), None
    )
    assert transfer is not None
    assert transfer.name == "transfer"


def test_run_empty(tmp_path):
    """Empty repo → empty list."""
    afs = run_abi_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert afs == []


def test_run_raw_output(tmp_path):
    """Raw output saved for Foundry artefacts."""
    _make_foundry_artifact(tmp_path, "Token", SAMPLE_ABI)

    out = tmp_path / "output"
    run_abi_fingerprint(
        tmp_path,
        scope={},
        fingerprint={},
        environment={},
        output_dir=out,
        skip_tools=True,
    )
    raw = out / "raw"
    assert (raw / "foundry-abi.txt").exists()
    content = (raw / "foundry-abi.txt").read_text()
    assert "ABI entries" in content


def test_run_addresses_skip_tools(tmp_path):
    """Addresses with skip_tools → entries created from selector data."""
    scope = {"chains": [{"chainId": 1, "addresses": {"vault": "0xABCDEF"}}]}
    afs = run_abi_fingerprint(
        tmp_path, scope=scope, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(afs) == 1
    assert afs[0].address == "0xABCDEF"


def test_run_mutability_summary(tmp_path):
    """Mutability summary computed correctly from artefact ABI."""
    _make_foundry_artifact(tmp_path, "Token", SAMPLE_ABI)

    afs = run_abi_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(afs) >= 1
    summary = afs[0].mutabilitySummary
    assert "view" in summary or "nonpayable" in summary


def test_run_both_foundry_and_hardhat(tmp_path):
    """Both Foundry and Hardhat artefacts are discovered."""
    _make_foundry_artifact(tmp_path, "TokenA", SAMPLE_ABI)
    _make_hardhat_artifact(tmp_path, "TokenB", SAMPLE_ABI)

    afs = run_abi_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    sources = {af.source for af in afs}
    assert "foundry-artifact" in sources
    assert "hardhat-artifact" in sources


# ── #1796: tuple/struct params → correct selector / topic0 ─────────────────

# diamondCut with a tuple[] param — the canonical EIP-2535 signature is
# "diamondCut((address,uint8,bytes4[])[],address,bytes)" → selector 1f931c1c.
DIAMOND_CUT_ABI = [
    {
        "type": "function",
        "name": "diamondCut",
        "inputs": [
            {
                "name": "_diamondCut",
                "type": "tuple[]",
                "components": [
                    {"name": "facetAddress", "type": "address"},
                    {"name": "action", "type": "uint8"},
                    {"name": "functionSelectors", "type": "bytes4[]"},
                ],
            },
            {"name": "_init", "type": "address"},
            {"name": "_calldata", "type": "bytes"},
        ],
        "outputs": [],
        "stateMutability": "nonpayable",
    }
]


class TestTupleCanonicalType:
    def test_plain_tuple_expanded(self):
        param = {
            "type": "tuple",
            "components": [
                {"type": "address"},
                {"type": "uint256"},
            ],
        }
        assert _canonical_type(param) == "(address,uint256)"

    def test_tuple_array_suffix_preserved(self):
        param = {
            "type": "tuple[]",
            "components": [{"type": "address"}, {"type": "uint256"}],
        }
        assert _canonical_type(param) == "(address,uint256)[]"

    def test_fixed_tuple_array_suffix_preserved(self):
        param = {
            "type": "tuple[2]",
            "components": [{"type": "address"}, {"type": "uint256"}],
        }
        assert _canonical_type(param) == "(address,uint256)[2]"

    def test_nested_tuple_expanded(self):
        param = {
            "type": "tuple[2]",
            "components": [
                {"type": "tuple", "components": [{"type": "address"}, {"type": "uint256"}]},
                {"type": "bytes32"},
            ],
        }
        assert _canonical_type(param) == "((address,uint256),bytes32)[2]"

    def test_non_tuple_passthrough(self):
        assert _canonical_type({"type": "uint256"}) == "uint256"

    def test_tuple_missing_components(self):
        # Malformed tuple with no components must not crash.
        assert _canonical_type({"type": "tuple"}) == "()"


class TestTupleSelectors:
    def test_diamond_cut_tuple_array_selector(self):
        # #1796: joining raw types yielded diamondCut(tuple[],address,bytes),
        # the wrong selector. Expanded components give the real 1f931c1c.
        entries = abi_to_entries(DIAMOND_CUT_ABI, "foundry-artifact")
        dc = next(e for e in entries if e.name == "diamondCut")
        assert dc.selector == "1f931c1c"
        assert dc.selector == function_selector(
            "diamondCut((address,uint8,bytes4[])[],address,bytes)"
        )

    def test_tuple_param_selector(self):
        abi = [
            {
                "type": "function",
                "name": "swap",
                "inputs": [
                    {
                        "name": "order",
                        "type": "tuple",
                        "components": [
                            {"name": "maker", "type": "address"},
                            {"name": "amount", "type": "uint256"},
                        ],
                    }
                ],
                "outputs": [],
                "stateMutability": "nonpayable",
            }
        ]
        entry = abi_to_entries(abi, "test")[0]
        assert entry.selector == function_selector("swap((address,uint256))")
        # And crucially NOT the wrong swap(tuple) selector.
        assert entry.selector != function_selector("swap(tuple)")

    def test_tuple_param_event_topic0(self):
        abi = [
            {
                "type": "event",
                "name": "Filled",
                "inputs": [
                    {
                        "name": "o",
                        "type": "tuple",
                        "components": [
                            {"name": "a", "type": "address"},
                            {"name": "b", "type": "uint256"},
                        ],
                    }
                ],
            }
        ]
        entry = abi_to_entries(abi, "test")[0]
        assert entry.topic0 == keccak256(b"Filled((address,uint256))").hex()
        assert entry.topic0 != keccak256(b"Filled(tuple)").hex()

    def test_diamond_proxy_detected_from_tuple_abi(self):
        # With correct selectors, a Diamond facet ABI now intersects the
        # hex selector table and detect_proxy_pattern returns "diamond".
        abi = DIAMOND_CUT_ABI + [
            {"type": "function", "name": "facets", "inputs": [],
             "outputs": [], "stateMutability": "view"}
        ]
        entries = abi_to_entries(abi, "foundry-artifact")
        sels = [e.selector for e in entries if e.selector]
        assert "1f931c1c" in sels  # diamondCut
        assert "7a0ed627" in sels  # facets()
        assert detect_proxy_pattern(sels) == "diamond"


# ── #1796: malformed / non-UTF8 artifacts degrade, not crash ───────────────


class TestArtifactCrashGuards:
    def test_foundry_toplevel_list_no_crash(self, tmp_path):
        # A top-level JSON array (valid JSON, wrong shape) must not raise
        # AttributeError on data.get(); it degrades to [].
        art = tmp_path / "arr.json"
        art.write_text("[]")
        assert extract_abi_from_foundry_artifact(art) == []

    def test_foundry_non_utf8_no_crash(self, tmp_path):
        # A non-UTF8 payload raises UnicodeDecodeError from read_text().
        art = tmp_path / "bin.json"
        art.write_bytes(b"\xff\xfe\x00not utf8")
        assert extract_abi_from_foundry_artifact(art) == []

    def test_hardhat_toplevel_list_no_crash(self, tmp_path):
        art = tmp_path / "arr.json"
        art.write_text("[1, 2, 3]")
        assert extract_abi_from_hardhat_artifact(art) == []

    def test_hardhat_non_utf8_no_crash(self, tmp_path):
        art = tmp_path / "bin.json"
        art.write_bytes(b"\xff\xfe\x00")
        assert extract_abi_from_hardhat_artifact(art) == []

    def test_run_survives_planted_foundry_artifacts(self, tmp_path):
        # Planted files under out/ (non-UTF8 + top-level array) must not
        # escape and crash the whole phase.
        out = tmp_path / "out" / "Bad.sol"
        out.mkdir(parents=True)
        (out / "Bad.json").write_bytes(b"\xff\xfe not utf8 garbage")
        (out / "Arr.json").write_text("[]")
        afs = run_abi_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
        )
        assert isinstance(afs, list)


# ── #1796: abi_to_entries tolerates non-dict / null-shaped members ──────────


class TestAbiToEntriesRobustness:
    def test_null_inputs_and_outputs_no_crash(self):
        # "inputs": null → old code did `for inp in None` → TypeError.
        abi = [
            {
                "type": "function",
                "name": "foo",
                "inputs": None,
                "outputs": None,
                "stateMutability": "nonpayable",
            }
        ]
        entries = abi_to_entries(abi, "heimdall")
        assert len(entries) == 1
        assert entries[0].name == "foo"
        assert entries[0].inputs == []
        assert entries[0].outputs == []
        assert entries[0].selector == function_selector("foo()")

    def test_bare_string_param_skipped(self):
        # A bare-string member → old code did `inp.get(...)` → AttributeError.
        abi = [
            {
                "type": "function",
                "name": "bar",
                "inputs": ["address", {"name": "x", "type": "uint256"}],
            }
        ]
        entries = abi_to_entries(abi, "heimdall")
        assert len(entries) == 1
        # Non-dict member dropped; only the well-formed param survives.
        assert entries[0].inputs == [{"name": "x", "type": "uint256"}]

    def test_non_dict_abi_member_skipped(self):
        abi = ["notadict", 42, {"type": "function", "name": "ok", "inputs": []}]
        entries = abi_to_entries(abi, "heimdall")
        assert [e.name for e in entries] == ["ok"]


# ── #1796: RPC sourced from scope.chains[].rpcUrl (bytecode sub-layer) ──────


class TestRpcSourcing:
    def test_extract_addresses_carries_rpc_url(self):
        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://rpc.example",
                    "addresses": {"vault": "0xABC"},
                }
            ]
        }
        entries = _extract_addresses(scope)
        assert entries[0]["rpcUrl"] == "https://rpc.example"

    def test_bytecode_sublayer_uses_scope_rpc(self, tmp_path, monkeypatch):
        # #1796: rpcEndpoints never existed on Environment, so default_rpc was
        # always "" and the bytecode sub-layer never ran. It must now fire off
        # scope.chains[].rpcUrl. Before the fix _fetch_bytecode_cast is never
        # called (no captured rpc_url).
        captured: dict = {}

        def fake_which(tool):
            return tool == "cast"

        def fake_fetch(address, rpc_url, repo):
            captured["address"] = address
            captured["rpc_url"] = rpc_url
            return ""  # empty bytecode → skip downstream tool sub-layers

        monkeypatch.setattr(abi_mod, "which", fake_which)
        monkeypatch.setattr(abi_mod, "_fetch_bytecode_cast", fake_fetch)

        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://rpc.example",
                    "addresses": {"vault": "0xABC"},
                }
            ]
        }
        run_abi_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={}, skip_tools=False
        )
        assert captured.get("address") == "0xABC"
        assert captured.get("rpc_url") == "https://rpc.example"


# ── #1796: dead code removed ───────────────────────────────────────────────


def test_dead_code_removed():
    # _selector_from_signature (always "") and _extract_abi_solc (no callers,
    # unsafe argv) were deleted.
    assert not hasattr(abi_mod, "_selector_from_signature")
    assert not hasattr(abi_mod, "_extract_abi_solc")


# ── #2746: build-info JSONs are never read whole ──────────────────────────


class TestBuildInfoNotRead:
    def test_foundry_skips_build_info(self, tmp_path):
        # A solc build-info JSON is the whole standard-json input+output for the
        # source tree — routinely tens to hundreds of MB — and has no top-level
        # "abi" key, yet both finders returned it and the reader loaded it whole
        # just to return []. (#2746)
        _make_foundry_artifact(tmp_path, "Vault", SAMPLE_ABI)
        bi = tmp_path / "out" / "build-info"
        bi.mkdir(parents=True)
        (bi / "7f3a.json").write_text(json.dumps({"input": {}, "output": {}}))
        arts = _find_foundry_artifacts(tmp_path)
        assert [p.name for p in arts] == ["Vault.json"]

    def test_hardhat_skips_build_info(self, tmp_path):
        # Hardhat with paths.sources != "contracts" makes the finder fall back
        # to repo/artifacts, which is exactly where build-info/ lives. (#2746)
        src = tmp_path / "artifacts" / "src" / "Vault.sol"
        src.mkdir(parents=True)
        (src / "Vault.json").write_text(json.dumps({"abi": SAMPLE_ABI}))
        bi = tmp_path / "artifacts" / "build-info"
        bi.mkdir(parents=True)
        (bi / "abc.json").write_text(json.dumps({"input": {}, "output": {}}))
        arts = _find_hardhat_artifacts(tmp_path)
        assert [p.name for p in arts] == ["Vault.json"]

    def test_oversized_artifact_not_read(self, tmp_path):
        # Guard the readers too: a build-info-sized file reached by any other
        # path must not be materialised in memory. (#2746)
        art = tmp_path / "huge.json"
        art.write_text(json.dumps({"abi": SAMPLE_ABI}))
        assert extract_abi_from_foundry_artifact(art) != []
        with open(art, "a") as fh:
            fh.write(" " * (abi_mod._MAX_ARTIFACT_BYTES + 1))
        assert extract_abi_from_foundry_artifact(art) == []
        assert extract_abi_from_hardhat_artifact(art) == []

    def test_size_cap_on_missing_file_degrades(self, tmp_path):
        # An unstattable path must degrade through the reader's own except,
        # never raise out of the size check. (#2746)
        assert abi_mod._artifact_exceeds_size_cap(tmp_path / "gone.json") is False
        assert extract_abi_from_foundry_artifact(tmp_path / "gone.json") == []


# ── #2995: "debug" in a contract name is not a debug sidecar ──────────────


class TestDebugNamedArtifacts:
    def test_foundry_keeps_debug_named_contract(self, tmp_path):
        # A target shipping src/DebugToken.sol was silently dropped by the
        # `"debug" in p.name.lower()` clause: no AbiFingerprint, no selectors
        # for proxy detection, no log line, no skippedReason. (#2995)
        _make_foundry_artifact(tmp_path, "DebugToken", SAMPLE_ABI)
        arts = _find_foundry_artifacts(tmp_path)
        assert [p.name for p in arts] == ["DebugToken.json"]

    def test_hardhat_keeps_debug_named_contract(self, tmp_path):
        # Same defect in the Hardhat finder. (#2995)
        _make_hardhat_artifact(tmp_path, "Debugger", SAMPLE_ABI)
        arts = _find_hardhat_artifacts(tmp_path)
        assert [p.name for p in arts] == ["Debugger.json"]

    def test_dbg_sidecar_still_dropped(self, tmp_path):
        # `.dbg.json` is the real Hardhat sidecar convention and stays out —
        # even for a contract whose name contains "Debug". (#2995)
        out = tmp_path / "out" / "DebugToken.sol"
        out.mkdir(parents=True)
        (out / "DebugToken.json").write_text(json.dumps({"abi": SAMPLE_ABI}))
        (out / "DebugToken.dbg.json").write_text("{}")
        arts = _find_foundry_artifacts(tmp_path)
        assert [p.name for p in arts] == ["DebugToken.json"]


# ── #2747: tuple/struct params in a resolved selector signature ───────────


class TestSelectorSignatureTupleParams:
    def test_diamond_cut_struct_param_not_shredded(self):
        # The old r"\(([^)]*)\)" stopped at the first inner ")", turning
        # diamondCut((address,uint8,bytes4[])[],address,bytes) into the bogus
        # types ["(address", "uint8", "bytes4[]"] and silently dropping
        # ",address,bytes" — which then reaches p5 as an uncompilable handler
        # signature. (#2747)
        sfs = [
            {
                "detectedSelectors": [
                    {
                        "selector": "1f931c1c",
                        "signatures": [
                            "diamondCut((address,uint8,bytes4[])[],"
                            "address,bytes)"
                        ],
                        "source": "offline",
                    }
                ]
            }
        ]
        entry = selectors_to_abi_entries(sfs)[0]
        assert entry.name == "diamondCut"
        assert [i["type"] for i in entry.inputs] == [
            "(address,uint8,bytes4[])[]",
            "address",
            "bytes",
        ]

    def test_nested_tuple_param_kept_whole(self):
        # Nested components must not split either. (#2747)
        sfs = [
            {
                "detectedSelectors": [
                    {
                        "selector": "deadbeef",
                        "signatures": ["fill(((address,uint256),bytes32),uint8)"],
                    }
                ]
            }
        ]
        entry = selectors_to_abi_entries(sfs)[0]
        assert [i["type"] for i in entry.inputs] == [
            "((address,uint256),bytes32)",
            "uint8",
        ]

    def test_flat_signature_unchanged(self):
        # The common flat case keeps behaving exactly as before. (#2747)
        sfs = [
            {
                "detectedSelectors": [
                    {
                        "selector": "a9059cbb",
                        "signatures": ["transfer(address,uint256)"],
                    }
                ]
            }
        ]
        entry = selectors_to_abi_entries(sfs)[0]
        assert entry.name == "transfer"
        assert [i["type"] for i in entry.inputs] == ["address", "uint256"]

    def test_no_arg_signature_has_no_inputs(self):
        sfs = [
            {
                "detectedSelectors": [
                    {"selector": "5c60da1b", "signatures": ["implementation()"]}
                ]
            }
        ]
        assert selectors_to_abi_entries(sfs)[0].inputs == []

    def test_malformed_signature_degrades(self):
        # The index-based parse replacing the regex must still degrade an
        # unbalanced signature to "no inputs" rather than raise or slice
        # backwards. (#2747)
        sfs = [
            {
                "detectedSelectors": [
                    {"selector": "00000000", "signatures": ["broken(address"]}
                ]
            }
        ]
        entry = selectors_to_abi_entries(sfs)[0]
        assert entry.inputs == []


# ── #2751: unsanitised scope labels in raw-output filenames ───────────────


class TestRawOutputLabelSlug:
    def test_slash_in_address_label_does_not_crash(self, tmp_path):
        # A forge fully-qualified label ("src/Vault.sol:Vault") is the natural
        # form of a scope.chains[].addresses key; interpolated straight into the
        # save_raw filename it aimed the write at a non-existent directory and
        # FileNotFoundError killed the entire ABI-fingerprinting phase. (#2751)
        scope = {
            "chains": [
                {"chainId": 1, "addresses": {"src/Vault.sol:Vault": "0xAAA"}}
            ]
        }
        fingerprint = {
            "selectorFingerprints": [
                {
                    "address": "0xAAA",
                    "detectedSelectors": [
                        {
                            "selector": "a9059cbb",
                            "signatures": ["transfer(address,uint256)"],
                        }
                    ],
                }
            ]
        }
        out = tmp_path / "output"
        afs = run_abi_fingerprint(
            tmp_path,
            scope=scope,
            fingerprint=fingerprint,
            environment={},
            output_dir=out,
            skip_tools=True,
        )
        assert [a.address for a in afs] == ["0xAAA"]
        written = [p.name for p in (out / "raw").glob("*.txt")]
        assert written == ["abi-src-vault-sol-vault.txt"]

    def test_traversal_label_cannot_escape_output_dir(self, tmp_path):
        # "x/../../pwned" additionally wrote outside output_dir wherever the
        # intermediate directories happened to exist. (#2751)
        scope = {
            "chains": [{"chainId": 1, "addresses": {"../../pwned": "0xAAA"}}]
        }
        fingerprint = {
            "selectorFingerprints": [
                {
                    "address": "0xAAA",
                    "detectedSelectors": [{"selector": "a9059cbb"}],
                }
            ]
        }
        out = tmp_path / "a" / "b" / "output"
        run_abi_fingerprint(
            tmp_path,
            scope=scope,
            fingerprint=fingerprint,
            environment={},
            output_dir=out,
            skip_tools=True,
        )
        assert not (tmp_path / "pwned.txt").exists()
        assert [p.name for p in (out / "raw").glob("*.txt")] == ["abi-pwned.txt"]

    def test_slug_collapses_path_separators(self):
        assert abi_mod._slug("src/Vault.sol:Vault") == "src-vault-sol-vault"
        assert abi_mod._slug("Vault/Impl") == "vault-impl"
        assert abi_mod._slug("///") == ""


# ── #2753: beacon detection needs a beacon-specific signal ────────────────


class TestBeaconDetection:
    def test_plain_factory_getter_is_not_a_beacon(self):
        # `contract Factory { address public implementation; ... }` yields
        # selectors ['5c60da1b', ...] and was declared a beacon proxy, which
        # bytecode_arch_viz then propagated as the whole target's upgrade
        # model. A lone getter is not evidence — withhold the verdict. (#2753)
        assert detect_proxy_pattern(["5c60da1b", "64f2d4b9"]) == "none"
        assert detect_proxy_pattern(["5c60da1b"]) == "none"

    def test_upgradeable_beacon_detected(self):
        # The canonical OpenZeppelin UpgradeableBeacon — implementation() +
        # upgradeTo(address) + owner() — used to report "none" because
        # `len(proxy_overlap) <= 1` was false. (#2753)
        sels = ["5c60da1b", "3659cfe6", "8da5cb5b"]
        assert detect_proxy_pattern(sels) == "beacon"

    def test_erc1967_beacon_slot_in_bytecode_detected(self):
        # A BeaconProxy carries the ERC-1967 beacon slot as a PUSH32 constant —
        # the one hard on-chain beacon signal. (#2753)
        code = "0x7f" + abi_mod._ERC1967_BEACON_SLOT + "5460"
        assert detect_proxy_pattern([], code) == "beacon"

    def test_transparent_proxy_not_relabelled_beacon(self):
        # admin() present → transparent, not beacon, even with the triple.
        sels = list(_PROXY_SELECTORS.keys()) + ["8da5cb5b"]
        assert detect_proxy_pattern(sels) == "transparent"

    def test_uups_not_relabelled_beacon(self):
        # proxiableUUID present → UUPS, not beacon. (#2753)
        sels = ["5c60da1b", "3659cfe6", "8da5cb5b", "52d1902d"]
        assert detect_proxy_pattern(sels) == "uups"


# ── #2992: anonymous events emit no topic0 ────────────────────────────────


class TestAnonymousEventTopic0:
    def test_anonymous_event_has_no_topic0(self):
        # An anonymous event's first log topic is its first indexed argument,
        # not keccak256(signature) — recording the hash fabricates a value that
        # p10 monitors and p6 log assertions can never match. (#2992)
        abi = [
            {
                "type": "event",
                "name": "Secret",
                "anonymous": True,
                "inputs": [{"name": "a", "type": "address"}],
            }
        ]
        entry = abi_to_entries(abi, "foundry-artifact")[0]
        assert entry.name == "Secret"
        assert entry.topic0 == ""

    def test_non_anonymous_event_keeps_topic0(self):
        abi = [
            {
                "type": "event",
                "name": "Secret",
                "anonymous": False,
                "inputs": [{"name": "a", "type": "address"}],
            }
        ]
        entry = abi_to_entries(abi, "foundry-artifact")[0]
        assert entry.topic0 == keccak256(b"Secret(address)").hex()


# ── #2998: cast "0x" means no code at this address ────────────────────────


class TestCodelessAddress:
    def test_fetch_bytecode_returns_empty_for_0x(self, tmp_path, monkeypatch):
        # `cast code` on an EOA / undeployed address exits 0 with stdout "0x\n";
        # returning that truthy string sent the phase down the bytecode
        # branch. (#2998)
        import subprocess

        def fake_run(cmd, **kwargs):
            return subprocess.CompletedProcess(cmd, 0, stdout="0x\n", stderr="")

        monkeypatch.setattr(abi_mod, "run", fake_run)
        assert abi_mod._fetch_bytecode_cast("0xEOA", "http://rpc", tmp_path) == ""

    def test_fetch_bytecode_returns_real_code(self, tmp_path, monkeypatch):
        import subprocess

        def fake_run(cmd, **kwargs):
            return subprocess.CompletedProcess(
                cmd, 0, stdout="0x6080604052\n", stderr=""
            )

        monkeypatch.setattr(abi_mod, "run", fake_run)
        code = abi_mod._fetch_bytecode_cast("0xC0DE", "http://rpc", tmp_path)
        assert code == "0x6080604052"

    def test_codeless_address_skips_bytecode_sublayers(self, tmp_path, monkeypatch):
        # No evmole/heimdall run and no bytecode-analysis-*.txt claiming an
        # all-false analysis for an address that simply has no code. (#2998)
        import subprocess

        calls: list[str] = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd[0])
            if cmd[0] == "cast":
                return subprocess.CompletedProcess(cmd, 0, stdout="0x\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(abi_mod, "run", fake_run)
        monkeypatch.setattr(abi_mod, "which", lambda tool: True)

        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "http://rpc",
                    "addresses": {"owner": "0xEOA"},
                }
            ]
        }
        out = tmp_path / "output"
        run_abi_fingerprint(
            tmp_path,
            scope=scope,
            fingerprint={},
            environment={},
            output_dir=out,
            skip_tools=False,
        )
        assert calls == ["cast"]
        assert not (out / "raw" / "bytecode-analysis-owner.txt").exists()


# ── #3000: merge must not delete keyless / same-named entries ─────────────


class TestMergeKeylessEntries:
    def test_fallback_survives_merge(self):
        # abi_to_entries leaves selector and name empty for fallback/receive, so
        # the dict-only result dropped them entirely — the presence of a payable
        # fallback vanished from recoveredABI. (#3000)
        existing = [
            AbiEntry(name="", selector="", type="fallback", source="heimdall")
        ]
        result = _merge_entries(existing, [])
        assert [e.type for e in result] == ["fallback"]

    def test_receive_from_new_survives_merge(self):
        result = _merge_entries(
            [AbiEntry(selector="a9059cbb", type="function", source="offline")],
            [AbiEntry(type="receive", mutability="payable", source="heimdall")],
        )
        types = sorted(e.type for e in result)
        assert types == ["function", "receive"]

    def test_function_and_event_of_same_name_do_not_collide(self):
        # Both key on the bare name "Transfer" under the old scheme, so only
        # one survived. (#3000)
        fn = AbiEntry(name="Transfer", type="function", source="evmole")
        ev = AbiEntry(
            name="Transfer", topic0="ddf252ad", type="event", source="heimdall"
        )
        result = _merge_entries([fn], [ev])
        assert sorted(e.type for e in result) == ["event", "function"]

    def test_keyless_entries_are_not_deduped_away(self):
        # Two entries with no type, no selector and no name are both kept
        # rather than silently collapsed. (#3000)
        result = _merge_entries(
            [AbiEntry(source="heimdall")], [AbiEntry(source="evmole")]
        )
        assert len(result) == 2


# ── #3003: _primary_source tie-break is stable ────────────────────────────


class TestPrimarySourceDeterminism:
    def test_equal_priority_tie_is_stable(self):
        # {"evmole", "heimdall"} are both priority 3; the old set scan returned
        # whichever came first in iteration order, so af.source flipped between
        # runs for byte-identical input and churned the committed artifact.
        # (#3003)
        entries = [AbiEntry(source="evmole"), AbiEntry(source="heimdall")]
        first = _primary_source(entries)
        assert first == _primary_source(list(reversed(entries)))
        assert first in ("evmole", "heimdall")

    def test_tie_independent_of_hash_seed(self):
        # Same value under a different string-hash seed. (#3003)
        import subprocess
        import sys

        script = (
            "from audit_core.models import AbiEntry;"
            "from audit_core.phases.p1_fingerprinting.abi_fingerprint "
            "import _primary_source;"
            "print(_primary_source([AbiEntry(source='evmole'),"
            "AbiEntry(source='heimdall'),AbiEntry(source='offline')]))"
        )
        seen = set()
        for seed in ("0", "1", "2", "3"):
            proc = subprocess.run(
                [sys.executable, "-c", script],
                capture_output=True,
                text=True,
                env={"PYTHONHASHSEED": seed, "PATH": "/usr/bin:/bin"},
            )
            seen.add(proc.stdout.strip())
        assert len(seen) == 1, seen

    def test_priority_still_wins_over_name(self):
        entries = [AbiEntry(source="selector-only"), AbiEntry(source="evmole")]
        assert _primary_source(entries) == "evmole"


def test_artefact_fingerprints_carry_the_contract_name(tmp_path) -> None:
    # Artefact-derived fingerprints had only an empty `address`, which every
    # consumer read as a wildcard: their selectors merged into the label map of
    # every address, one dependency artefact's proxyPattern became the whole
    # target's verdict, and p5's handler generator resolved every contract to
    # "Unknown" — emitting Handler_Unknown.t.sol, Handler_Unknown_2.t.sol, …
    # for the whole repo. (#2757)
    import json as _json

    from audit_core.models import AbiFingerprint
    from audit_core.phases.p1_fingerprinting.abi_fingerprint import (
        _artifact_contract_name,
    )

    assert "name" in {f.name for f in __import__("dataclasses").fields(AbiFingerprint)}

    hardhat = tmp_path / "Vault.json"
    hardhat.write_text(_json.dumps({"contractName": "Vault", "abi": []}))
    assert _artifact_contract_name(hardhat) == "Vault"

    foundry = tmp_path / "Router.json"
    foundry.write_text(_json.dumps({"abi": [], "metadata": {"settings": {
        "compilationTarget": {"src/Router.sol": "Router"}}}}))
    assert _artifact_contract_name(foundry) == "Router"

    # no declared name → the file stem, never blank
    bare = tmp_path / "Thing.json"
    bare.write_text(_json.dumps({"abi": []}))
    assert _artifact_contract_name(bare) == "Thing"
    assert _artifact_contract_name(tmp_path / "missing.json") == "missing"


# ── #3220: the runtime is disassembled once per address, not twice ─────────


#: PUSH1 0x00; GAS; DELEGATECALL; STOP — a real 0xf4 opcode, so the
#: delegatecall fallback in detect_proxy_pattern fires.
DELEGATECALL_BYTECODE = "60005af400"


def _counting_disassemble(monkeypatch) -> list[str]:
    """Patch structural_fingerprint.disassemble to record every pass. (#3220)"""
    from audit_core.phases.p1_fingerprinting import structural_fingerprint as sf_mod

    calls: list[str] = []
    real = sf_mod.disassemble

    def counting(bytecode_hex):
        calls.append(bytecode_hex)
        return real(bytecode_hex)

    monkeypatch.setattr(sf_mod, "disassemble", counting)
    return calls


def test_detect_proxy_pattern_reuses_precomputed_bytecode_info(monkeypatch):
    # detect_proxy_pattern re-disassembled the runtime just to read the one
    # delegatecall flag the caller had already computed. For a 24 KB contract
    # matching no proxy selector table — the common case, which is exactly what
    # reaches the fallback — that walked ~24 000 bytes and materialised ~20 000
    # instruction tuples a second time for an identical result. (#3220)
    info = infer_mutability_from_bytecode(DELEGATECALL_BYTECODE)
    assert info["hasDelegatecall"]

    calls = _counting_disassemble(monkeypatch)
    assert detect_proxy_pattern(
        ["5c60da1b"], DELEGATECALL_BYTECODE, info
    ) == "transparent"
    assert calls == []


def test_detect_proxy_pattern_without_info_still_disassembles(monkeypatch):
    # A falsy mapping means "not precomputed", never "no delegatecall": an empty
    # dict must not silently suppress the fallback and downgrade a real proxy to
    # "none". Omitting the argument keeps the original behaviour. (#3220)
    assert detect_proxy_pattern(
        ["5c60da1b"], DELEGATECALL_BYTECODE
    ) == "transparent"
    assert detect_proxy_pattern(
        ["5c60da1b"], DELEGATECALL_BYTECODE, {}
    ) == "transparent"

    calls = _counting_disassemble(monkeypatch)
    detect_proxy_pattern(["5c60da1b"], DELEGATECALL_BYTECODE, {})
    assert len(calls) == 1


def test_run_disassembles_each_address_once(tmp_path, monkeypatch):
    # run_abi_fingerprint computed infer_mutability_from_bytecode for its
    # mutability summary and then handed the same string to detect_proxy_pattern,
    # which disassembled it again — 2N full pure-Python passes for N on-chain
    # addresses in scope. (#3220)
    calls = _counting_disassemble(monkeypatch)
    monkeypatch.setattr(abi_mod, "which", lambda tool: tool == "cast")
    monkeypatch.setattr(
        abi_mod,
        "_fetch_bytecode_cast",
        lambda address, rpc_url, repo: DELEGATECALL_BYTECODE,
    )

    scope = {
        "chains": [
            {
                "chainId": 1,
                "rpcUrl": "https://rpc.example",
                "addresses": {"vault": "0xABC"},
            }
        ]
    }
    fingerprint = {
        "selectorFingerprints": [
            {
                "address": "0xABC",
                "detectedSelectors": [
                    {"selector": "5c60da1b", "signatures": ["implementation()"]}
                ],
            }
        ]
    }
    afs = run_abi_fingerprint(
        tmp_path,
        scope=scope,
        fingerprint=fingerprint,
        environment={},
        skip_tools=False,
    )
    # The verdict is unchanged — only the number of passes is.
    assert afs[0].proxyPattern == "transparent"
    assert calls == [DELEGATECALL_BYTECODE]


# ── #3222: header and source table describe only implemented sub-layers ────


def test_module_docstring_lists_only_implemented_sublayers():
    # The header advertised four sub-layers, including "Calldata/revert decoders
    # (cast 4byte-decode)" and solc source extraction. No code path in the module
    # produces either, so an operator reading the header — or a checklist derived
    # from it — could close Phase 1 believing revert data had been decoded and
    # solc ABIs extracted, without running an equivalent step. (#3222)
    import re as _re

    doc = abi_mod.__doc__ or ""
    numbered = [
        ln.strip() for ln in doc.splitlines() if _re.match(r"^\s*\d+\.\s", ln)
    ]
    assert len(numbered) == 3
    listed = " ".join(numbered)
    assert "4byte-decode" not in listed
    assert "solc" not in listed


def test_source_priority_table_has_no_unreachable_rows():
    # "solc": 5, "etherscan": 4 and "cast-4byte-decode": 2 sat in the priority
    # table, and solc/etherscan in _score_confidence's `authoritative` set, yet
    # nothing in this module ever emits those sources — dead rows that read as
    # implemented capability. (#3222)
    assert "solc" not in abi_mod._SOURCE_PRIORITY
    assert "etherscan" not in abi_mod._SOURCE_PRIORITY
    assert "cast-4byte-decode" not in abi_mod._SOURCE_PRIORITY
    # No source the phase cannot produce may earn a "high" confidence.
    assert _score_confidence([AbiEntry(source="solc")]) == "low"
    assert _score_confidence([AbiEntry(source="etherscan")]) == "low"


def test_reachable_sources_keep_their_ranking():
    # Dropping the dead rows must not reorder the sources the module really
    # produces — the surviving levels keep their original numbering. (#3222)
    assert _primary_source(
        [AbiEntry(source="selector-only"), AbiEntry(source="foundry-artifact")]
    ) == "foundry-artifact"
    assert _primary_source(
        [AbiEntry(source="offline"), AbiEntry(source="evmole")]
    ) == "evmole"
    assert _score_confidence([AbiEntry(source="foundry-artifact")]) == "high"
    assert _score_confidence([AbiEntry(source="hardhat-artifact")]) == "high"
    assert _score_confidence([AbiEntry(source="heimdall")]) == "medium"
    assert _score_confidence([AbiEntry(source="selector-only")]) == "low"
