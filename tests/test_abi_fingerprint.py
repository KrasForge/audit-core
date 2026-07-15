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
        sels = ["5c60da1b"]  # just implementation()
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
    # Proxy pattern detection uses selector text, which is the signature string
    # from abi_to_entries (e.g. "implementation()")
    # The detect_proxy_pattern works with hex selectors, so proxy won't be
    # detected from ABI signatures alone — proxyPattern defaults to "none"
    assert afs[0].proxyPattern in ("transparent", "none")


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
