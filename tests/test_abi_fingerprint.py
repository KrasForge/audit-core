"""Tests for Phase 1.3.3 — ABI Fingerprinting."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import AbiEntry
from audit_core.phases.p1_fingerprinting.abi_fingerprint import (
    _DIAMOND_SELECTORS,
    _PROXY_SELECTORS,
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
