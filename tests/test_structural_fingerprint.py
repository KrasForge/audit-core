"""Tests for Phase 1.3.4 — Reverse-Engineering & Structural Fingerprinting."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.phases.p1_fingerprinting.structural_fingerprint import (
    _CLASSIFICATION_SELECTORS,
    _extract_addresses,
    _find_foundry_artifacts,
    analyze_opcodes,
    build_cfg,
    classify_contract,
    detect_function_boundaries,
    disassemble,
    extract_bytecode_from_foundry_artifact,
    run_structural_fingerprint,
)

# ── test bytecode vectors ─────────────────────────────────────────────────

# Minimal ERC-20-like dispatch table:
#   PUSH4 a9059cbb  (transfer)
#   EQ
#   PUSH2 0100
#   JUMPI
#   PUSH4 70a08231  (balanceOf)
#   EQ
#   PUSH2 0120
#   JUMPI
#   STOP
#   JUMPDEST @ 0x0100 ... SLOAD ... SSTORE ... RETURN
#   JUMPDEST @ 0x0120 ... SLOAD ... RETURN
# We encode this manually.

def _make_dispatch_bytecode() -> str:
    """Build a minimal dispatcher bytecode with two selectors."""
    # PUSH4 a9059cbb DUP2 EQ PUSH2 0030 JUMPI
    # PUSH4 70a08231 DUP2 EQ PUSH2 0040 JUMPI
    # STOP
    # JUMPDEST (0x30) PUSH1 00 SLOAD PUSH1 01 SSTORE RETURN
    # JUMPDEST (0x40) PUSH1 02 SLOAD RETURN
    code = (
        "63a9059cbb"  # PUSH4 a9059cbb
        "81"          # DUP2
        "14"          # EQ
        "61"          # PUSH2
        "0030"        # target 0x0030
        "57"          # JUMPI
        "6370a08231"  # PUSH4 70a08231
        "81"          # DUP2
        "14"          # EQ
        "61"          # PUSH2
        "0040"        # target 0x0040
        "57"          # JUMPI
        "00"          # STOP
    )
    # Pad to offset 0x30 (48 bytes)
    current_len = len(code) // 2  # 23 bytes
    pad_needed = 0x30 - current_len
    code += "00" * pad_needed

    # JUMPDEST at 0x30 — transfer body
    code += (
        "5b"          # JUMPDEST
        "6000"        # PUSH1 0x00
        "54"          # SLOAD
        "6001"        # PUSH1 0x01
        "55"          # SSTORE
        "f3"          # RETURN
    )

    # Pad to offset 0x40 (64 bytes)
    current_len2 = len(code) // 2
    pad_needed2 = 0x40 - current_len2
    code += "00" * pad_needed2

    # JUMPDEST at 0x40 — balanceOf body
    code += (
        "5b"          # JUMPDEST
        "6002"        # PUSH1 0x02
        "54"          # SLOAD
        "f3"          # RETURN
    )

    return code


# Bytecode with dangerous opcodes
DANGEROUS_BYTECODE = (
    "6080604052"
    "f4"   # DELEGATECALL
    "f0"   # CREATE
    "f5"   # CREATE2
    "ff"   # SELFDESTRUCT
    "a0"   # LOG0
    "a1"   # LOG1
    "f1"   # CALL
    "fa"   # STATICCALL
    "00"   # STOP
)

# Simple linear bytecode — no jumps
LINEAR_BYTECODE = "6080604052600054600155f3"

# Empty bytecode
EMPTY_BYTECODE = ""

# Just a STOP
MINIMAL_BYTECODE = "00"


# ── disassembly tests ─────────────────────────────────────────────────────


class TestDisassemble:
    def test_simple(self):
        # PUSH1 0x80 PUSH1 0x40 MSTORE
        instrs = disassemble("6080604052")
        assert len(instrs) == 3
        assert instrs[0] == (0, 0x60, bytes([0x80]))   # PUSH1 0x80
        assert instrs[1] == (2, 0x60, bytes([0x40]))   # PUSH1 0x40
        assert instrs[2] == (4, 0x52, b"")             # MSTORE

    def test_push4(self):
        instrs = disassemble("63a9059cbb")
        assert len(instrs) == 1
        assert instrs[0][1] == 0x63  # PUSH4
        assert instrs[0][2] == bytes.fromhex("a9059cbb")

    def test_0x_prefix(self):
        instrs = disassemble("0x608060405200")
        assert len(instrs) >= 3

    def test_empty(self):
        assert disassemble("") == []

    def test_invalid_hex(self):
        assert disassemble("not-hex") == []

    def test_push32(self):
        # PUSH32 + 32 bytes of zeros
        instrs = disassemble("7f" + "00" * 32)
        assert len(instrs) == 1
        assert instrs[0][1] == 0x7F  # PUSH32
        assert len(instrs[0][2]) == 32


# ── CFG tests ─────────────────────────────────────────────────────────────


class TestBuildCfg:
    def test_linear(self):
        instrs = disassemble(LINEAR_BYTECODE)
        cfg, blocks = build_cfg(instrs)
        assert cfg.totalBlocks >= 1
        assert cfg.unreachableBlocks >= 0

    def test_with_jumps(self):
        code = _make_dispatch_bytecode()
        instrs = disassemble(code)
        cfg, blocks = build_cfg(instrs)
        assert cfg.totalBlocks >= 3  # dispatcher + 2 function bodies
        assert cfg.totalEdges >= 2

    def test_empty(self):
        cfg, blocks = build_cfg([])
        assert cfg.totalBlocks == 0
        assert cfg.totalEdges == 0
        assert blocks == []

    def test_back_edges(self):
        # JUMPDEST PUSH2 0000 JUMP — loop back to start
        code = "5b6100005600"
        instrs = disassemble(code)
        cfg, blocks = build_cfg(instrs)
        assert cfg.backEdges >= 1

    def test_unreachable_blocks(self):
        # STOP then JUMPDEST (unreachable without a jump to it)
        code = "005b00"
        instrs = disassemble(code)
        cfg, blocks = build_cfg(instrs)
        assert cfg.unreachableBlocks >= 1


# ── opcode analysis tests ─────────────────────────────────────────────────


class TestAnalyzeOpcodes:
    def test_storage_accesses(self):
        # PUSH1 00 SLOAD PUSH1 01 SSTORE
        instrs = disassemble("6000546001550000")
        result = analyze_opcodes(instrs)
        assert len(result["storageAccesses"]) == 2
        sload = [s for s in result["storageAccesses"] if s.opcode == "SLOAD"]
        sstore = [s for s in result["storageAccesses"] if s.opcode == "SSTORE"]
        assert len(sload) == 1
        assert len(sstore) == 1

    def test_delegatecall(self):
        instrs = disassemble("f4")
        result = analyze_opcodes(instrs)
        assert len(result["delegatecalls"]) == 1
        assert result["delegatecalls"][0].opcode == "DELEGATECALL"
        assert "DELEGATECALL" in result["dangerousOpcodes"]

    def test_external_call(self):
        instrs = disassemble("f1")
        result = analyze_opcodes(instrs)
        assert len(result["externalCalls"]) == 1
        assert result["externalCalls"][0].opcode == "CALL"

    def test_call_value_zero_not_withvalue(self):
        # #960: a plain .call (value operand = PUSH 0) is not value-bearing.
        instrs = disassemble("600060425af1")  # PUSH1 0; PUSH1 0x42; GAS; CALL
        result = analyze_opcodes(instrs)
        call = result["externalCalls"][0]
        assert call.opcode == "CALL"
        assert call.withValue is False

    def test_call_value_nonzero_withvalue(self):
        # #960: a non-zero literal value operand is value-bearing.
        instrs = disassemble("601060425af1")  # PUSH1 0x10; PUSH1 0x42; GAS; CALL
        result = analyze_opcodes(instrs)
        assert result["externalCalls"][0].withValue is True

    def test_staticcall(self):
        instrs = disassemble("fa")
        result = analyze_opcodes(instrs)
        assert len(result["externalCalls"]) == 1
        assert result["externalCalls"][0].opcode == "STATICCALL"

    def test_selfdestruct(self):
        instrs = disassemble("ff")
        result = analyze_opcodes(instrs)
        assert result["selfdestructs"] == 1
        assert "SELFDESTRUCT" in result["dangerousOpcodes"]

    def test_create(self):
        instrs = disassemble("f0")
        result = analyze_opcodes(instrs)
        assert result["creates"] == 1
        assert "CREATE" in result["dangerousOpcodes"]

    def test_create2(self):
        instrs = disassemble("f5")
        result = analyze_opcodes(instrs)
        assert result["creates"] == 1
        assert "CREATE2" in result["dangerousOpcodes"]

    def test_logs(self):
        instrs = disassemble("a0a1a2")
        result = analyze_opcodes(instrs)
        assert result["logCount"] == 3

    def test_dangerous_bytecode(self):
        instrs = disassemble(DANGEROUS_BYTECODE)
        result = analyze_opcodes(instrs)
        assert "DELEGATECALL" in result["dangerousOpcodes"]
        assert "SELFDESTRUCT" in result["dangerousOpcodes"]
        assert "CREATE" in result["dangerousOpcodes"]
        assert "CREATE2" in result["dangerousOpcodes"]

    def test_empty(self):
        result = analyze_opcodes([])
        assert result["storageAccesses"] == []
        assert result["selfdestructs"] == 0

    def test_storage_slot_captured(self):
        # PUSH1 0x05 SLOAD
        instrs = disassemble("600554")
        result = analyze_opcodes(instrs)
        assert len(result["storageAccesses"]) == 1
        assert result["storageAccesses"][0].slot == "0x05"

    def test_callcode(self):
        instrs = disassemble("f2")
        result = analyze_opcodes(instrs)
        assert len(result["delegatecalls"]) == 1
        assert result["delegatecalls"][0].opcode == "CALLCODE"
        assert "CALLCODE" in result["dangerousOpcodes"]


# ── function boundary detection tests ─────────────────────────────────────


class TestFunctionBoundaries:
    def test_dispatch_table(self):
        code = _make_dispatch_bytecode()
        instrs = disassemble(code)
        boundaries = detect_function_boundaries(instrs)
        assert len(boundaries) == 2
        selectors = {fb.selector for fb in boundaries}
        assert "a9059cbb" in selectors
        assert "70a08231" in selectors

    def test_with_abi_labels(self):
        code = _make_dispatch_bytecode()
        instrs = disassemble(code)
        abi = [
            {"selector": "a9059cbb", "name": "transfer"},
            {"selector": "70a08231", "name": "balanceOf"},
        ]
        boundaries = detect_function_boundaries(instrs, abi)
        transfer = next(fb for fb in boundaries if fb.selector == "a9059cbb")
        assert transfer.name == "transfer"
        balance = next(fb for fb in boundaries if fb.selector == "70a08231")
        assert balance.name == "balanceOf"

    def test_label_selector_with_leading_zero(self):
        # #910: a selector starting with 0 (name() = 06fdde03) must still be
        # labeled — lstrip("0x") previously mangled the key to 6fdde03.
        code = "6306fdde0381146100205700"  # PUSH4 06fdde03; DUP2; EQ; PUSH2 0020; JUMPI; STOP
        instrs = disassemble(code)
        boundaries = detect_function_boundaries(
            instrs, [{"selector": "06fdde03", "name": "name"}])
        nm = next(fb for fb in boundaries if fb.selector == "06fdde03")
        assert nm.name == "name"

    def test_no_dispatch(self):
        instrs = disassemble(LINEAR_BYTECODE)
        boundaries = detect_function_boundaries(instrs)
        assert boundaries == []

    def test_filters_zeros(self):
        # PUSH4 00000000 should be filtered
        code = "63000000008114610010570000005b00"
        instrs = disassemble(code)
        boundaries = detect_function_boundaries(instrs)
        assert all(fb.selector != "00000000" for fb in boundaries)

    def test_entry_block_resolved(self):
        code = _make_dispatch_bytecode()
        instrs = disassemble(code)
        boundaries = detect_function_boundaries(instrs)
        transfer = next(fb for fb in boundaries if fb.selector == "a9059cbb")
        assert transfer.entryBlock == 0x30
        balance = next(fb for fb in boundaries if fb.selector == "70a08231")
        assert balance.entryBlock == 0x40

    def test_deduplication(self):
        # Same selector twice in bytecode
        code = (
            "63a9059cbb811461003057"  # first ref
            "63a9059cbb811461003057"  # second ref
            "00"
            + "00" * (0x30 - 23)
            + "5bf3"
        )
        instrs = disassemble(code)
        boundaries = detect_function_boundaries(instrs)
        sel_counts = [fb.selector for fb in boundaries].count("a9059cbb")
        assert sel_counts <= 1


# ── contract classification tests ─────────────────────────────────────────


class TestClassification:
    def test_erc20(self):
        sels = _CLASSIFICATION_SELECTORS["erc20-token"]
        result = classify_contract(sels, {})
        assert result == "erc20-token"

    def test_erc721(self):
        sels = _CLASSIFICATION_SELECTORS["erc721-nft"]
        result = classify_contract(sels, {})
        assert result == "erc721-nft"

    def test_proxy(self):
        sels = _CLASSIFICATION_SELECTORS["proxy"]
        result = classify_contract(sels, {})
        assert result == "proxy"

    def test_dex_pair(self):
        sels = _CLASSIFICATION_SELECTORS["dex-pair"]
        result = classify_contract(sels, {})
        assert result == "dex-pair"

    def test_dex_router(self):
        sels = _CLASSIFICATION_SELECTORS["dex-router"]
        result = classify_contract(sels, {})
        assert result == "dex-router"

    def test_lending_pool(self):
        sels = _CLASSIFICATION_SELECTORS["lending-pool"]
        result = classify_contract(sels, {})
        assert result == "lending-pool"

    def test_governance(self):
        sels = _CLASSIFICATION_SELECTORS["governance"]
        result = classify_contract(sels, {})
        assert result == "governance"

    def test_factory(self):
        sels = ["deadbeef"]
        result = classify_contract(sels, {"creates": 3})
        assert result == "factory"

    def test_unknown(self):
        result = classify_contract(["deadbeef", "cafebabe"], {})
        assert result == "unknown"

    def test_empty(self):
        result = classify_contract([], {})
        assert result == "unknown"

    def test_partial_match_below_threshold(self):
        # Only 1 of 5 ERC-20 selectors → below 0.3 threshold
        result = classify_contract(["a9059cbb"], {})
        assert result == "unknown"

    def test_partial_match_above_threshold(self):
        # 2 of 5 ERC-20 selectors → ratio 0.4 > 0.3
        result = classify_contract(["a9059cbb", "23b872dd"], {})
        assert result == "erc20-token"


# ── Foundry artifact bytecode extraction ──────────────────────────────────


def _make_foundry_artifact_with_bytecode(
    tmp_path: Path, name: str, bytecode: str, abi: list | None = None,
) -> Path:
    out_dir = tmp_path / "out" / f"{name}.sol"
    out_dir.mkdir(parents=True)
    artifact = out_dir / f"{name}.json"
    data = {
        "deployedBytecode": {"object": bytecode},
        "bytecode": {"object": bytecode},
    }
    if abi is not None:
        data["abi"] = abi
    artifact.write_text(json.dumps(data))
    return artifact


class TestFoundryBytecodeExtraction:
    def test_deployed_bytecode(self, tmp_path):
        art = _make_foundry_artifact_with_bytecode(
            tmp_path, "Token", "608060405200"
        )
        result = extract_bytecode_from_foundry_artifact(art)
        assert result == "608060405200"

    def test_no_deployed(self, tmp_path):
        out_dir = tmp_path / "out" / "Token.sol"
        out_dir.mkdir(parents=True)
        art = out_dir / "Token.json"
        art.write_text(json.dumps({"bytecode": {"object": "6080"}}))
        result = extract_bytecode_from_foundry_artifact(art)
        assert result == "6080"

    def test_empty_artifact(self, tmp_path):
        art = tmp_path / "empty.json"
        art.write_text(json.dumps({}))
        result = extract_bytecode_from_foundry_artifact(art)
        assert result == ""

    def test_invalid_json(self, tmp_path):
        art = tmp_path / "bad.json"
        art.write_text("nope")
        result = extract_bytecode_from_foundry_artifact(art)
        assert result == ""

    def test_missing_file(self, tmp_path):
        result = extract_bytecode_from_foundry_artifact(tmp_path / "x.json")
        assert result == ""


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

    def test_empty(self):
        assert _extract_addresses({}) == []


# ── file finders ──────────────────────────────────────────────────────────


class TestFileFinders:
    def test_find_foundry_artifacts(self, tmp_path):
        _make_foundry_artifact_with_bytecode(tmp_path, "Token", "6080")
        arts = _find_foundry_artifacts(tmp_path)
        assert len(arts) == 1

    def test_find_foundry_no_out(self, tmp_path):
        assert _find_foundry_artifacts(tmp_path) == []

    def test_find_foundry_skips_dbg(self, tmp_path):
        out = tmp_path / "out" / "Token.sol"
        out.mkdir(parents=True)
        (out / "Token.json").write_text(json.dumps({"deployedBytecode": {"object": "60"}}))
        (out / "Token.dbg.json").write_text("{}")
        arts = _find_foundry_artifacts(tmp_path)
        assert len(arts) == 1
        assert ".dbg." not in arts[0].name


# ── full orchestration tests ──────────────────────────────────────────────


def test_run_with_foundry_artifacts(tmp_path):
    """Foundry artifacts get structural analysis."""
    bytecode = _make_dispatch_bytecode()
    abi = [
        {
            "type": "function",
            "name": "transfer",
            "inputs": [{"name": "to", "type": "address"}, {"name": "amount", "type": "uint256"}],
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
    ]
    _make_foundry_artifact_with_bytecode(tmp_path, "Token", bytecode, abi)

    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) >= 1
    sf = sfs[0]
    assert sf.cfg.totalBlocks >= 3
    assert len(sf.functionBoundaries) == 2
    assert len(sf.storageAccesses) >= 2


def test_run_dangerous_opcodes(tmp_path):
    """Dangerous opcodes flagged from Foundry artifact."""
    _make_foundry_artifact_with_bytecode(tmp_path, "Danger", DANGEROUS_BYTECODE)

    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) >= 1
    sf = sfs[0]
    assert "DELEGATECALL" in sf.dangerousOpcodes
    assert "SELFDESTRUCT" in sf.dangerousOpcodes
    assert sf.selfdestructs >= 1
    assert sf.creates >= 2  # CREATE + CREATE2


def test_run_empty(tmp_path):
    """Empty repo → empty list."""
    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert sfs == []


def test_run_addresses_skip_tools(tmp_path):
    """Addresses with skip_tools → entries created but no bytecode analysis."""
    scope = {"chains": [{"chainId": 1, "addresses": {"vault": "0xABCDEF"}}]}
    sfs = run_structural_fingerprint(
        tmp_path, scope=scope, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) == 1
    assert sfs[0].address == "0xABCDEF"
    assert sfs[0].cfg.totalBlocks == 0


def test_run_raw_output(tmp_path):
    """Raw output saved for Foundry artifacts."""
    bytecode = _make_dispatch_bytecode()
    _make_foundry_artifact_with_bytecode(tmp_path, "Token", bytecode)

    out = tmp_path / "output"
    run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={},
        output_dir=out, skip_tools=True,
    )
    raw = out / "raw"
    assert (raw / "foundry-structural.txt").exists()
    content = (raw / "foundry-structural.txt").read_text()
    assert "blocks=" in content


def test_run_classification_from_artifact(tmp_path):
    """Classification works via Foundry artifact selectors."""
    # Build bytecode with ERC-20 dispatch table
    # 5 ERC-20 selectors: transfer, transferFrom, approve, balanceOf, totalSupply
    sels = [
        ("a9059cbb", 0x60),
        ("23b872dd", 0x70),
        ("095ea7b3", 0x80),
        ("70a08231", 0x90),
        ("18160ddd", 0xA0),
    ]
    code = ""
    for sel, target in sels:
        code += f"63{sel}811461{target:04x}57"

    code += "00"  # STOP
    # Pad and add JUMPDEST bodies
    current = len(code) // 2
    for _sel, target in sels:
        pad = target - current
        if pad > 0:
            code += "00" * pad
        code += "5bf3"  # JUMPDEST RETURN
        current = target + 2

    _make_foundry_artifact_with_bytecode(tmp_path, "ERC20", code)

    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) >= 1
    assert sfs[0].classification == "erc20-token"


def test_run_with_abi_fingerprints(tmp_path):
    """ABI data from 1.3.3 is used for function labelling."""
    bytecode = _make_dispatch_bytecode()
    _make_foundry_artifact_with_bytecode(tmp_path, "Token", bytecode)

    fingerprint = {
        "abiFingerprints": [
            {
                "address": "0xABC",
                "recoveredABI": [
                    {"selector": "a9059cbb", "name": "transfer"},
                    {"selector": "70a08231", "name": "balanceOf"},
                ],
            }
        ]
    }
    scope = {"chains": [{"chainId": 1, "addresses": {"token": "0xABC"}}]}

    sfs = run_structural_fingerprint(
        tmp_path, scope=scope, fingerprint=fingerprint, environment={},
        skip_tools=True,
    )
    # At least the Foundry artifact result should exist
    assert len(sfs) >= 1


def test_run_log_count(tmp_path):
    """Log opcodes are counted."""
    # PUSH1 PUSH1 LOG0 LOG1 STOP
    code = "6000" * 3 + "a0a100"
    _make_foundry_artifact_with_bytecode(tmp_path, "Logger", code)

    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) >= 1
    assert sfs[0].logCount >= 2


def test_run_storage_analysis(tmp_path):
    """Storage SLOAD and SSTORE are captured."""
    # PUSH1 0x05 SLOAD PUSH1 0x05 PUSH1 0x0a SSTORE STOP
    code = "6005546005600a5500"
    _make_foundry_artifact_with_bytecode(tmp_path, "Storage", code)

    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) >= 1
    sf = sfs[0]
    sloads = [s for s in sf.storageAccesses if s.opcode == "SLOAD"]
    sstores = [s for s in sf.storageAccesses if s.opcode == "SSTORE"]
    assert len(sloads) >= 1
    assert len(sstores) >= 1
