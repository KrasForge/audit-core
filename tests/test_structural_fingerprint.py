"""Tests for Phase 1.3.4 — Reverse-Engineering & Structural Fingerprinting."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.phases.p1_fingerprinting import structural_fingerprint as sfmod
from audit_core.phases.p1_fingerprinting.structural_fingerprint import (
    _CLASSIFICATION_SELECTORS,
    _extract_addresses,
    _find_foundry_artifacts,
    _is_empty_bytecode,
    _link_library_placeholders,
    _strip_metadata_trailer,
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


# ── #933: O(n) build_cfg refactor — output must be byte-for-byte identical ──


def _reference_build_cfg_output(instructions):
    """Reference re-implementation of the pre-#933 O(n²) build_cfg.

    Mirrors the original per-block reverse walk and per-jump linear scan so we
    can assert the O(n) rewrite produces an identical CFG. Returns the summary
    tuple and the blocks list.
    """
    from audit_core.phases.p1_fingerprinting.structural_fingerprint import (
        _OPCODE_INVALID,
        _OPCODE_JUMP,
        _OPCODE_JUMPDEST,
        _OPCODE_JUMPI,
        _OPCODE_PUSH1,
        _OPCODE_PUSH32,
        _OPCODE_RETURN,
        _OPCODE_REVERT,
        _OPCODE_SELFDESTRUCT,
        _OPCODE_STOP,
    )

    if not instructions:
        return (0, 0, 0, 0), []

    jumpdests = {off for off, op, _ in instructions if op == _OPCODE_JUMPDEST}
    leaders = {instructions[0][0]} | jumpdests
    for idx, (_off, op, _imm) in enumerate(instructions):
        if op in (_OPCODE_JUMP, _OPCODE_JUMPI, _OPCODE_STOP, _OPCODE_REVERT,
                  _OPCODE_RETURN, _OPCODE_INVALID, _OPCODE_SELFDESTRUCT):
            if idx + 1 < len(instructions):
                leaders.add(instructions[idx + 1][0])

    sorted_leaders = sorted(leaders)
    leader_to_idx = {ldr: i for i, ldr in enumerate(sorted_leaders)}

    blocks = []
    for bi, leader in enumerate(sorted_leaders):
        end = (sorted_leaders[bi + 1] if bi + 1 < len(sorted_leaders)
               else instructions[-1][0] + 1)
        blocks.append({"start": leader, "end": end, "succs": []})

    def resolve(jump_off):
        for i, (off, _op, _imm) in enumerate(instructions):
            if off == jump_off:
                if i > 0:
                    _po, pop, pim = instructions[i - 1]
                    if _OPCODE_PUSH1 <= pop <= _OPCODE_PUSH32 and pim:
                        return int.from_bytes(pim, "big")
                return None
        return None

    total_edges = 0
    back_edges = 0
    for bi, block in enumerate(blocks):
        last_instr = None
        for off, op, imm in reversed(instructions):
            if block["start"] <= off < block["end"]:
                last_instr = (off, op, imm)
                break
        if last_instr is None:
            continue
        off, op, imm = last_instr
        if op == _OPCODE_JUMP:
            target = resolve(off)
            if target is not None and target in leader_to_idx:
                block["succs"].append(target)
                total_edges += 1
                if leader_to_idx[target] <= bi:
                    back_edges += 1
        elif op == _OPCODE_JUMPI:
            target = resolve(off)
            if target is not None and target in leader_to_idx:
                block["succs"].append(target)
                total_edges += 1
                if leader_to_idx[target] <= bi:
                    back_edges += 1
            if bi + 1 < len(blocks):
                block["succs"].append(blocks[bi + 1]["start"])
                total_edges += 1
        elif op in (_OPCODE_STOP, _OPCODE_REVERT, _OPCODE_RETURN,
                    _OPCODE_INVALID, _OPCODE_SELFDESTRUCT):
            pass
        else:
            if bi + 1 < len(blocks):
                block["succs"].append(blocks[bi + 1]["start"])
                total_edges += 1

    reachable = set()
    stack = [0]
    while stack:
        b = stack.pop()
        if b in reachable:
            continue
        reachable.add(b)
        for succ_off in blocks[b]["succs"]:
            if succ_off in leader_to_idx:
                stack.append(leader_to_idx[succ_off])
    unreachable = len(blocks) - len(reachable)
    return (len(blocks), total_edges, unreachable, back_edges), blocks


class TestBuildCfgLockIn:
    """#933: the O(n) rewrite must produce a CFG identical to the old one."""

    SAMPLES = [
        LINEAR_BYTECODE,
        DANGEROUS_BYTECODE,
        MINIMAL_BYTECODE,
        "5b6100005600",              # loop / back-edge
        "005b00",                    # unreachable block
        _make_dispatch_bytecode(),   # two-selector dispatcher
        # JUMPI fall-through + resolved target + trailing terminal
        "60ff6100085760015b00",
        # bare JUMP with unresolved target (no preceding PUSH)
        "565b00",
    ]

    def test_identical_to_reference(self):
        for code in self.SAMPLES:
            instrs = disassemble(code)
            cfg, blocks = build_cfg(instrs)
            ref_summary, ref_blocks = _reference_build_cfg_output(instrs)
            got = (cfg.totalBlocks, cfg.totalEdges,
                   cfg.unreachableBlocks, cfg.backEdges)
            assert got == ref_summary, f"summary mismatch for {code}"
            assert blocks == ref_blocks, f"blocks mismatch for {code}"

    def test_large_input_completes_quickly(self):
        import time

        # ~24k-instruction contract (max EVM code size) must not stall.
        # A JUMPDEST + PUSH2 <self> + JUMP loop body, repeated.
        unit = "5b6100005600"  # JUMPDEST PUSH2 0000 JUMP STOP-ish
        code = unit * 4000  # ~24k bytes
        instrs = disassemble(code)
        start = time.perf_counter()
        cfg, _blocks = build_cfg(instrs)
        elapsed = time.perf_counter() - start
        assert cfg.totalBlocks > 0
        # O(n) should finish well under a second; O(n²) would take far longer.
        assert elapsed < 2.0, f"build_cfg too slow: {elapsed:.2f}s"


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
        # Vector extended with a real JUMPDEST at the dispatch target 0x20:
        # a JUMPI to a non-JUMPDEST always reverts, so it is no longer accepted
        # as a function entry. (#2916)
        code = (
            # PUSH4 06fdde03; DUP2; EQ; PUSH2 0020; JUMPI; STOP
            "6306fdde0381146100205700"
            + "00" * (0x20 - 12)   # pad to offset 0x20
            + "5bf3"               # JUMPDEST; RETURN — name() body
        )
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

    def test_non_utf8_file_does_not_crash(self, tmp_path):
        # #1777: a non-UTF-8 artifact raises UnicodeDecodeError (a ValueError)
        # from strict read_text; it must be caught and degrade to "".
        art = tmp_path / "bad-utf8.json"
        art.write_bytes(b'{"deployedBytecode": {"object": "0x60\xff\xfe"}}')
        assert extract_bytecode_from_foundry_artifact(art) == ""

    def test_top_level_non_dict(self, tmp_path):
        # #1777: a JSON artifact whose top level is a list must degrade to ""
        # rather than raise AttributeError on data.get(...).
        art = tmp_path / "arr.json"
        art.write_text(json.dumps(["not", "a", "dict"]))
        assert extract_bytecode_from_foundry_artifact(art) == ""

    def test_interface_object_returned_verbatim(self, tmp_path):
        # #1777: the extractor still returns the raw "0x" object (siblings rely
        # on the verbatim return); the *orchestrator* is what skips it.
        art = _make_foundry_artifact_with_bytecode(tmp_path, "IFace", "0x")
        assert extract_bytecode_from_foundry_artifact(art) == "0x"


class TestIsEmptyBytecode:
    def test_empty_string(self):
        assert _is_empty_bytecode("") is True

    def test_bare_prefix(self):
        # #1777: interfaces/abstracts/libraries compile to a truthy "0x".
        assert _is_empty_bytecode("0x") is True
        assert _is_empty_bytecode("0X") is True
        assert _is_empty_bytecode("  0x  ") is True

    def test_real_bytecode(self):
        assert _is_empty_bytecode("0x6080") is False
        assert _is_empty_bytecode("6080") is False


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

    def test_non_dict_chain_element(self):
        # #1777: a malformed scope.json (chains element is a bare string) must
        # degrade, not raise AttributeError — the valid entry still comes back.
        scope = {"chains": [
            "garbage",
            {"chainId": 1, "addresses": {"vault": "0xABC"}},
        ]}
        entries = _extract_addresses(scope)
        assert len(entries) == 1
        assert entries[0]["address"] == "0xABC"

    def test_none_chain_element(self):
        # #1777: a None chain element must be skipped, not crash.
        scope = {"chains": [None, {"chainId": 5, "addresses": ["0xDEF"]}]}
        entries = _extract_addresses(scope)
        assert len(entries) == 1
        assert entries[0]["address"] == "0xDEF"

    def test_non_list_chains(self):
        # #1777: a non-list "chains" (e.g. a bare string) must degrade to [].
        assert _extract_addresses({"chains": "not-a-list"}) == []
        assert _extract_addresses({"chains": None}) == []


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


def test_run_skips_interface_bytecode(tmp_path):
    """#1777: an interface artifact (deployedBytecode == "0x") is not emitted
    as an empty-CFG fingerprint."""
    _make_foundry_artifact_with_bytecode(tmp_path, "IFace", "0x")
    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert sfs == []


def test_run_mixed_interface_and_real(tmp_path):
    """#1777: only the real contract is fingerprinted; the "0x" interface is
    filtered out (no result-list noise)."""
    _make_foundry_artifact_with_bytecode(tmp_path, "IFace", "0x")
    _make_foundry_artifact_with_bytecode(
        tmp_path, "Token", _make_dispatch_bytecode()
    )
    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) == 1
    assert sfs[0].cfg.totalBlocks >= 3


def test_run_non_utf8_artifact_degrades(tmp_path):
    """#1777: a non-UTF-8 artifact must be skipped, not abort the whole phase
    with an uncaught UnicodeDecodeError."""
    out_dir = tmp_path / "out" / "Token.sol"
    out_dir.mkdir(parents=True)
    (out_dir / "Bad.json").write_bytes(
        b'{"deployedBytecode": {"object": "0x60\xff\xfe"}}'
    )
    _make_foundry_artifact_with_bytecode(
        tmp_path, "Good", _make_dispatch_bytecode()
    )
    # Must not raise; the well-formed artifact still comes through.
    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) == 1


def test_run_malformed_abi_degrades(tmp_path):
    """#1777: non-dict ABI entries / non-list inputs / non-dict inputs must be
    tolerated (no AttributeError) while still labelling the valid entries."""
    out_dir = tmp_path / "out" / "Token.sol"
    out_dir.mkdir(parents=True)
    (out_dir / "Token.json").write_text(json.dumps({
        "deployedBytecode": {"object": _make_dispatch_bytecode()},
        "abi": [
            "not-a-dict",                                    # non-dict entry
            {"type": "function", "name": "transfer",
             "inputs": "bogus"},                             # non-list inputs
            {"type": "function", "name": "balanceOf",
             "inputs": [{"name": "a", "type": "address"}, "bad"]},  # non-dict inp
        ],
    }))
    # Must not raise.
    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) == 1
    # The "transfer" boundary still matches its PUSH4 selector despite the bad
    # inputs shape being coerced to no-args (transfer() != transfer(address,...)),
    # so at minimum the dispatch selectors are recovered without crashing.
    assert len(sfs[0].functionBoundaries) == 2


def test_run_foundry_abi_labels_boundaries(tmp_path):
    """#1777 (double-read dedupe): function boundaries are still labelled from
    the same-artifact ABI after consolidating to a single parse."""
    abi = [
        {"type": "function", "name": "transfer",
         "inputs": [{"name": "to", "type": "address"},
                    {"name": "amt", "type": "uint256"}]},
        {"type": "function", "name": "balanceOf",
         "inputs": [{"name": "a", "type": "address"}]},
    ]
    _make_foundry_artifact_with_bytecode(
        tmp_path, "Token", _make_dispatch_bytecode(), abi
    )
    sfs = run_structural_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) == 1
    names = {fb.selector: fb.name for fb in sfs[0].functionBoundaries}
    assert names.get("a9059cbb") == "transfer"
    assert names.get("70a08231") == "balanceOf"


def test_bytecode_from_artifact_data_rejects_non_string_object():
    """Regression (#1777 re-review): a non-string bytecode `object` must be
    treated as absent, not returned into disassemble()/_is_empty_bytecode."""
    from audit_core.phases.p1_fingerprinting.structural_fingerprint import (
        _bytecode_from_artifact_data,
    )
    assert _bytecode_from_artifact_data({"deployedBytecode": {"object": 123}}) == ""
    assert _bytecode_from_artifact_data({"bytecode": {"object": ["x"]}}) == ""
    assert _bytecode_from_artifact_data(
        {"deployedBytecode": {"object": "0x6001"}}) == "0x6001"


# ── #2665: on-chain RPC comes from scope.chains[].rpcUrl ──────────────────


def _only_cast(tool: str) -> str:
    """`which` stub: only `cast` is installed."""
    return "/usr/bin/cast" if tool == "cast" else ""


class TestOnchainRpcSource:
    def test_extract_addresses_carries_rpc_url(self):
        # The Environment model has no "rpcEndpoints" field, so the endpoint the
        # orchestrator read was always empty and no on-chain address was ever
        # disassembled; the URL has to travel with each address. (#2665)
        scope = {"chains": [
            {"chainId": 1, "rpcUrl": "https://eth.example",
             "addresses": {"vault": "0xAbc"}},
            {"chainId": 10, "rpcUrl": "https://op.example",
             "addresses": ["0xDef"]},
        ]}
        entries = _extract_addresses(scope)
        assert entries[0]["rpcUrl"] == "https://eth.example"
        assert entries[1]["rpcUrl"] == "https://op.example"

    def test_extract_addresses_null_rpc_url_degrades(self):
        # An explicit null rpcUrl is not covered by get()'s default. (#2665)
        scope = {"chains": [
            {"chainId": 1, "rpcUrl": None, "addresses": {"vault": "0xAbc"}},
        ]}
        assert _extract_addresses(scope)[0]["rpcUrl"] == ""

    def test_onchain_bytecode_is_actually_analysed(self, tmp_path, monkeypatch):
        # Before: `default_rpc` came from environment["rpcEndpoints"], a key the
        # Environment artifact never has, so `if has_cast and default_rpc` was
        # unreachable — an on-chain proxy with a DELEGATECALL and a SELFDESTRUCT
        # was reported with cfg.totalBlocks=0, delegatecalls=[] and
        # dangerousOpcodes=[], i.e. as having neither. (#2665)
        calls: list[tuple[str, str]] = []

        def _fake_fetch(address, rpc_url, repo):
            calls.append((address, rpc_url))
            return DANGEROUS_BYTECODE

        monkeypatch.setattr(sfmod, "which", _only_cast)
        monkeypatch.setattr(sfmod, "_fetch_bytecode_cast", _fake_fetch)

        scope = {"chains": [
            {"chainId": 1, "rpcUrl": "https://eth.example",
             "addresses": {"vault": "0xAbc"}},
        ]}
        sfs = run_structural_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={}
        )
        assert calls == [("0xAbc", "https://eth.example")]
        assert len(sfs) == 1
        assert "DELEGATECALL" in sfs[0].dangerousOpcodes
        assert sfs[0].selfdestructs == 1
        assert sfs[0].cfg.totalBlocks > 0

    def test_each_chain_uses_its_own_rpc(self, tmp_path, monkeypatch):
        # A single `default_rpc` queried every chain's addresses against one
        # endpoint, so in a multi-chain scope the L2 address was looked up on
        # the L1 RPC and `cast code` returned "0x". (#2665)
        calls: list[tuple[str, str]] = []

        def _fake_fetch(address, rpc_url, repo):
            calls.append((address, rpc_url))
            return LINEAR_BYTECODE

        monkeypatch.setattr(sfmod, "which", _only_cast)
        monkeypatch.setattr(sfmod, "_fetch_bytecode_cast", _fake_fetch)

        scope = {"chains": [
            {"chainId": 1, "rpcUrl": "https://eth.example",
             "addresses": {"vault": "0xAbc"}},
            {"chainId": 10, "rpcUrl": "https://op.example",
             "addresses": {"vault": "0xDef"}},
        ]}
        run_structural_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={}
        )
        assert calls == [
            ("0xAbc", "https://eth.example"),
            ("0xDef", "https://op.example"),
        ]

    def test_legacy_environment_endpoint_still_honoured(
        self, tmp_path, monkeypatch
    ):
        # The legacy environment["rpcEndpoints"] key stays a fallback for a
        # chain entry that carries no rpcUrl of its own. (#2665)
        calls: list[tuple[str, str]] = []

        def _fake_fetch(address, rpc_url, repo):
            calls.append((address, rpc_url))
            return LINEAR_BYTECODE

        monkeypatch.setattr(sfmod, "which", _only_cast)
        monkeypatch.setattr(sfmod, "_fetch_bytecode_cast", _fake_fetch)

        scope = {"chains": [{"chainId": 1, "addresses": {"vault": "0xAbc"}}]}
        run_structural_fingerprint(
            tmp_path, scope=scope, fingerprint={},
            environment={"rpcEndpoints": ["https://legacy.example"]},
        )
        assert calls == [("0xAbc", "https://legacy.example")]


# ── #2669: solc's CBOR metadata trailer is not code ───────────────────────


def _solc_metadata_trailer(digest_hex: str) -> str:
    """A realistic solc 0.8.20 CBOR trailer: {ipfs: <digest>, solc: 0.8.20}."""
    return (
        "a264697066735822"      # map(2), "ipfs", bytes(34)
        "1220" + digest_hex     # multihash prefix + 32-byte digest
        + "64736f6c6343"        # "solc", bytes(3)
        + "000814"              # 0.8.20
        + "0033"                # trailer length = 51
    )


# The digest from the reproduction: byte 0xff decodes as SELFDESTRUCT and
# 0xf2 as CALLCODE at decode-aligned positions.
_FP_DIGEST = "0f41cf97f1acb4c6ffc89c4790c9f2b47d15473aabc25ed38488faa2e722da2c"

# A clean runtime that on its own yields no dangerous opcodes at all.
_CLEAN_RUNTIME = "608060405260043610600f57600080fd5b00"


class TestMetadataTrailer:
    def test_trailer_is_stripped(self):
        # #2669: the trailer's 32-byte IPFS digest is effectively random, so
        # disassembling it invents instructions that are not code.
        code = _CLEAN_RUNTIME + _solc_metadata_trailer(_FP_DIGEST)
        assert _strip_metadata_trailer(code) == _CLEAN_RUNTIME

    def test_no_fabricated_dangerous_opcodes(self, tmp_path):
        # Before: ~22% of solc-compiled contracts picked up a bogus
        # SELFDESTRUCT/CALLCODE/CREATE from the trailer alone — and a fabricated
        # CREATE makes p2 trust_boundaries emit a "factory ↔ deployed child"
        # boundary for a contract that deploys nothing. (#2669)
        code = _CLEAN_RUNTIME + _solc_metadata_trailer(_FP_DIGEST)
        assert "SELFDESTRUCT" in analyze_opcodes(
            disassemble(code))["dangerousOpcodes"]  # what the trailer invents

        _make_foundry_artifact_with_bytecode(tmp_path, "Benign", code)
        sfs = run_structural_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
        )
        assert len(sfs) == 1
        assert sfs[0].dangerousOpcodes == []
        assert sfs[0].selfdestructs == 0
        assert sfs[0].creates == 0

    def test_real_dangerous_opcodes_survive(self, tmp_path):
        # #2669: stripping must not swallow real code — a genuine SELFDESTRUCT
        # ahead of the trailer is still reported.
        code = DANGEROUS_BYTECODE + _solc_metadata_trailer("11" * 32)
        _make_foundry_artifact_with_bytecode(tmp_path, "Danger", code)
        sfs = run_structural_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
        )
        assert "SELFDESTRUCT" in sfs[0].dangerousOpcodes
        assert "DELEGATECALL" in sfs[0].dangerousOpcodes

    def test_non_metadata_tail_is_not_truncated(self):
        # #2669: only a region that actually decodes as a solc metadata map is
        # dropped; bytecode whose last two bytes merely look like a length must
        # come back untouched rather than truncated.
        code = "60016002" + "0002"  # trailing 0x0002 is a plausible length
        assert _strip_metadata_trailer(code) == code
        assert _strip_metadata_trailer(DANGEROUS_BYTECODE) == DANGEROUS_BYTECODE

    def test_malformed_input_degrades(self):
        # #2669: a non-hex or too-short object must degrade, never raise.
        assert _strip_metadata_trailer("not-hex") == "not-hex"
        assert _strip_metadata_trailer("") == ""
        assert _strip_metadata_trailer("0x") == "0x"


# ── #2912 / #2914: artifact discovery ─────────────────────────────────────


class TestArtifactDiscovery:
    def test_repo_under_a_cache_directory(self, tmp_path):
        # Before: the filter tested the *absolute* path, so a repo checked out
        # under any directory named "cache" (~/.cache/audit-core/repo, a CI
        # workspace under /var/cache) matched every artifact — the phase emitted
        # nothing at all, with no skippedReason and no log line. (#2912)
        repo = tmp_path / "cache" / "myrepo"
        repo.mkdir(parents=True)
        _make_foundry_artifact_with_bytecode(
            repo, "Token", _make_dispatch_bytecode()
        )
        assert len(_find_foundry_artifacts(repo)) == 1
        sfs = run_structural_fingerprint(
            repo, scope={}, fingerprint={}, environment={}, skip_tools=True
        )
        assert len(sfs) == 1
        assert len(sfs[0].functionBoundaries) == 2

    def test_out_cache_subdir_still_skipped(self, tmp_path):
        # #2912: the check still applies to a "cache" component *inside* out/.
        out = tmp_path / "out" / "cache"
        out.mkdir(parents=True)
        (out / "Stale.json").write_text(json.dumps({}))
        assert _find_foundry_artifacts(tmp_path) == []

    def test_build_info_is_not_read(self, tmp_path):
        # out/build-info/*.json is the solc standard-json input+output for the
        # whole source tree — tens to hundreds of MB read into memory and parsed
        # only to yield "". (#2914)
        bi = tmp_path / "out" / "build-info"
        bi.mkdir(parents=True)
        (bi / "abc123.json").write_text(json.dumps({"input": {}, "output": {}}))
        _make_foundry_artifact_with_bytecode(
            tmp_path, "Token", _make_dispatch_bytecode()
        )
        arts = _find_foundry_artifacts(tmp_path)
        assert [a.name for a in arts] == ["Token.json"]

    def test_dependency_and_test_artifacts_excluded(self, tmp_path):
        # A repo with forge-std + OpenZeppelin compiles hundreds of dependency,
        # test and mock artifacts into out/; every one of them became a
        # StructuralFingerprint and p2 review_planning emitted an entryPoint for
        # each of their boundaries. (#2914)
        _make_foundry_artifact_with_bytecode(
            tmp_path, "Token", _make_dispatch_bytecode()
        )
        for name in ("TestHelper", "Vm"):
            out = tmp_path / "out" / f"{name}.sol"
            out.mkdir(parents=True)
            (out / f"{name}.json").write_text(json.dumps(
                {"deployedBytecode": {"object": _make_dispatch_bytecode()}}
            ))
        lib_out = tmp_path / "out" / "lib" / "Dep.sol"
        lib_out.mkdir(parents=True)
        (lib_out / "Dep.json").write_text(json.dumps(
            {"deployedBytecode": {"object": _make_dispatch_bytecode()}}
        ))
        names = {a.name for a in _find_foundry_artifacts(tmp_path)}
        assert names == {"Token.json", "Vm.json"}

    def test_scope_filter_applied(self, tmp_path):
        # #2914: run_structural_fingerprint receives `scope` and never consulted
        # it, so out-of-scope contracts were fingerprinted as if audited.
        _make_foundry_artifact_with_bytecode(
            tmp_path, "Token", _make_dispatch_bytecode()
        )
        _make_foundry_artifact_with_bytecode(
            tmp_path, "Other", _make_dispatch_bytecode()
        )
        scope = {"inScope": ["src/Token.sol"]}
        assert [a.name for a in _find_foundry_artifacts(tmp_path, scope)] == [
            "Token.json"
        ]
        sfs = run_structural_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert len(sfs) == 1
        assert "Token" in sfs[0].notes

    def test_out_of_scope_artifact_excluded(self, tmp_path):
        # #2914: an explicitly out-of-scope contract must not be fingerprinted.
        _make_foundry_artifact_with_bytecode(
            tmp_path, "Token", _make_dispatch_bytecode()
        )
        scope = {"outOfScope": ["src/Token.sol"]}
        assert _find_foundry_artifacts(tmp_path, scope) == []

    def test_null_scope_lists_degrade(self, tmp_path):
        # #2914: an explicit null inScope/outOfScope is not covered by get()'s
        # default — it must read as "no filter", not raise.
        _make_foundry_artifact_with_bytecode(tmp_path, "Token", "6080")
        scope = {"inScope": None, "outOfScope": None}
        assert len(_find_foundry_artifacts(tmp_path, scope)) == 1

    def test_oversized_artifact_skipped(self, tmp_path, monkeypatch):
        # #2914: a huge artifact must not be read into memory whole.
        monkeypatch.setattr(sfmod, "_MAX_ARTIFACT_BYTES", 512)
        out = tmp_path / "out" / "Huge.sol"
        out.mkdir(parents=True)
        (out / "Huge.json").write_text(json.dumps(
            {"deployedBytecode": {"object": "60" * 1000}}
        ))
        _make_foundry_artifact_with_bytecode(tmp_path, "Token", "6080")
        assert [a.name for a in _find_foundry_artifacts(tmp_path)] == [
            "Token.json"
        ]


# ── #2916: only dispatch arms are function boundaries ─────────────────────


def _erc165_supports_interface() -> str:
    """`interfaceId == type(IERCxxx).interfaceId` compares, with real
    JUMPDESTs at the branch targets."""
    code = ""
    for iid, target in [("01ffc9a7", 0x30), ("80ac58cd", 0x32),
                        ("5b5e139f", 0x34), ("d9b67a26", 0x36)]:
        # DUP1; PUSH4 <iid>; EQ; ISZERO; PUSH2 <target>; JUMPI
        code += "80" + "63" + iid + "14" + "15" + f"61{target:04x}" + "57"
    return code + "5b00" * 4  # JUMPDEST bodies at 0x30/0x32/0x34/0x36


class TestBoundaryFalsePositives:
    def test_erc165_interface_ids_are_not_functions(self):
        # Every OZ ERC-721 compiles supportsInterface to
        # `PUSH4 <interfaceId>; EQ; ISZERO; PUSH2 <tag>; JUMPI`; the old
        # "any EQ … JUMPI within 6 instructions" pattern reported all four
        # ERC-165 interface IDs as functionBoundaries, which p2
        # review_planning then emitted as entry points for manual review and
        # classify_contract consumed as selectors. (#2916)
        boundaries = detect_function_boundaries(
            disassemble(_erc165_supports_interface())
        )
        assert boundaries == []

    def test_magic_constant_is_not_a_function(self):
        # #2916: `require(magic == 0xdeadbeef)` was reported as a function
        # selector; its target is not even a JUMPDEST, and a JUMPI to anything
        # but a JUMPDEST always reverts.
        boundaries = detect_function_boundaries(disassemble("63deadbeef146100305700"))
        assert boundaries == []

    def test_body_level_compare_after_dispatcher_ignored(self):
        # #2916: the scan now stops at the first function body, so a bytes4
        # comparison *inside* a function cannot masquerade as a dispatch arm
        # even when it jumps to a real JUMPDEST without an ISZERO.
        code = "6301ffc9a7811461002057" + "00"      # dispatcher, one selector
        code += "00" * (0x20 - len(code) // 2)      # pad to the body
        code += "5b" + "6380ac58cd811461003057"     # body: `x == 0x80ac58cd`
        code += "00" * (0x30 - len(code) // 2) + "5b00"
        boundaries = detect_function_boundaries(disassemble(code))
        assert [fb.selector for fb in boundaries] == ["01ffc9a7"]

    def test_target_must_be_a_jumpdest(self):
        # #2916: a dispatch-shaped compare whose target is not a JUMPDEST
        # cannot be a function entry.
        code = "63a9059cbb811461003057" + "00" * 0x40  # 0x30 is a zero byte
        assert detect_function_boundaries(disassemble(code)) == []

    def test_real_dispatcher_still_detected(self):
        # #2916 guard: the tightened pattern must not lose real functions.
        boundaries = detect_function_boundaries(
            disassemble(_make_dispatch_bytecode())
        )
        assert {fb.selector for fb in boundaries} == {"a9059cbb", "70a08231"}


# ── #2917: unlinked-library bytecode ──────────────────────────────────────


_UNLINKED_BYTECODE = (
    "6080604052"
    "73" + "__$5a1b2c3d4e5f60718293a4b5c6d7e8f900$__"  # PUSH20 <placeholder>
    "5af4"   # GAS; DELEGATECALL
    "00"     # STOP
)


class TestUnlinkedLibraryBytecode:
    def test_placeholder_substitution_preserves_offsets(self):
        # #2917: the placeholder is exactly as wide as the address it stands
        # in for, so linking must not shift a single instruction offset.
        linked, count = _link_library_placeholders(_UNLINKED_BYTECODE)
        assert count == 1
        assert len(linked) == len(_UNLINKED_BYTECODE)
        assert "__$" not in linked

    def test_unlinked_artifact_reports_its_delegatecall(self, tmp_path):
        # Before: bytes.fromhex raised on the "__$…$__" placeholder, disassemble
        # returned [], and the contract was appended as a fully-analysed-looking
        # fingerprint claiming delegatecalls=[] and dangerousOpcodes=[] — for a
        # contract whose library DELEGATECALL is right there in the object.
        # (#2917)
        _make_foundry_artifact_with_bytecode(
            tmp_path, "Vault", _UNLINKED_BYTECODE
        )
        sfs = run_structural_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
        )
        assert len(sfs) == 1
        assert len(sfs[0].delegatecalls) == 1
        assert "DELEGATECALL" in sfs[0].dangerousOpcodes
        assert "unlinked library placeholder" in sfs[0].notes

    def test_undisassemblable_bytecode_is_flagged_not_silent(self, tmp_path):
        # #2917: empty ≠ clean — a legacy `__Name___…__` placeholder still does
        # not parse as hex, and that must read as "not analysed", not as a
        # contract with zero delegatecalls and zero storage accesses.
        placeholder = "__Vault.sol:Math________________________"
        legacy = "6080604052" + "73" + placeholder + "5af400"
        _make_foundry_artifact_with_bytecode(tmp_path, "Vault", legacy)
        sfs = run_structural_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
        )
        assert len(sfs) == 1
        assert "not disassemblable" in sfs[0].notes
        assert "out/Vault.sol/Vault.json" in sfs[0].notes.replace("\\", "/")
        # classification stays empty: "unknown" would claim the family was
        # looked for and not found.
        assert sfs[0].classification == ""
