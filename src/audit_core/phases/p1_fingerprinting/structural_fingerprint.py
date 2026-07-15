"""
Phase 1.3.4 — Reverse-Engineering & Structural Fingerprinting

Recover the shape of an unknown contract: dispatcher, CFG, function
boundaries, storage accesses, calls, logs, delegatecalls.

Four categories of tools:
  1. Decompilers (Heimdall, Dedaub, Panoramix)
  2. CFG / IR lifters (EtherSolve, evm-cfg-builder, Rattle)
  3. Interactive RE (Ghidra-EVM, Ethersplay, IDA-EVM)
  4. Contract classification (Ethpector, evmdecoder)

Populates: cfg, storageAccesses, delegatecalls, functionBoundaries,
           classification, dangerousOpcodes.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.keccak import function_selector
from audit_core.models import (
    CfgSummary,
    ExternalCall,
    FunctionBoundary,
    StorageAccess,
    StructuralFingerprint,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "1.3.4"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── EVM opcode constants ──────────────────────────────────────────────────

# Single-byte opcodes we scan for in raw bytecode.
_OPCODE_STOP = 0x00
_OPCODE_JUMP = 0x56
_OPCODE_JUMPI = 0x57
_OPCODE_JUMPDEST = 0x5B
_OPCODE_SLOAD = 0x54
_OPCODE_SSTORE = 0x55
_OPCODE_CALL = 0xF1
_OPCODE_CALLCODE = 0xF2
_OPCODE_DELEGATECALL = 0xF4
_OPCODE_STATICCALL = 0xFA
_OPCODE_CREATE = 0xF0
_OPCODE_CREATE2 = 0xF5
_OPCODE_SELFDESTRUCT = 0xFF
_OPCODE_LOG0 = 0xA0
_OPCODE_LOG4 = 0xA4
_OPCODE_REVERT = 0xFD
_OPCODE_INVALID = 0xFE
_OPCODE_RETURN = 0xF3
_OPCODE_PUSH1 = 0x60
_OPCODE_PUSH32 = 0x7F
_OPCODE_PUSH4 = 0x63

# Dangerous opcodes to flag for threat modelling.
_DANGEROUS_OPCODES = {
    _OPCODE_SELFDESTRUCT: "SELFDESTRUCT",
    _OPCODE_DELEGATECALL: "DELEGATECALL",
    _OPCODE_CALLCODE: "CALLCODE",
    _OPCODE_CREATE: "CREATE",
    _OPCODE_CREATE2: "CREATE2",
}

# Contract-family selector signatures for classification.
_CLASSIFICATION_SELECTORS: dict[str, list[str]] = {
    "erc20-token": [
        "a9059cbb",  # transfer
        "23b872dd",  # transferFrom
        "095ea7b3",  # approve
        "70a08231",  # balanceOf
        "18160ddd",  # totalSupply
    ],
    "erc721-nft": [
        "6352211e",  # ownerOf
        "42842e0e",  # safeTransferFrom
        "b88d4fde",  # safeTransferFrom(4)
    ],
    "erc1155-multi-token": [
        "f242432a",  # safeTransferFrom
        "2eb2c2d6",  # safeBatchTransferFrom
        "00fdd58e",  # balanceOf
    ],
    "proxy": [
        "5c60da1b",  # implementation
        "3659cfe6",  # upgradeTo
    ],
    "dex-pair": [
        "022c0d9f",  # swap
        "0902f1ac",  # getReserves
        "6a627842",  # mint
        "89afcb44",  # burn
    ],
    "dex-router": [
        "38ed1739",  # swapExactTokensForTokens
        "7ff36ab5",  # swapExactETHForTokens
        "18cbafe5",  # swapExactTokensForETH
    ],
    "lending-pool": [
        "e8eda9df",  # deposit
        "69328dec",  # withdraw
        "a415bcad",  # borrow
        "573ade81",  # repay
    ],
    "governance": [
        "da95691a",  # propose
        "56781388",  # castVote
        "2656227d",  # state
        "160cbed7",  # execute
    ],
}


# ── bytecode disassembly ──────────────────────────────────────────────────


def disassemble(bytecode_hex: str) -> list[tuple[int, int, bytes]]:
    """Disassemble raw bytecode into (offset, opcode, immediate_bytes).

    Returns a flat instruction list.  PUSH instructions include their
    operand bytes in the *immediate* field.
    """
    raw = bytecode_hex.strip()
    if raw.startswith(("0x", "0X")):
        raw = raw[2:]

    try:
        code = bytes.fromhex(raw)
    except ValueError:
        return []

    instructions: list[tuple[int, int, bytes]] = []
    i = 0
    while i < len(code):
        op = code[i]
        if _OPCODE_PUSH1 <= op <= _OPCODE_PUSH32:
            n = op - _OPCODE_PUSH1 + 1
            imm = code[i + 1: i + 1 + n]
            instructions.append((i, op, imm))
            i += 1 + n
        else:
            instructions.append((i, op, b""))
            i += 1

    return instructions


# ── basic-block CFG construction ──────────────────────────────────────────


def build_cfg(
    instructions: list[tuple[int, int, bytes]],
) -> tuple[CfgSummary, list[dict]]:
    """Build a basic-block CFG from disassembled instructions.

    Returns (CfgSummary, blocks) where each block is
    {"start": int, "end": int, "succs": [int, ...]}.

    Consumption caveat: only the immediate ``PUSH <target>; JUMP/JUMPI`` form is
    resolved (see :func:`_resolve_push_target`). Internal-function bodies reached
    via dynamic jumps (target computed on the stack) have no resolvable edge, so
    ``unreachableBlocks`` and ``backEdges`` are conservative over-estimates on
    real contracts — a fidelity limit, not an arithmetic defect. (#1777)
    """
    if not instructions:
        return CfgSummary(), []

    # Map each instruction offset to its position in the flat list. This turns
    # the per-block last-instruction lookup and the per-jump PUSH-target lookup
    # from O(n) scans into O(1) dict hits, making build_cfg O(n) overall. (#933)
    offset_to_index = {off: i for i, (off, _op, _imm) in enumerate(instructions)}

    # Find JUMPDEST targets
    jumpdests: set[int] = set()
    for off, op, _imm in instructions:
        if op == _OPCODE_JUMPDEST:
            jumpdests.add(off)

    # Identify block leaders (first instruction + targets of jumps + after jumps)
    leaders: set[int] = {instructions[0][0]}
    leaders |= jumpdests
    for idx, (_off, op, _imm) in enumerate(instructions):
        if op in (_OPCODE_JUMP, _OPCODE_JUMPI, _OPCODE_STOP,
                  _OPCODE_REVERT, _OPCODE_RETURN, _OPCODE_INVALID,
                  _OPCODE_SELFDESTRUCT):
            # Next instruction is a leader
            if idx + 1 < len(instructions):
                leaders.add(instructions[idx + 1][0])

    sorted_leaders = sorted(leaders)
    leader_to_idx = {ldr: i for i, ldr in enumerate(sorted_leaders)}

    # Build blocks
    blocks: list[dict] = []
    for bi, leader in enumerate(sorted_leaders):
        end = sorted_leaders[bi + 1] if bi + 1 < len(sorted_leaders) else (
            instructions[-1][0] + 1
        )
        blocks.append({"start": leader, "end": end, "succs": []})

    # Resolve edges
    total_edges = 0
    back_edges = 0

    for bi, block in enumerate(blocks):
        # The last instruction of a block is the one immediately before the
        # next block's leader (leaders are instruction offsets), or the final
        # instruction for the last block. O(1) via offset_to_index. (#933)
        if bi + 1 < len(sorted_leaders):
            last_idx = offset_to_index[sorted_leaders[bi + 1]] - 1
        else:
            last_idx = len(instructions) - 1
        if last_idx < 0:
            continue

        off, op, imm = instructions[last_idx]

        if op == _OPCODE_JUMP:
            # Unconditional jump — try to resolve target from preceding PUSH
            target = _resolve_push_target(instructions, off, offset_to_index)
            if target is not None and target in leader_to_idx:
                target_bi = leader_to_idx[target]
                block["succs"].append(target)
                total_edges += 1
                if target_bi <= bi:
                    back_edges += 1

        elif op == _OPCODE_JUMPI:
            # Conditional jump — fall-through + target
            target = _resolve_push_target(instructions, off, offset_to_index)
            if target is not None and target in leader_to_idx:
                target_bi = leader_to_idx[target]
                block["succs"].append(target)
                total_edges += 1
                if target_bi <= bi:
                    back_edges += 1
            # Fall-through
            if bi + 1 < len(blocks):
                block["succs"].append(blocks[bi + 1]["start"])
                total_edges += 1

        elif op in (_OPCODE_STOP, _OPCODE_REVERT, _OPCODE_RETURN,
                    _OPCODE_INVALID, _OPCODE_SELFDESTRUCT):
            pass  # Terminal — no successors

        else:
            # Fall-through
            if bi + 1 < len(blocks):
                block["succs"].append(blocks[bi + 1]["start"])
                total_edges += 1

    # Compute reachability
    reachable: set[int] = set()
    stack = [0]
    while stack:
        bi = stack.pop()
        if bi in reachable:
            continue
        reachable.add(bi)
        blk = blocks[bi]
        for succ_off in blk["succs"]:
            if succ_off in leader_to_idx:
                stack.append(leader_to_idx[succ_off])

    unreachable = len(blocks) - len(reachable)

    summary = CfgSummary(
        totalBlocks=len(blocks),
        totalEdges=total_edges,
        unreachableBlocks=unreachable,
        backEdges=back_edges,
    )
    return summary, blocks


def _resolve_push_target(
    instructions: list[tuple[int, int, bytes]],
    jump_off: int,
    offset_to_index: dict[int, int],
) -> int | None:
    """Find the PUSH value immediately before a JUMP/JUMPI.

    ``offset_to_index`` maps instruction offsets to their list index, so the
    JUMP is located in O(1) instead of a linear scan per jump. (#933)
    """
    i = offset_to_index.get(jump_off)
    if i is None or i == 0:
        return None
    _prev_off, prev_op, prev_imm = instructions[i - 1]
    if _OPCODE_PUSH1 <= prev_op <= _OPCODE_PUSH32 and prev_imm:
        return int.from_bytes(prev_imm, "big")
    return None


# ── opcode-level structural analysis ──────────────────────────────────────


def analyze_opcodes(
    instructions: list[tuple[int, int, bytes]],
) -> dict:
    """Scan disassembled bytecode for structural features.

    Returns counts and locations of storage accesses, calls,
    delegatecalls, creates, selfdestructs, and logs.
    """
    storage_accesses: list[StorageAccess] = []
    external_calls: list[ExternalCall] = []
    delegatecalls: list[ExternalCall] = []
    dangerous: list[str] = []
    selfdestructs = 0
    creates = 0
    log_count = 0

    for i, (off, op, _imm) in enumerate(instructions):
        if op == _OPCODE_SLOAD:
            slot = _preceding_push_hex(instructions, i)
            storage_accesses.append(StorageAccess(
                slot=slot, offset=off, opcode="SLOAD",
            ))
        elif op == _OPCODE_SSTORE:
            slot = _preceding_push_hex(instructions, i)
            storage_accesses.append(StorageAccess(
                slot=slot, offset=off, opcode="SSTORE",
            ))
        elif op == _OPCODE_CALL:
            external_calls.append(ExternalCall(
                opcode="CALL", target="", functionSelector="",
                withValue=_call_value_nonzero(instructions, i),
            ))
        elif op == _OPCODE_STATICCALL:
            external_calls.append(ExternalCall(
                opcode="STATICCALL", target="", functionSelector="",
            ))
        elif op == _OPCODE_DELEGATECALL:
            delegatecalls.append(ExternalCall(
                opcode="DELEGATECALL", target="", functionSelector="",
            ))
            if "DELEGATECALL" not in dangerous:
                dangerous.append("DELEGATECALL")
        elif op == _OPCODE_CALLCODE:
            delegatecalls.append(ExternalCall(
                opcode="CALLCODE", target="", functionSelector="",
            ))
            if "CALLCODE" not in dangerous:
                dangerous.append("CALLCODE")
        elif op == _OPCODE_SELFDESTRUCT:
            selfdestructs += 1
            if "SELFDESTRUCT" not in dangerous:
                dangerous.append("SELFDESTRUCT")
        elif op in (_OPCODE_CREATE, _OPCODE_CREATE2):
            creates += 1
            name = "CREATE" if op == _OPCODE_CREATE else "CREATE2"
            if name not in dangerous:
                dangerous.append(name)
        elif _OPCODE_LOG0 <= op <= _OPCODE_LOG4:
            log_count += 1

    return {
        "storageAccesses": storage_accesses,
        "externalCalls": external_calls,
        "delegatecalls": delegatecalls,
        "dangerousOpcodes": dangerous,
        "selfdestructs": selfdestructs,
        "creates": creates,
        "logCount": log_count,
    }


def _preceding_push_hex(
    instructions: list[tuple[int, int, bytes]], idx: int
) -> str:
    """Get the hex value of the PUSH instruction immediately before idx."""
    if idx > 0:
        _off, op, imm = instructions[idx - 1]
        if _OPCODE_PUSH1 <= op <= _OPCODE_PUSH32 and imm:
            return "0x" + imm.hex()
    return ""


def _call_value_nonzero(
    instructions: list[tuple[int, int, bytes]], idx: int
) -> bool:
    """Best-effort: is the CALL at ``idx`` value-bearing?

    The CALL stack is ``(gas, addr, value, argsOff, argsLen, retOff, retLen)`` —
    value is the 3rd operand. Walk back over the gas and addr operands (one
    instruction each in the common ``PUSH value; DUP/PUSH addr; GAS/PUSH gas;
    CALL`` shape) to the value push. Returns True only when that push is a
    provably non-zero literal; a zero push or a non-trivially-derived value reads
    as False, so plain ``.call(...)`` no longer over-reports withValue. (#960)
    """
    j = idx - 3  # skip the gas and addr operands to reach the value push
    if j < 0:
        return False
    _off, op, imm = instructions[j]
    if _OPCODE_PUSH1 <= op <= _OPCODE_PUSH32 and imm:
        return any(b != 0 for b in imm)
    return False


# ── function boundary detection ───────────────────────────────────────────


def detect_function_boundaries(
    instructions: list[tuple[int, int, bytes]],
    recovered_abi: list[dict] | None = None,
) -> list[FunctionBoundary]:
    """Detect function boundaries from the dispatch table.

    Scans for PUSH4 <selector> EQ PUSH JUMPI patterns in the dispatcher.
    Labels boundaries with names from recovered ABI when available.
    """
    abi_names: dict[str, str] = {}
    if recovered_abi:
        for entry in recovered_abi:
            sel = entry.get("selector", "").lower()
            name = entry.get("name", "")
            if sel and name:
                # Strip only a leading "0x" prefix, not any leading 0/x nibbles —
                # lstrip("0x") mangled selectors like 06fdde03 (name()). (#910)
                key = sel[2:] if sel.startswith("0x") else sel
                abi_names[key] = name

    boundaries: list[FunctionBoundary] = []
    seen_selectors: set[str] = set()

    for i, (off, op, imm) in enumerate(instructions):
        # Look for PUSH4 <selector>
        if op != _OPCODE_PUSH4 or len(imm) != 4:
            continue

        sel = imm.hex().lower()
        if sel in ("00000000", "ffffffff"):
            continue
        if sel in seen_selectors:
            continue

        # Look ahead for EQ ... PUSH ... JUMPI pattern
        entry_block = _find_dispatch_target(instructions, i)
        if entry_block is None:
            continue

        seen_selectors.add(sel)
        name = abi_names.get(sel, "")

        boundaries.append(FunctionBoundary(
            offset=off,
            selector=sel,
            name=name,
            entryBlock=entry_block,
        ))

    return boundaries


def _find_dispatch_target(
    instructions: list[tuple[int, int, bytes]], push4_idx: int
) -> int | None:
    """After a PUSH4, look for EQ ... PUSH<n> <target> JUMPI.

    Scans up to 6 instructions ahead.
    """
    limit = min(push4_idx + 7, len(instructions))
    found_eq = False
    for j in range(push4_idx + 1, limit):
        _off, op, imm = instructions[j]
        if op == 0x14:  # EQ
            found_eq = True
        elif found_eq and op == _OPCODE_JUMPI:
            # The PUSH before this JUMPI is the target
            if j > 0:
                _, prev_op, prev_imm = instructions[j - 1]
                if _OPCODE_PUSH1 <= prev_op <= _OPCODE_PUSH32 and prev_imm:
                    return int.from_bytes(prev_imm, "big")
            return None
    return None


# ── contract classification ───────────────────────────────────────────────


def classify_contract(
    selectors: list[str],
    opcodes_info: dict,
) -> str:
    """Classify contract family based on selectors and opcode features.

    Returns one of: erc20-token, erc721-nft, erc1155-multi-token,
    proxy, dex-pair, dex-router, lending-pool, governance,
    factory, unknown.
    """
    sel_set = set(selectors)

    # Score each family by overlap ratio
    best_family = "unknown"
    best_ratio = 0.0

    for family, family_sels in _CLASSIFICATION_SELECTORS.items():
        family_set = set(family_sels)
        overlap = sel_set & family_set
        if not overlap:
            continue
        ratio = len(overlap) / len(family_set)
        if ratio > best_ratio:
            best_ratio = ratio
            best_family = family

    # Factory heuristic: has CREATE/CREATE2 and few standard selectors
    if opcodes_info.get("creates", 0) > 0 and best_ratio < 0.5:
        best_family = "factory"

    # Only return classification if we have reasonable confidence
    if best_ratio < 0.3 and best_family != "factory":
        return "unknown"

    return best_family


# ── Heimdall decompile integration ────────────────────────────────────────


def _run_heimdall_decompile(
    bytecode_hex: str, repo: Path, output_dir: Path | None
) -> str:
    """Run Heimdall decompile for Solidity-like output."""
    raw = bytecode_hex.strip()
    if raw.startswith(("0x", "0X")):
        raw = raw[2:]

    result = run(
        ["heimdall", "decompile", raw],
        cwd=repo,
        timeout=60,
    )
    output = result.stdout or ""
    if output:
        save_raw(output_dir, "heimdall-decompile", output)
    return output


# ── Ethpector integration ─────────────────────────────────────────────────


def _run_ethpector(
    bytecode_hex: str, repo: Path, output_dir: Path | None
) -> dict:
    """Run Ethpector for contract classification and feature extraction."""
    raw = bytecode_hex.strip()
    if raw.startswith(("0x", "0X")):
        raw = raw[2:]

    result = run(
        ["ethpector", "--bytecode", raw, "--json"],
        cwd=repo,
        timeout=60,
    )
    if result.returncode != 0 or not result.stdout:
        return {}

    save_raw(output_dir, "ethpector", result.stdout)

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return {}


# ── address / bytecode helpers ────────────────────────────────────────────


def _extract_addresses(scope: dict) -> list[dict]:
    """Extract address entries from scope.json chains[] structure."""
    entries: list[dict] = []
    chains = scope.get("chains", [])
    if not isinstance(chains, list):
        return entries
    for chain in chains:
        # Skip non-dict chain entries — a malformed scope.json (e.g. ``chains``
        # holding a bare string) must degrade, not raise AttributeError. (#1777)
        if not isinstance(chain, dict):
            continue
        chain_id = chain.get("chainId", 0)
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            for name, addr in addrs.items():
                if isinstance(addr, str) and addr:
                    entries.append(
                        {"address": addr, "chainId": chain_id, "name": name}
                    )
        elif isinstance(addrs, list):
            for addr in addrs:
                if isinstance(addr, str) and addr:
                    entries.append({"address": addr, "chainId": chain_id})
    return entries


def _fetch_bytecode_cast(address: str, rpc_url: str, repo: Path) -> str:
    """Fetch runtime bytecode via ``cast code``."""
    result = run(
        ["cast", "code", address, "--rpc-url", rpc_url],
        cwd=repo,
        timeout=30,
    )
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


# ── Foundry artifact bytecode extraction ──────────────────────────────────


def _find_foundry_artifacts(repo: Path) -> list[Path]:
    """Find Foundry build artifacts in out/."""
    out_dir = repo / "out"
    if not out_dir.is_dir():
        return []
    artifacts = []
    for p in out_dir.rglob("*.json"):
        if ".dbg." in p.name or "debug" in p.name.lower() or "cache" in p.parts:
            continue
        artifacts.append(p)
    return sorted(artifacts)


def _bytecode_from_artifact_data(data: dict) -> str:
    """Pull the deployed (or, failing that, creation) bytecode object out of an
    already-parsed Foundry artifact dict.

    Factored out of :func:`extract_bytecode_from_foundry_artifact` so the
    orchestrator can reuse a single parse of each artifact. (#1777)
    """
    # Foundry: deployedBytecode.object or bytecode.object. Require a str so a
    # malformed artifact with a non-string ``object`` (e.g. a number/list) is
    # treated as absent rather than returned into disassemble()/_is_empty_bytecode.
    deployed = data.get("deployedBytecode", {})
    if isinstance(deployed, dict):
        obj = deployed.get("object", "")
        if isinstance(obj, str) and obj:
            return obj

    bytecode = data.get("bytecode", {})
    if isinstance(bytecode, dict):
        obj = bytecode.get("object", "")
        if isinstance(obj, str) and obj:
            return obj

    return ""


def _is_empty_bytecode(bytecode: str) -> bool:
    """True when ``bytecode`` is empty or just a ``0x`` prefix.

    Interfaces, abstract contracts, and libraries compile to a literal ``"0x"``
    object; that string is truthy, so a plain ``if not bytecode`` check does not
    skip it and an empty-CFG fingerprint gets emitted for every one of them
    (result-list noise). (#1777)
    """
    stripped = bytecode.strip()
    if stripped.startswith(("0x", "0X")):
        stripped = stripped[2:]
    return stripped == ""


def extract_bytecode_from_foundry_artifact(artifact_path: Path) -> str:
    """Extract deployed bytecode from a Foundry build artifact."""
    try:
        data = json.loads(artifact_path.read_text())
    except (json.JSONDecodeError, UnicodeDecodeError, OSError):
        # UnicodeDecodeError (a ValueError) escapes strict-UTF-8 read_text on a
        # non-UTF-8 file; catch it so the phase degrades, not aborts. (#1777)
        return ""

    if not isinstance(data, dict):
        return ""

    return _bytecode_from_artifact_data(data)


# ── confidence scoring ─────────────────────────────────────────────────────


def _score_confidence(source: str, has_boundaries: bool) -> str:
    """Score confidence of structural fingerprint."""
    if source in ("heimdall", "ethpector"):
        return "high" if has_boundaries else "medium"
    if source == "bytecode-analysis":
        return "medium" if has_boundaries else "low"
    return "low"


# ── pyrometer (abstract interpretation) ────────────────────────────────────


def _run_pyrometer(
    repo: Path, target: str, output_dir: Path | None,
) -> str:
    """Run ``pyrometer analyze`` against a Solidity file and save output."""
    if not which("pyrometer"):
        _log("pyrometer not found — skipping")
        return ""
    _log(f"pyrometer analyze {target}")
    result = run(
        ["pyrometer", "analyze", target],
        cwd=repo,
        timeout=120,
    )
    raw = (result.stdout or "") + (result.stderr or "")
    label = Path(target).stem
    save_raw(output_dir, f"pyrometer-{label}", raw)
    return raw


# ── erever (lightweight disassembler) ──────────────────────────────────────


def _run_erever(
    bytecode_hex: str, repo: Path, output_dir: Path | None, label: str,
) -> str:
    """Run ``erever disasm`` on bytecode and save output."""
    if not which("erever"):
        _log("erever not found — skipping")
        return ""
    _log(f"erever disasm {label}")
    result = run(
        ["erever", "disasm", "--bytecode", bytecode_hex],
        cwd=repo,
        timeout=60,
    )
    raw = (result.stdout or "") + (result.stderr or "")
    save_raw(output_dir, f"erever-{label}", raw)
    return raw


# ── orchestrator ────────────────────────────────────────────────────────────


def run_structural_fingerprint(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    environment: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> list[StructuralFingerprint]:
    """Phase 1.3.4 — Reverse-Engineering & Structural Fingerprinting.

    Recovers structural features from bytecode: CFG, function boundaries,
    storage accesses, external calls, delegatecalls, classification.
    """
    _log("starting reverse-engineering & structural fingerprinting")

    results: list[StructuralFingerprint] = []
    rpc_endpoints = environment.get("rpcEndpoints", [])
    default_rpc = rpc_endpoints[0] if rpc_endpoints else ""
    has_cast = not skip_tools and which("cast")
    has_heimdall = not skip_tools and which("heimdall")
    has_ethpector = not skip_tools and which("ethpector")
    has_erever = not skip_tools and which("erever")
    has_pyrometer = not skip_tools and which("pyrometer")

    # Get recovered ABI from 1.3.3 for function labelling
    abi_fps = fingerprint.get("abiFingerprints", [])

    # ── on-chain targets ────────────────────────────────────────────────
    addr_entries = _extract_addresses(scope)
    _log(f"found {len(addr_entries)} on-chain addresses")

    for entry in addr_entries:
        address = entry["address"]
        chain_id = entry.get("chainId", 0)
        name = entry.get("name", "")
        _log(f"processing {name or address} (chain {chain_id})")

        sf = StructuralFingerprint(address=address, chainId=chain_id)
        source = "bytecode-analysis"

        # Get recovered ABI for this address
        addr_abi: list[dict] = []
        for abi_fp in abi_fps:
            if abi_fp.get("address") == address:
                addr_abi = [
                    {"selector": e.get("selector", ""), "name": e.get("name", "")}
                    for e in abi_fp.get("recoveredABI", [])
                ]
                break

        # Fetch bytecode
        bytecode = ""
        if has_cast and default_rpc:
            bytecode = _fetch_bytecode_cast(address, default_rpc, repo)

        if bytecode:
            sf = _analyze_bytecode(
                sf, bytecode, addr_abi, output_dir, name or address
            )
            source = "bytecode-analysis"

            # Try external tools for enrichment
            if has_heimdall:
                decompiled = _run_heimdall_decompile(
                    bytecode, repo, output_dir
                )
                if decompiled:
                    source = "heimdall"

            if has_erever:
                _run_erever(bytecode, repo, output_dir, name or address)

            if has_ethpector:
                epdata = _run_ethpector(bytecode, repo, output_dir)
                if epdata:
                    classification = epdata.get("classification", "")
                    if classification:
                        sf.classification = classification
                    source = "ethpector"

        sf.source = source
        sf.confidence = _score_confidence(
            source, len(sf.functionBoundaries) > 0
        )
        results.append(sf)

    # ── Foundry artifacts (source-available path) ───────────────────────
    foundry_artifacts = _find_foundry_artifacts(repo)
    if foundry_artifacts:
        _log(f"found {len(foundry_artifacts)} Foundry artifacts")
        artifact_lines: list[str] = []

        for art in foundry_artifacts:
            # Parse each artifact once and reuse the dict for both bytecode and
            # ABI extraction — the old path read/parsed the JSON twice. (#1777)
            try:
                data = json.loads(art.read_text())
            except (json.JSONDecodeError, UnicodeDecodeError, OSError):
                # UnicodeDecodeError (a ValueError) from a non-UTF-8 file would
                # otherwise escape and abort the whole phase. (#1777)
                continue
            if not isinstance(data, dict):
                continue

            bytecode = _bytecode_from_artifact_data(data)
            # Interfaces/abstract contracts/libraries compile to a "0x" object —
            # skip them rather than emitting an empty-CFG fingerprint. (#1777)
            if _is_empty_bytecode(bytecode):
                continue

            try:
                rel = str(art.relative_to(repo))
            except ValueError:
                rel = art.name

            # Get ABI from the same parsed artifact for labelling.
            art_abi: list[dict] = []
            abi = data.get("abi", [])
            if isinstance(abi, list):
                for item in abi:
                    # Skip non-dict ABI entries — a malformed artifact must
                    # degrade, not raise AttributeError. (#1777)
                    if not isinstance(item, dict) or item.get("type") != "function":
                        continue
                    inputs = item.get("inputs", [])
                    if not isinstance(inputs, list):
                        inputs = []
                    pnames = ",".join(
                        inp.get("type", "")
                        for inp in inputs
                        if isinstance(inp, dict)
                    )
                    sig = f"{item.get('name', '')}({pnames})"
                    # Store the real 4-byte selector, not the signature
                    # text — otherwise detect_function_boundaries never
                    # matches the PUSH4 dispatch selectors. (#912)
                    art_abi.append({
                        "selector": function_selector(sig),
                        "name": item.get("name", ""),
                    })

            sf = StructuralFingerprint(notes=rel)
            safe_label = rel.replace("/", "_").replace("\\", "_")
            sf = _analyze_bytecode(sf, bytecode, art_abi, output_dir, safe_label)
            sf.source = "foundry-artifact"
            sf.confidence = _score_confidence(
                "foundry-artifact", len(sf.functionBoundaries) > 0
            )

            results.append(sf)
            artifact_lines.append(
                f"{rel}: blocks={sf.cfg.totalBlocks} funcs={len(sf.functionBoundaries)} "
                f"storage={len(sf.storageAccesses)} delegatecalls={len(sf.delegatecalls)} "
                f"class={sf.classification}"
            )

        save_raw(output_dir, "foundry-structural", "\n".join(artifact_lines))

    # ── pyrometer (source-level range analysis) ─────────────────────────
    if has_pyrometer:
        source_dirs = ["src", "contracts", "solidity"]
        for d in source_dirs:
            src_dir = repo / d
            if src_dir.is_dir():
                sol_files = list(src_dir.rglob("*.sol"))
                for sol_file in sol_files[:20]:  # cap to avoid long runs
                    try:
                        rel_path = str(sol_file.relative_to(repo))
                    except ValueError:
                        continue
                    _run_pyrometer(repo, rel_path, output_dir)
                break

    _log(f"done: {len(results)} structural fingerprint entries")
    return results


def _analyze_bytecode(
    sf: StructuralFingerprint,
    bytecode_hex: str,
    recovered_abi: list[dict],
    output_dir: Path | None,
    label: str,
) -> StructuralFingerprint:
    """Run the core bytecode analysis pipeline on a single contract."""
    instructions = disassemble(bytecode_hex)
    if not instructions:
        return sf

    # CFG
    cfg_summary, blocks = build_cfg(instructions)
    sf.cfg = cfg_summary

    # Opcode analysis
    opc = analyze_opcodes(instructions)
    sf.storageAccesses = opc["storageAccesses"]
    sf.externalCalls = opc["externalCalls"]
    sf.delegatecalls = opc["delegatecalls"]
    sf.dangerousOpcodes = opc["dangerousOpcodes"]
    sf.selfdestructs = opc["selfdestructs"]
    sf.creates = opc["creates"]
    sf.logCount = opc["logCount"]

    # Function boundaries
    sf.functionBoundaries = detect_function_boundaries(
        instructions, recovered_abi
    )

    # Classification
    selectors = [fb.selector for fb in sf.functionBoundaries]
    sf.classification = classify_contract(selectors, opc)

    # Raw output
    lines = [
        f"CFG: {cfg_summary.totalBlocks} blocks, {cfg_summary.totalEdges} edges, "
        f"{cfg_summary.unreachableBlocks} unreachable, {cfg_summary.backEdges} back-edges",
        f"Functions: {len(sf.functionBoundaries)}",
        f"Storage accesses: {len(sf.storageAccesses)} "
        f"(SLOAD={sum(1 for s in sf.storageAccesses if s.opcode == 'SLOAD')}, "
        f"SSTORE={sum(1 for s in sf.storageAccesses if s.opcode == 'SSTORE')})",
        f"External calls: {len(sf.externalCalls)}",
        f"Delegatecalls: {len(sf.delegatecalls)}",
        f"Creates: {sf.creates}",
        f"Selfdestructs: {sf.selfdestructs}",
        f"Logs: {sf.logCount}",
        f"Classification: {sf.classification}",
        f"Dangerous opcodes: {sf.dangerousOpcodes}",
    ]
    for fb in sf.functionBoundaries:
        lines.append(
            f"  func 0x{fb.selector}: {fb.name or '?'} @ block {fb.entryBlock}"
        )
    save_raw(output_dir, f"structural-{label}", "\n".join(lines))

    return sf
