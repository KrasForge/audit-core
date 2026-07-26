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
import re
import tempfile
from pathlib import Path

from audit_core.keccak import function_selector
from audit_core.models import (
    CfgSummary,
    ExternalCall,
    FunctionBoundary,
    StorageAccess,
    StructuralFingerprint,
)
from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
    decode_cbor_metadata,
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
_OPCODE_EQ = 0x14
_OPCODE_ISZERO = 0x15

# Dangerous opcodes to flag for threat modelling. ``analyze_opcodes`` reads this
# mapping (it used to re-derive the same names in hand-written branches, so the
# dict was dead code — a maintainer adding an opcode here saw the tests pass and
# the detector's output unchanged). (#3255)
_DANGEROUS_OPCODES = {
    _OPCODE_SELFDESTRUCT: "SELFDESTRUCT",
    _OPCODE_DELEGATECALL: "DELEGATECALL",
    _OPCODE_CALLCODE: "CALLCODE",
    _OPCODE_CREATE: "CREATE",
    _OPCODE_CREATE2: "CREATE2",
}

#: Contract-family signatures, grouped by *protocol concept*: each inner list
#: holds the equivalent spellings of one concept across dialects — Compound's
#: GovernorBravo spells "queue" ``queue(uint256)`` where OpenZeppelin Governor
#: spells it ``queue(address[],uint256[],bytes[],bytes32)``.
#:
#: ``classify_contract`` scores *concepts matched / concepts known*, so adding a
#: dialect's spelling of a concept the family already covers no longer dilutes
#: the ratio. The old flat list scored against the selector count and carried
#: only one dialect per concept, so a GovernorBravo DAO matched 1 of 4 entries
#: (0.25, under the 0.3 threshold) and classified as "unknown" — the governance
#: review lane was never routed to it. Two of those four entries were also
#: mislabeled: ``2656227d`` is ``execute(…)`` not ``state(…)`` and ``160cbed7``
#: is ``queue(…)`` not ``execute(…)``, and the real ``state(uint256)`` selector
#: was absent entirely. (#3181)
_CLASSIFICATION_CONCEPTS: dict[str, list[list[str]]] = {
    "erc20-token": [
        ["a9059cbb"],  # transfer(address,uint256)
        ["23b872dd"],  # transferFrom(address,address,uint256)
        ["095ea7b3"],  # approve(address,uint256)
        ["70a08231"],  # balanceOf(address)
        ["18160ddd"],  # totalSupply()
    ],
    "erc721-nft": [
        ["6352211e"],  # ownerOf(uint256)
        ["42842e0e"],  # safeTransferFrom(address,address,uint256)
        ["b88d4fde"],  # safeTransferFrom(address,address,uint256,bytes)
    ],
    "erc1155-multi-token": [
        ["f242432a"],  # safeTransferFrom(address,address,uint256,uint256,bytes)
        ["2eb2c2d6"],  # safeBatchTransferFrom(…)
        ["00fdd58e"],  # balanceOf(address,uint256)
    ],
    "proxy": [
        ["5c60da1b"],  # implementation()
        ["3659cfe6"],  # upgradeTo(address)
    ],
    "dex-pair": [
        ["022c0d9f"],  # swap(uint256,uint256,address,bytes)
        ["0902f1ac"],  # getReserves()
        ["6a627842"],  # mint(address)
        ["89afcb44"],  # burn(address)
    ],
    "dex-router": [
        ["38ed1739"],  # swapExactTokensForTokens(…)
        ["7ff36ab5"],  # swapExactETHForTokens(…)
        ["18cbafe5"],  # swapExactTokensForETH(…)
    ],
    "lending-pool": [
        ["e8eda9df"],  # deposit(address,uint256,address,uint16)
        ["69328dec"],  # withdraw(address,uint256,address)
        ["a415bcad"],  # borrow(address,uint256,uint256,uint16,address)
        ["573ade81"],  # repay(address,uint256,uint256,address)
    ],
    "governance": [
        ["da95691a",   # propose(address[],uint256[],string[],bytes[],string)
         "7d5e81e2"],  # propose(address[],uint256[],bytes[],string)
        ["56781388",   # castVote(uint256,uint8)
         "15373e3d"],  # castVote(uint256,bool)
        ["160cbed7",   # queue(address[],uint256[],bytes[],bytes32)
         "ddf0b009"],  # queue(uint256)
        ["2656227d",   # execute(address[],uint256[],bytes[],bytes32)
         "fe0d94c1"],  # execute(uint256)
        ["3e4f49e6"],  # state(uint256)
    ],
}

#: Flat per-family selector set, derived from the concept groups so the two can
#: never drift apart. (#3181)
_CLASSIFICATION_SELECTORS: dict[str, list[str]] = {
    family: [sel for group in groups for sel in group]
    for family, groups in _CLASSIFICATION_CONCEPTS.items()
}


# ── bytecode normalisation ────────────────────────────────────────────────


#: Solidity's unlinked-library placeholder, ``__$<34 hex>$__``. It is exactly
#: 40 characters wide — the same width as the 20-byte address operand it stands
#: in for — so substituting 20 zero bytes keeps every instruction offset
#: intact. (#2917)
_LIBRARY_PLACEHOLDER_RE = re.compile(r"__\$[0-9a-fA-F]{34}\$__")


def _append_note(existing: str, note: str) -> str:
    """Append a note to a fingerprint's ``notes`` without losing what's there.

    ``notes`` already carries the artifact path on the Foundry path. (#2917)
    """
    return f"{existing} | {note}" if existing else note


def _link_library_placeholders(bytecode_hex: str) -> tuple[str, int]:
    """Replace unlinked-library placeholders with a dummy address. (#2917)

    An unlinked Foundry artifact carries ``__$…$__`` inside its bytecode
    object, so ``bytes.fromhex`` raised ValueError and ``disassemble`` returned
    ``[]`` — the contract was emitted as a fully-analysed-looking fingerprint
    with ``delegatecalls=[]`` even though the library DELEGATECALL stub sits
    right there in the object. Returns the linked hex and the number of
    placeholders substituted.
    """
    if "__$" not in bytecode_hex:
        return bytecode_hex, 0
    linked, count = _LIBRARY_PLACEHOLDER_RE.subn("00" * 20, bytecode_hex)
    return linked, count


def _strip_metadata_trailer(bytecode_hex: str) -> str:
    """Drop solc's CBOR metadata trailer from runtime bytecode. (#2669)

    The trailer's ~32-byte IPFS/swarm digest is effectively random, so feeding
    it to the disassembler decoded digest bytes as real instructions: ~22% of
    contracts picked up a fabricated SELFDESTRUCT/DELEGATECALL/CREATE2 in
    ``dangerousOpcodes`` — and a fabricated CREATE makes p2 emit a
    "factory ↔ deployed child" trust boundary for a contract that deploys
    nothing.

    The last two bytes are the big-endian trailer length; we only strip when
    the region they delimit actually decodes as a solc metadata map (a solc
    version or a metadata hash), so a contract whose final two bytes merely
    happen to look like a length is left untouched rather than truncated.
    """
    raw = bytecode_hex.strip()
    if raw.startswith(("0x", "0X")):
        raw = raw[2:]
    try:
        data = bytes.fromhex(raw)
    except ValueError:
        return bytecode_hex
    if len(data) < 3:
        return bytecode_hex

    footer_len = int.from_bytes(data[-2:], "big")
    if footer_len == 0 or footer_len + 2 > len(data):
        return bytecode_hex

    meta = decode_cbor_metadata(raw)
    if not (meta.solcVersion or meta.ipfsHash or meta.bzzr1Hash):
        return bytecode_hex

    return data[: len(data) - (footer_len + 2)].hex()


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

    # Build blocks. The final block ends *after* the last instruction's
    # immediate: ``last_off + 1`` assumed a one-byte trailing opcode, so a
    # contract ending in ``PUSH32 <32 bytes>`` declared an ``end`` 32 bytes short
    # of the real end of code. (#3256)
    last_off, _last_op, last_imm = instructions[-1]
    code_end = last_off + 1 + len(last_imm)
    blocks: list[dict] = []
    for bi, leader in enumerate(sorted_leaders):
        end = sorted_leaders[bi + 1] if bi + 1 < len(sorted_leaders) else code_end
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


def _flag_dangerous(dangerous: list[str], op: int) -> None:
    """Record ``op``'s dangerous-opcode name once, from ``_DANGEROUS_OPCODES``.

    The names used to be spelled out again in each branch below, so the
    module-level mapping was never read and silently drifted from what the
    detector actually reported. (#3255)
    """
    name = _DANGEROUS_OPCODES.get(op)
    if name and name not in dangerous:
        dangerous.append(name)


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
        # Name every dangerous opcode straight off ``_DANGEROUS_OPCODES`` rather
        # than re-spelling the names inside the branches below, so extending
        # that mapping actually extends what the detector reports. (#3255)
        _flag_dangerous(dangerous, op)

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
        elif op == _OPCODE_CALLCODE:
            delegatecalls.append(ExternalCall(
                opcode="CALLCODE", target="", functionSelector="",
            ))
        elif op == _OPCODE_SELFDESTRUCT:
            selfdestructs += 1
        elif op in (_OPCODE_CREATE, _OPCODE_CREATE2):
            creates += 1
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

    # A JUMPI to anything that is not a JUMPDEST always reverts, so a candidate
    # whose target is not one cannot be a function entry. (#2916)
    jumpdests = {off for off, op, _imm in instructions if op == _OPCODE_JUMPDEST}
    dispatch_targets: set[int] = set()

    for i, (off, op, imm) in enumerate(instructions):
        # The dispatcher ends where the first function body starts: once we
        # reach a JUMPDEST we already resolved as a dispatch target, we are
        # inside function bodies. Scanning on recorded every body-level
        # `x == <bytes4 constant>` — the four ERC-165 interface IDs in
        # supportsInterface, any `require(magic == 0xdeadbeef)` — as a
        # function of its own, which p2 review_planning then emitted as an
        # entry point for manual review. (#2916)
        if op == _OPCODE_JUMPDEST and off in dispatch_targets:
            break

        # Look for PUSH4 <selector>
        if op != _OPCODE_PUSH4 or len(imm) != 4:
            continue

        sel = imm.hex().lower()
        if sel in ("00000000", "ffffffff"):
            continue
        if sel in seen_selectors:
            continue

        # Look ahead for EQ ... PUSH ... JUMPI pattern
        entry_block = _find_dispatch_target(instructions, i, jumpdests)
        if entry_block is None:
            continue

        seen_selectors.add(sel)
        dispatch_targets.add(entry_block)
        name = abi_names.get(sel, "")

        boundaries.append(FunctionBoundary(
            offset=off,
            selector=sel,
            name=name,
            entryBlock=entry_block,
        ))

    return boundaries


def _find_dispatch_target(
    instructions: list[tuple[int, int, bytes]],
    push4_idx: int,
    jumpdests: set[int],
) -> int | None:
    """After a PUSH4, look for EQ ... PUSH<n> <target> JUMPI.

    Scans up to 6 instructions ahead. The old "any EQ … JUMPI inside the
    window" shape matched every ``bytes4``/``uint32`` equality test in a
    function body, so three constraints now separate a dispatch arm from an
    ordinary comparison (#2916):

      * the EQ must be adjacent to the PUSH4 — at ``+1``, or ``+2`` across the
        DUP of the shifted calldata selector — not anywhere in the window;
      * an ISZERO between the EQ and the JUMPI inverts the test: that is a
        source-level ``if (x == C)`` branching *past* its body (how
        ``supportsInterface`` and ``require(magic == …)`` compile), not a
        dispatch arm jumping *to* a function;
      * the target must be a JUMPDEST, since a JUMPI anywhere else reverts.
    """
    limit = min(push4_idx + 7, len(instructions))
    found_eq = False
    for j in range(push4_idx + 1, limit):
        _off, op, imm = instructions[j]
        if op == _OPCODE_EQ:
            if j > push4_idx + 2:
                return None
            found_eq = True
        elif found_eq and op == _OPCODE_ISZERO:
            return None
        elif found_eq and op == _OPCODE_JUMPI:
            # The PUSH before this JUMPI is the target
            if j > 0:
                _, prev_op, prev_imm = instructions[j - 1]
                if _OPCODE_PUSH1 <= prev_op <= _OPCODE_PUSH32 and prev_imm:
                    target = int.from_bytes(prev_imm, "big")
                    return target if target in jumpdests else None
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

    # Score each family by how many of its *concepts* are present, not how many
    # of its selectors: a family that lists two spellings of one concept (OZ
    # Governor's `queue(address[],…)` and GovernorBravo's `queue(uint256)`)
    # would otherwise halve its own score for every dialect it learns. (#3181)
    best_family = "unknown"
    best_ratio = 0.0

    for family, concept_groups in _CLASSIFICATION_CONCEPTS.items():
        matched = sum(1 for group in concept_groups if sel_set & set(group))
        if not matched:
            continue
        ratio = matched / len(concept_groups)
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


#: Ethpector writes one directory per input under ``--output_dir``, named
#: ``H-<hash of the bytecode>``. The hash is an implementation detail, so the
#: reader globs for the ``H-*`` child instead of recomputing it.
_ETHPECTOR_SUMMARY_GLOB = "H-*/summary.json"

#: Symbolic-execution timeout. Ethpector drives Mythril's engine, which is far
#: slower than the decompilers alongside it — the previous 60s cut real contracts
#: off mid-analysis.
_ETHPECTOR_TIMEOUT = 180


def run_ethpector_summary(
    bytecode_hex: str, *, timeout: int = _ETHPECTOR_TIMEOUT
) -> dict:
    """Run Ethpector over *bytecode_hex* and return its parsed ``summary.json``.

    Ethpector has **no** ``--bytecode`` or ``--json`` flag — the pair this was
    invoked with for its whole existence, which argparse rejected outright, so
    the call never produced anything. Three parts of its real CLI matter:

    * the bytecode is a **positional** argument, not an option;
    * it must precede ``--output``, whose ``nargs="+"`` otherwise swallows it and
      leaves argparse reporting a missing ``contract``;
    * the report is written **to disk** under ``--output_dir`` (``-f``). stdout
      carries a human-readable, log-decorated dump with ``----`` section banners,
      so ``json.loads(stdout)`` could not have succeeded even had the flags been
      right.

    Shared with the phase-3 ``bytecode_evm_analysis`` runner so the two callers
    cannot drift back apart. Returns ``{}`` on any failure, per the framework's
    degrade-with-a-reason contract.
    """
    raw = bytecode_hex.strip()
    if raw.startswith(("0x", "0X")):
        raw = raw[2:]
    if not raw:
        return {}

    with tempfile.TemporaryDirectory() as tmp:
        result = run(
            [
                "ethpector",
                "--offline",      # bytecode input: no RPC/Etherscan lookup to do
                "--nodotenv",     # don't let a stray .env change the analysis
                "-f",
                "--output_dir", tmp,
                raw,              # positional, before --output — see docstring
                "--output", "all",
            ],
            # Run in the scratch dir, not the target repo: ethpector drops an
            # `ethpector-lookup-cache/` directory into its cwd, which would leave
            # tool droppings inside the audited tree (and in `git status`). The
            # bytecode is passed inline, so cwd carries no input.
            cwd=Path(tmp),
            timeout=timeout,
        )
        if result.returncode != 0:
            return {}

        summaries = sorted(Path(tmp).glob(_ETHPECTOR_SUMMARY_GLOB))
        if not summaries:
            return {}
        try:
            text = summaries[0].read_text(encoding="utf-8", errors="replace")
        except OSError:
            return {}

    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


#: ``summary.json`` lists under ``symbolic`` whose length maps onto a
#: :class:`StructuralFingerprint` counter.
_ETHPECTOR_COUNTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("selfdestructs", ("selfdestructs",)),
    ("creates", ("creates", "create2s")),
    ("logCount", ("logs",)),
)


def _apply_ethpector(sf: StructuralFingerprint, epdata: dict) -> None:
    """Fold Ethpector's symbolic counters into *sf*, filling only what is empty.

    The previous code read ``epdata["classification"]`` — a key Ethpector has
    never emitted — so even a working run could not have enriched anything. What
    it does emit is a ``symbolic`` section whose lists line up with the counters
    :func:`_analyze_bytecode` derives from a linear opcode scan. Symbolic
    execution reaches sites a linear scan misses, so a non-zero count is written
    back **only where the scan found nothing**; an existing count is left alone
    rather than overwritten by a run whose coverage may be partial.
    """
    symbolic = epdata.get("symbolic")
    if not isinstance(symbolic, dict):
        return
    for attr, keys in _ETHPECTOR_COUNTS:
        if getattr(sf, attr, 0):
            continue
        total = sum(
            len(symbolic[k]) for k in keys if isinstance(symbolic.get(k), list)
        )
        if total:
            setattr(sf, attr, total)


def _run_ethpector(
    bytecode_hex: str, repo: Path, output_dir: Path | None
) -> dict:
    """Run Ethpector and persist its summary alongside the other raw tool output."""
    data = run_ethpector_summary(bytecode_hex)
    if data:
        save_raw(output_dir, "ethpector", json.dumps(data, indent=2))
    return data


# ── address / bytecode helpers ────────────────────────────────────────────


def _extract_addresses(scope: dict) -> list[dict]:
    """Extract address entries from scope.json chains[] structure.

    Each entry also carries its chain's ``rpcUrl`` (``scope.chains[].rpcUrl``,
    the field p0 provenance/deployment already read). The ``Environment`` model
    has no ``rpcEndpoints`` field, so the endpoint the orchestrator used to read
    was always empty and the whole on-chain path was dead code — every on-chain
    address was emitted with an empty CFG, no delegatecalls and no dangerous
    opcodes, i.e. a proxy that DELEGATECALLs read as one that does not. Carrying
    the per-chain URL also stops a multi-chain scope from querying an L2 address
    against the L1 endpoint. (#2665)
    """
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
        # ``or ""`` — an explicit null rpcUrl is not covered by get()'s default.
        rpc_url = chain.get("rpcUrl", "") or ""
        if not isinstance(rpc_url, str):
            rpc_url = ""
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            for name, addr in addrs.items():
                if isinstance(addr, str) and addr:
                    entries.append({
                        "address": addr, "chainId": chain_id,
                        "name": name, "rpcUrl": rpc_url,
                    })
        elif isinstance(addrs, list):
            for addr in addrs:
                if isinstance(addr, str) and addr:
                    entries.append({
                        "address": addr, "chainId": chain_id,
                        "rpcUrl": rpc_url,
                    })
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


#: Directories under ``out/`` that never hold a per-contract build artifact.
#: ``build-info`` holds the solc standard-json input+output for the whole source
#: tree — tens to hundreds of MB that were read whole and JSON-parsed only to
#: yield "". (#2914)
_NON_ARTIFACT_DIRS = frozenset({"build-info", "cache", "node_modules"})

#: Artifact source paths that are never the audit target: dependency trees,
#: tests, mocks and scripts. forge lays out ``out/<Source.sol>/<Contract>.json``,
#: so the source-file component carries the provenance. (#2914)
_NON_TARGET_ARTIFACT_PARTS = frozenset({
    "lib", "libs", "node_modules", "test", "tests", "mock", "mocks",
    "script", "scripts", "forge-std",
})

#: Largest artifact we will read. A per-contract forge artifact is far below
#: this; anything bigger is a build-info style blob. (#2914)
_MAX_ARTIFACT_BYTES = 8 * 1024 * 1024


def _stem(ref: str) -> str:
    """Bare contract/source name for an artifact path or scope entry. (#2914)"""
    s = str(ref or "").strip().rsplit("/", 1)[-1]
    for suffix in (".json", ".sol"):
        if s.lower().endswith(suffix):
            s = s[: -len(suffix)]
    return s.lower()


def _artifact_is_in_scope(rel: Path, scope: dict) -> bool:
    """Whether a build artifact under ``out/`` belongs to the audited source.

    ``run_structural_fingerprint`` receives ``scope`` and never consulted it, so
    a repo with forge-std + OpenZeppelin fingerprinted its ~1500 dependency,
    test and mock artifacts alongside the target — and p2 review_planning then
    emitted an entry point for every recovered boundary of every dependency.
    ``rel`` must already be relative to ``out/``. (#2914)
    """
    parts = list(rel.parts)
    if any(part.split(".")[0] in _NON_TARGET_ARTIFACT_PARTS for part in parts):
        return False
    if any(part in _NON_TARGET_ARTIFACT_PARTS for part in parts):
        return False
    if any(part.endswith(".t.sol") or part.startswith("Test") for part in parts):
        return False
    name = str(rel)
    # ``or []`` — an explicit null in scope.json is not covered by get()'s
    # default.
    out_scope = [str(x) for x in (scope.get("outOfScope") or []) if x]
    if any(_stem(o) and _stem(o) == _stem(name) for o in out_scope):
        return False
    in_scope = [str(x) for x in (scope.get("inScope") or []) if x]
    if in_scope:
        stems = {_stem(s) for s in in_scope if _stem(s)}
        return not stems or _stem(name) in stems
    return True


def _find_foundry_artifacts(repo: Path, scope: dict | None = None) -> list[Path]:
    """Find Foundry build artifacts in out/, restricted to in-scope source."""
    out_dir = repo / "out"
    if not out_dir.is_dir():
        return []
    artifacts = []
    for p in out_dir.rglob("*.json"):
        # Hardhat's debug artifacts are ``<Contract>.dbg.json``; the old
        # companion clause ``"debug" in p.name.lower()`` was a substring test, so
        # a legitimately-named contract (DebugToken, Debugger, DebugRegistry)
        # was dropped from structural analysis entirely — no CFG, no
        # delegatecall detection, no entry points for p2, and no log line saying
        # it had been skipped. (#3183)
        if ".dbg." in p.name or p.name.lower().endswith(".debug.json"):
            continue
        # Test the path *relative to out/*. The old check looked at ``p.parts``,
        # i.e. the absolute path, so a repo checked out anywhere under a
        # directory named ``cache`` (``~/.cache/audit-core/repo``, a CI
        # workspace under ``/var/cache``) matched every artifact and the phase
        # silently produced nothing at all. Foundry's cache lives at
        # ``repo/cache``, a sibling of ``out/``, so the clause could never do
        # anything but produce that false negative. (#2912)
        try:
            rel = p.relative_to(out_dir)
        except ValueError:
            rel = Path(p.name)
        if any(part in _NON_ARTIFACT_DIRS for part in rel.parts):
            continue
        if not _artifact_is_in_scope(rel, scope or {}):
            continue
        # Size guard before read_text(): a build-info blob is hundreds of MB
        # and would be pulled into memory whole. (#2914)
        try:
            size = p.stat().st_size
        except OSError:
            continue
        if size > _MAX_ARTIFACT_BYTES:
            _log(f"skipping oversized artifact {rel} ({size} bytes)")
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
    """Score confidence of structural fingerprint.

    ``foundry-artifact`` scores alongside ``bytecode-analysis``: both come out of
    the identical :func:`_analyze_bytecode` pipeline, and a build artifact is if
    anything *more* trustworthy than fetched runtime code because the source that
    produced it is in hand. Without that branch the function fell through to the
    flat ``"low"`` and discarded ``has_boundaries`` entirely — so every fingerprint
    from the source-available path (the only path that currently produces data on
    a repo with no RPC) read as low-confidence even with a fully recovered
    dispatcher, and any triage step that discounts "low" threw the whole,
    correctly-derived result set away. (#3185)
    """
    if source in ("heimdall", "ethpector"):
        return "high" if has_boundaries else "medium"
    if source in ("bytecode-analysis", "foundry-artifact"):
        return "medium" if has_boundaries else "low"
    return "low"


# ── pyrometer (abstract interpretation) ────────────────────────────────────


#: How many ``.sol`` files pyrometer is run against, to bound a long run.
_PYROMETER_FILE_CAP = 20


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
    # Derive the label from the whole relative path, the same scheme the Foundry
    # path uses. ``Path(target).stem`` kept only the basename, so `src/vault/
    # Token.sol` and `src/staking/Token.sol` both wrote `pyrometer-Token.txt`
    # and save_raw's unconditional write_text dropped the first file's findings
    # from the audit record. (#3187)
    label = target.replace("/", "_").replace("\\", "_").removesuffix(".sol")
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
    # RPC comes from scope.chains[].rpcUrl (see _extract_addresses); the legacy
    # environment["rpcEndpoints"] key — never populated on the Environment model
    # — is kept only as a backward-compatible fallback. (#2665)
    rpc_endpoints = environment.get("rpcEndpoints", []) or []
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

        # Get recovered ABI for this address
        addr_abi: list[dict] = []
        for abi_fp in abi_fps:
            if abi_fp.get("address") == address:
                addr_abi = [
                    {"selector": e.get("selector", ""), "name": e.get("name", "")}
                    for e in abi_fp.get("recoveredABI", [])
                ]
                break

        # Fetch bytecode — prefer this chain's own rpcUrl from scope.json,
        # falling back to the legacy environment endpoint. (#2665)
        bytecode = ""
        rpc_url = entry.get("rpcUrl") or default_rpc
        if has_cast and rpc_url:
            bytecode = _fetch_bytecode_cast(address, rpc_url, repo)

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
                    _apply_ethpector(sf, epdata)
                    source = "ethpector"

            sf.source = source
            sf.confidence = _score_confidence(
                source, len(sf.functionBoundaries) > 0
            )
        else:
            # Empty ≠ clean. Stamping source="bytecode-analysis" /
            # confidence="low" on an address whose code was never fetched made
            # an all-zero fingerprint — creates=0, selfdestructs=0,
            # dangerousOpcodes=[], delegatecalls=[] — read exactly like "we
            # disassembled it and it does none of those things". Leave the
            # provenance fields empty and record why, matching the framework's
            # skippedReason convention. (#3189)
            sf.source = ""
            sf.confidence = ""
            if not has_cast:
                why = "cast unavailable"
            elif not rpc_url:
                why = f"no rpcUrl for chain {chain_id}"
            else:
                why = "cast returned no code"
            sf.notes = _append_note(
                sf.notes, f"bytecode not fetched ({why}) — not analysed"
            )
        results.append(sf)

    # ── Foundry artifacts (source-available path) ───────────────────────
    foundry_artifacts = _find_foundry_artifacts(repo, scope)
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
                # sorted() before the cap: rglob yields os.scandir order, which
                # is filesystem-dependent, so the unsorted slice analysed a
                # different arbitrary 20 files on an ext4 laptop than in an
                # overlayfs CI container — a range-analysis warning present in
                # one run was absent in the other with nothing recording that
                # anything had changed. (#3191)
                sol_files = sorted(src_dir.rglob("*.sol"))
                for sol_file in sol_files[:_PYROMETER_FILE_CAP]:
                    try:
                        rel_path = str(sol_file.relative_to(repo))
                    except ValueError:
                        continue
                    _run_pyrometer(repo, rel_path, output_dir)
                # A silently truncated target list is not a clean run — say how
                # many files the cap dropped. (#3191)
                dropped = len(sol_files) - _PYROMETER_FILE_CAP
                if dropped > 0:
                    _log(
                        f"pyrometer: capped at {_PYROMETER_FILE_CAP} of "
                        f"{len(sol_files)} .sol files under {d}/ — "
                        f"{dropped} not analysed"
                    )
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
    # Normalise before disassembly: link library placeholders (#2917) and drop
    # solc's CBOR metadata trailer (#2669), whose random digest bytes otherwise
    # decode as real SELFDESTRUCT/DELEGATECALL/CREATE instructions.
    linked, placeholders = _link_library_placeholders(bytecode_hex)
    instructions = disassemble(_strip_metadata_trailer(linked))
    if not instructions:
        # Empty ≠ clean: a non-empty object that would not disassemble is not a
        # contract with zero delegatecalls and zero storage accesses, it is an
        # unanalysed one. Record why, and leave ``classification`` empty rather
        # than guessing "unknown" — that value means "analysed, family not
        # recognised". (#2917)
        if bytecode_hex.strip():
            sf.notes = _append_note(
                sf.notes,
                "bytecode not disassemblable "
                "(unlinked library placeholders?) — not analysed",
            )
        return sf

    if placeholders:
        sf.notes = _append_note(
            sf.notes,
            f"{placeholders} unlinked library placeholder(s) linked to a "
            "dummy address before analysis",
        )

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
