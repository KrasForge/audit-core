"""Phase 5 - Runnable per-protocol invariant fuzz harness.

Fuzzing finds accounting and state-machine bugs manual review misses, and most
contestants skip per-protocol invariant setup because it is tedious. This module
generates a ready-to-run Foundry invariant suite seeded with the protocol's real
functions, actors, and invariants.

This file is the handler generator: it emits a ``Handler.sol`` whose bounded,
pranked actor functions drive the in-scope entry points under the fuzzer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_UINT_RE = re.compile(r"^uint\d*$")
_BYTESN_RE = re.compile(r"^bytes([1-9]|[12][0-9]|3[0-2])$")
_MAX_UINT_BOUND = "1e24"


@dataclass(frozen=True)
class EntryPoint:
    """An in-scope state-changing function the fuzzer should drive."""

    name: str
    param_types: tuple[str, ...] = field(default_factory=tuple)
    mutability: str = ""  # view | pure | payable | nonpayable


def _is_fuzzable_uint(t: str) -> bool:
    return bool(_UINT_RE.match(t))


def _default_value(t: str) -> str:
    """A safe default argument for a non-fuzzed parameter type."""
    if t == "address":
        return "actor"
    if t == "bool":
        return "true"
    if t == "string":
        return '""'
    if t == "bytes":
        return "bytes(\"\")"
    if _BYTESN_RE.match(t):
        return f"{t}(0)"
    if t.endswith("[]"):
        return f"new {t}(0)"
    return "0"  # uint/int/enum/other value types


def _handler_function(ep: EntryPoint) -> list[str]:
    fuzz = [(i, t) for i, t in enumerate(ep.param_types) if _is_fuzzable_uint(t)]
    sig = ["uint256 actorSeed"] + [f"{t} p{i}" for i, t in fuzz]
    body = ["address actor = actors[actorSeed % actors.length];"]
    for i, _t in fuzz:
        body.append(f"p{i} = bound(p{i}, 0, {_MAX_UINT_BOUND});")
    body.append("vm.prank(actor);")
    args = [f"p{i}" if _is_fuzzable_uint(t) else _default_value(t)
            for i, t in enumerate(ep.param_types)]
    body.append(f"target.{ep.name}({', '.join(args)});")

    lines = [f"    function h_{ep.name}({', '.join(sig)}) public {{"]
    lines += [f"        {b}" for b in body]
    lines.append("    }")
    return lines


def generate_handler(
    target_contract: str, import_path: str, entry_points: list[EntryPoint],
) -> str:
    """Emit ``Handler.sol`` driving the state-changing entry points.

    Each handler function selects a pranked actor, bounds its uint inputs, and
    calls the target. View and pure entry points are skipped (they cannot break
    an invariant).
    """
    state_changing = [
        ep for ep in entry_points if ep.mutability not in ("view", "pure")
    ]
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        "pragma solidity ^0.8.13;",
        "",
        'import {Test} from "forge-std/Test.sol";',
        f'import {{{target_contract}}} from "{import_path}";',
        "",
        "contract Handler is Test {",
        f"    {target_contract} internal target;",
        "    address[] internal actors;",
        "",
        f"    constructor({target_contract} _target) {{",
        "        target = _target;",
        "        actors.push(address(0xA11CE));",
        "        actors.push(address(0xB0B));",
        "        actors.push(address(0xCAFE));",
        "    }",
    ]
    for ep in state_changing:
        lines.append("")
        lines += _handler_function(ep)
    lines.append("}")
    return "\n".join(lines) + "\n"
