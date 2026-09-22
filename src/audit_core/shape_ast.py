"""Normalized cross-pack "shape AST" — one structural IR across EVM + brace packs (#2069).

Each ecosystem reimplements its own structural detectors, and SolQL as drafted is
Solidity-only. But the *shapes* a structural detector matches — "an external call
followed by a state write with no guard", "a public entry point with no access
check" — are analogous across Solidity, Rust, Cairo, Move, Sway, FunC. This
module is a small, homoiconic **shape IR**: functions, their guards, the calls
they make, and the state they read/write, reduced to the constructs the packs
share, so a structural detector is authored **once** (#2070) and a per-language
adapter maps concrete syntax to the shape nodes.

The Solidity adapter (:func:`from_frontend`) is provided here over the typed AST
(#2054); a pack adapter provides the same nodes from its `source.py` parser
(the shape a future pack adapter fills). The IR renders to an s-expression
(:meth:`Shape.sexpr`) so it is inspectable and diffable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.frontend import ContractNode, FunctionNode, SourceUnit, parse_sources

# An external call that can hand control away before state settles (shared with
# the reentrancy pass's notion): low-level calls, transfers, and interface casts.
# The cast argument admits one level of nesting: it is very often itself a
# call, and a flat ``[^()]*`` cannot cross the parens of ``asset()`` /
# ``factory.getPool(a,b)``, so ``IERC20(asset()).balanceOf(x)`` and
# ``IPool(factory.getPool(a,b)).swap(...)`` matched neither this alt nor
# the plain-receiver one and the call was invisible. (#3701)
_CALL_RE = re.compile(
    r"\.call\s*[({]|\.delegatecall|\.staticcall|\.transfer\s*\(|\.send\s*\(|"
    r"safeTransfer(?:From)?\s*\(|"
    r"\b[A-Z]\w*\s*\((?:[^()]|\([^()]*\))*\)\s*\.\s*\w+\s*\("
)
_REQUIRE_RE = re.compile(r"\brequire\s*\(|\brevert\b|\bassert\s*\(|\bif\s*\(")


@dataclass(frozen=True, slots=True)
class ShapeFunction:
    """A function reduced to its structural shape."""

    name: str
    external: bool
    guarded: bool
    calls: tuple[str, ...]
    reads: tuple[str, ...]
    writes: tuple[str, ...]
    write_after_call: bool
    line: int = 0
    # A *declared* guard — a modifier / decorator (onlyOwner, nonReentrant) — as
    # distinct from `guarded`, which also counts an inline require/if. Queries
    # that mean "no access/reentrancy guard on the entry" key on this (#2070).
    has_modifier: bool = False

    def sexpr(self) -> str:
        flags = []
        if self.external:
            flags.append("external")
        if self.guarded:
            flags.append("guarded")
        if self.write_after_call:
            flags.append("write-after-call")
        parts = [f"(fn {self.name}"]
        if flags:
            parts.append(f"[{' '.join(flags)}]")
        if self.calls:
            parts.append(f"(calls {len(self.calls)})")
        if self.reads:
            parts.append(f"(reads {' '.join(self.reads)})")
        if self.writes:
            parts.append(f"(writes {' '.join(self.writes)})")
        return " ".join(parts) + ")"


@dataclass(frozen=True, slots=True)
class Shape:
    """A module (contract) reduced to its structural shape."""

    module: str
    lang: str
    functions: tuple[ShapeFunction, ...]

    def sexpr(self) -> str:
        inner = "\n  ".join(f.sexpr() for f in self.functions)
        return f"(module {self.module} :lang {self.lang}\n  {inner})"


def _writes_of(body: str, state_vars: set[str]) -> tuple[list[str], list[str], bool]:
    """Return (reads, writes, write_after_call) for a function body."""
    reads: list[str] = []
    writes: list[str] = []
    first_call = _CALL_RE.search(body)
    call_pos = first_call.start() if first_call else len(body) + 1
    write_after_call = False
    for var in sorted(state_vars):
        if re.search(rf"\b{re.escape(var)}\b", body):
            reads.append(var)
        wm = re.search(
            rf"\b{re.escape(var)}\b\s*(?:=(?!=)|[-+*/]=|\+\+|--)"
            rf"|\bdelete\s+{re.escape(var)}\b",
            body,
        )
        if wm:
            writes.append(var)
            if wm.start() > call_pos:
                write_after_call = True
    return reads, writes, write_after_call


def _shape_function(fn: FunctionNode, state_vars: set[str]) -> ShapeFunction:
    body = fn.body
    calls = tuple(m.group(0) for m in _CALL_RE.finditer(body))
    guarded = bool(fn.modifiers) or bool(_REQUIRE_RE.search(body))
    reads, writes, wac = _writes_of(body, state_vars)
    return ShapeFunction(
        name=fn.name,
        external=fn.reachable,
        guarded=guarded,
        calls=calls,
        reads=tuple(reads),
        writes=tuple(writes),
        write_after_call=wac,
        line=fn.line,
        has_modifier=bool(fn.modifiers),
    )


def _shape_contract(contract: ContractNode) -> Shape:
    state_vars = {v.name for v in contract.state_vars}
    return Shape(
        module=contract.name,
        lang="solidity",
        functions=tuple(_shape_function(fn, state_vars) for fn in contract.functions),
    )


def from_frontend(unit: SourceUnit) -> list[Shape]:
    """Map a Solidity :class:`SourceUnit` (#2054) to the normalized shape IR."""
    return [_shape_contract(c) for c in unit.contracts]


def from_sources(sources: list[tuple[str, str]]) -> list[Shape]:
    """Parse and shape the p3 ``[(path, text)]`` source model."""
    shapes: list[Shape] = []
    for unit in parse_sources(sources):
        shapes.extend(from_frontend(unit))
    return shapes
