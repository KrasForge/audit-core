"""Typed-IR substrate over SlithIR — linear + effect + refinement annotations (#2101).

Solidity has no discipline for asset conservation, effect ordering, or value-level
refinements — the three type-system paradigms the soundness checkers need. This is
**one** typed IR carrying all three layers over a function's statements, lowered
from the frontend AST (#2054):

* **Effect** — each instruction's effect (``sread`` / ``swrite`` / ``extcall`` /
  ``transfer`` / ``revert`` / ``pure``); a function's *effect signature* is their
  join. The CEI/reentrancy checker (#2106) is an ordering rule over these.
* **Linear** — value-moving instructions carry a resource delta (mint ``+``, burn
  ``-``, transfer ``0``), so the conservation checker (#2105) can treat value as a
  linear resource.
* **Refinement** — a value-level predicate attachable to a variable/slot, which
  the refinement checker (#2107) discharges with z3.

The lowering is line-oriented over the lexed function body (offsets preserved);
the SlithIR-backed precise lowering is the native kernel's job (#2052).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum

from audit_core.frontend import FunctionNode


class Effect(StrEnum):
    """The effect of an instruction (Solidity's coarse view/pure/payable, refined)."""

    PURE = "pure"
    SREAD = "sread"
    SWRITE = "swrite"
    EXTCALL = "extcall"
    TRANSFER = "transfer"
    REVERT = "revert"


class ResourceOp(StrEnum):
    """A value-moving instruction's effect on the conserved resource."""

    MINT = "mint"      # creates value (+)
    BURN = "burn"      # destroys value (-)
    MOVE = "move"      # transfers value (net 0)


@dataclass(frozen=True, slots=True)
class Instr:
    """One typed-IR instruction: its effect, text, and line."""

    effect: Effect
    text: str
    line: int
    resource: ResourceOp | None = None


@dataclass(frozen=True, slots=True)
class Refinement:
    """A value-level refinement predicate on a variable/slot (discharged by z3)."""

    var: str
    predicate: str


@dataclass(frozen=True, slots=True)
class TypedFunction:
    """A function lowered to the three-layer typed IR."""

    name: str
    instrs: tuple[Instr, ...]
    refinements: tuple[Refinement, ...] = field(default_factory=tuple)

    def effects(self) -> set[Effect]:
        """The function's effect signature — the join of its instructions' effects."""
        return {i.effect for i in self.instrs}

    def extcall_before_write(self) -> bool:
        """Whether an external call precedes a state write (the CEI hazard, #2106)."""
        seen_call = False
        for i in self.instrs:
            if i.effect in (Effect.EXTCALL, Effect.TRANSFER):
                seen_call = True
            elif i.effect == Effect.SWRITE and seen_call:
                return True
        return False

    def resource_delta(self) -> int:
        """Net resource change: +1 per mint, -1 per burn, 0 per move (#2105)."""
        delta = 0
        for i in self.instrs:
            if i.resource == ResourceOp.MINT:
                delta += 1
            elif i.resource == ResourceOp.BURN:
                delta -= 1
        return delta


_EXTCALL_RE = re.compile(
    r"\.call\s*[({]|\.delegatecall|\.function(?:Delegate)?Call(?:WithValue)?\s*\(")
_TRANSFER_RE = re.compile(r"\.transfer\s*\(|\.send\s*\(|safeTransfer(?:From)?\s*\(")
_REVERT_RE = re.compile(r"\brequire\s*\(|\brevert\b|\bassert\s*\(")
# A resource op rides on a *state write* only: `_MINT_RE` / `_BURN_RE` are read
# in `_classify` after the write test, so a bare call statement carries none. A
# contract that issues value through an inherited `_mint(to, amt)` therefore
# lowers to no MINT at all, and the conservation checker (#2105) sees an empty
# resource set. That gap is deliberate rather than an oversight: lowering
# call-style credits took `conservation_scan` from 37 to 179 hits over the
# 104-repo Web3Bugs corpus, dominated by issuance the intra-procedural law
# cannot source (an AMM `mint` sourced by a balance delta, a claim whose debit
# is written `x = x - a`, a position-NFT mint, a constructor mint). Widening the
# credit side alone is unsound, and the matching debit vocabulary is out of
# reach here. `conservation_scan.coverage_limitation_for` reports the blindness
# instead of hiding it behind a clean row. (#3728)
_MINT_RE = re.compile(r"\b_?mint\b|\+\+|\+=")
_BURN_RE = re.compile(r"\b_?burn\b|--|-=|\bdelete\b")

#: A slot reference with its index / member accessors: `poolAmounts[_token]`,
#: `pos.collateral`, `bal`.
_SLOT_TMPL = r"\b{v}\b(?:\s*\[[^\]]*\]|\s*\.\w+)*"


def _desugared_resource(line: str, written: list[str]) -> ResourceOp | None:
    """The credit/debit `x = x + a` carries, which `+=` carries via `_MINT_RE`.

    `x += a` and `x = x + a` are the SAME operation — the second is what the
    first desugars to — and `_MINT_RE` / `_BURN_RE` could only see the first.
    Solidity code writes both, so which of two identical statements the linear
    layer recognised was a question of the author's habit. On the reported
    target every ledger credit in `Vault` is written the long way
    (`poolAmounts[_token] = poolAmounts[_token] + _amount`,
    `feeReserves[_token] = feeReserves[_token] + feeAmount`), so the contract
    lowered to ZERO resource ops, `conservation_scan` evaluated no law in it,
    and the run row said the contract "credits value only by calling a mint
    function" — which was false. (#3730)

    Recognising the credit side alone would be unsound in the direction of
    false positives, and for the very reason #3728 gives for not lowering a
    call-style `mint(`: a debit written `x = x - a` was equally invisible, so a
    function holding both would have gained a credit and kept no debit to clear
    it. Both directions land together or neither does.

    Deliberately narrow, and narrower than `+=` on the debit side:

    * the written slot must be re-read on the right of its own assignment —
      `totalTokenWeights = _totalTokenWeights + _tokenWeight` writes a
      DIFFERENT variable than it reads and is not a self-increment;
    * a credit takes either operand order (`x = x + a`, `x = a + x`), because
      addition commutes;
    * a debit takes only `x = x - a`. `x = a - x` is not a decrement of `x` by
      `a`, and guessing there would invent a debit that clears a real credit.
    """
    for v in written:
        slot = _SLOT_TMPL.format(v=re.escape(v))
        assigned = re.search(rf"{slot}\s*=(?!=)(?P<rhs>.*)$", line)
        if not assigned:
            continue
        rhs = assigned.group("rhs")
        if re.search(rf"{slot}\s*\+", rhs) or re.search(rf"\+\s*{slot}", rhs):
            return ResourceOp.MINT
        if re.search(rf"{slot}\s*-(?!-)", rhs):
            return ResourceOp.BURN
    return None


def _classify(line: str, state_vars: set[str]) -> tuple[Effect, ResourceOp | None]:
    if _EXTCALL_RE.search(line):
        return Effect.EXTCALL, None
    if _TRANSFER_RE.search(line):
        return Effect.TRANSFER, ResourceOp.MOVE
    if _REVERT_RE.search(line):
        return Effect.REVERT, None
    written = [
        v for v in sorted(state_vars)
        # Allow index / member accessors between the var and the operator, so a
        # mapping/array write (`shares[to] += a`, `pos.debt = x`) counts.
        if re.search(
            rf"{_SLOT_TMPL.format(v=re.escape(v))}\s*(?:=(?!=)|[-+*/%]=|\+\+|--)",
            line,
        )
        or re.search(rf"\bdelete\s+{re.escape(v)}\b", line)
    ]
    if written:
        resource = ResourceOp.MINT if _MINT_RE.search(line) else (
            ResourceOp.BURN if _BURN_RE.search(line) else
            _desugared_resource(line, written)
        )
        return Effect.SWRITE, resource
    reads = any(re.search(rf"\b{re.escape(v)}\b", line) for v in state_vars)
    return (Effect.SREAD, None) if reads else (Effect.PURE, None)


def lower_function(fn: FunctionNode, state_vars: set[str], *, base_line: int = 0) -> TypedFunction:
    """Lower a frontend :class:`FunctionNode` body into the typed IR."""
    instrs: list[Instr] = []
    for i, raw in enumerate(fn.body.splitlines()):
        line = raw.strip()
        if not line or line in ("{", "}"):
            continue
        effect, resource = _classify(line, state_vars)
        instrs.append(Instr(effect, line, base_line + i, resource))
    return TypedFunction(fn.name, tuple(instrs))
