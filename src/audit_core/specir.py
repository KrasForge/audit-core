"""SpecIR — a homoiconic invariant term IR for machine-checkable properties (#2062).

An invariant is a *property*, not a Solidity string. `invariant_library` used to
emit invariants as formatted Solidity expressions gated on the getters present in
the target — and roughly half of it was scar tissue from that: emit
``target.totalBorrows()`` for a member that is not a public getter and the whole
suite fails to build (#1803, #1819). Strings can't be type-checked, composed, or
retargeted, and every backend re-encodes the same property from scratch.

SpecIR represents a property as a **term you transform** — frozen algebraic data:
quantifiers, state accessors (``get(target, "totalAssets")``), arithmetic and
comparison, and before/after framing (``old(...)``). Getters and actors are
*references inside the term*, resolved at lowering time — so the "member not
found" build-failure class is dissolved: a missing getter is caught when the
term is type-checked against the target (#2065), not when a templated string
fails to compile.

This module is the term IR + a pretty-printer for human display. The executable
forms come from the lowerings: to every p5 backend (#2063), to p10 runtime
monitors (#2064); type-checked emit is #2065 and composition is #2066.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import assert_never


class BinaryOp(StrEnum):
    """Arithmetic, comparison, and logical connectives."""

    ADD = "+"
    SUB = "-"
    MUL = "*"
    DIV = "/"
    EQ = "=="
    NE = "!="
    LT = "<"
    LE = "<="
    GT = ">"
    GE = ">="
    AND = "&&"
    OR = "||"
    IMPLIES = "=>"


class Quantifier(StrEnum):
    FORALL = "forall"
    EXISTS = "exists"


@dataclass(frozen=True, slots=True)
class Lit:
    """A literal value (int, bool, or a symbolic constant name)."""

    value: int | bool | str


@dataclass(frozen=True, slots=True)
class Var:
    """A bound variable introduced by a quantifier."""

    name: str


@dataclass(frozen=True, slots=True)
class Get:
    """A state accessor: ``get(target, "totalAssets"[, args])``.

    ``target`` and ``accessor`` are *references* resolved against the real getters
    at lowering time — the term does not assume the accessor exists.
    """

    target: str
    accessor: str
    args: tuple[Term, ...] = ()


@dataclass(frozen=True, slots=True)
class Old:
    """Before-framing: the value of *term* in the pre-state of an action."""

    term: Term


@dataclass(frozen=True, slots=True)
class Not:
    term: Term


@dataclass(frozen=True, slots=True)
class BinOp:
    op: BinaryOp
    left: Term
    right: Term


@dataclass(frozen=True, slots=True)
class Quant:
    """A quantified property: ``forall v in domain. body``."""

    quant: Quantifier
    var: str
    domain: str
    body: Term


#: A SpecIR term — the single source of truth for an invariant.
Term = Lit | Var | Get | Old | Not | BinOp | Quant


# ── Ergonomic builders ──────────────────────────────────────────────────────


def lit(value: int | bool | str) -> Lit:
    return Lit(value)


def var(name: str) -> Var:
    return Var(name)


def get(target: str, accessor: str, *args: Term) -> Get:
    return Get(target, accessor, tuple(args))


def old(term: Term) -> Old:
    return Old(term)


def not_(term: Term) -> Not:
    return Not(term)


def _bin(op: BinaryOp) -> Callable[[Term, Term], BinOp]:
    def make(left: Term, right: Term) -> BinOp:
        return BinOp(op, left, right)

    return make


add = _bin(BinaryOp.ADD)
sub = _bin(BinaryOp.SUB)
mul = _bin(BinaryOp.MUL)
div = _bin(BinaryOp.DIV)
eq = _bin(BinaryOp.EQ)
ne = _bin(BinaryOp.NE)
lt = _bin(BinaryOp.LT)
le = _bin(BinaryOp.LE)
gt = _bin(BinaryOp.GT)
ge = _bin(BinaryOp.GE)
land = _bin(BinaryOp.AND)
lor = _bin(BinaryOp.OR)
implies = _bin(BinaryOp.IMPLIES)


def forall(var_name: str, domain: str, body: Term) -> Quant:
    return Quant(Quantifier.FORALL, var_name, domain, body)


def exists(var_name: str, domain: str, body: Term) -> Quant:
    return Quant(Quantifier.EXISTS, var_name, domain, body)


# ── Pretty-printer ──────────────────────────────────────────────────────────


def pretty(term: Term) -> str:
    """A readable, backend-neutral rendering of a term (for human display)."""
    match term:
        case Lit(value=v):
            if isinstance(v, bool):
                return "true" if v else "false"
            return str(v)
        case Var(name=n):
            return n
        case Get(target=t, accessor=a, args=args):
            inner = ", ".join(pretty(x) for x in args)
            return f"{t}.{a}({inner})"
        case Old(term=t):
            return f"old({pretty(t)})"
        case Not(term=t):
            return f"!({pretty(t)})"
        case BinOp(op=op, left=lhs, right=rhs):
            return f"({pretty(lhs)} {op.value} {pretty(rhs)})"
        case Quant(quant=q, var=v, domain=d, body=b):
            return f"{q.value} {v} in {d}. {pretty(b)}"
        case _:  # pragma: no cover - exhaustive over the union
            assert_never(term)


# ── Analysis helpers ────────────────────────────────────────────────────────


def accessors(term: Term) -> set[tuple[str, str]]:
    """Every ``(target, accessor)`` referenced in *term*.

    The set a type-checked emit (#2065) resolves against the target's real
    getters before lowering — a missing accessor is a caught error, not a build
    failure.
    """
    out: set[tuple[str, str]] = set()

    def walk(t: Term) -> None:
        match t:
            case Get(target=tg, accessor=a, args=args):
                out.add((tg, a))
                for x in args:
                    walk(x)
            case Old(term=inner) | Not(term=inner):
                walk(inner)
            case BinOp(left=lhs, right=rhs):
                walk(lhs)
                walk(rhs)
            case Quant(body=b):
                walk(b)
            case Lit() | Var():
                pass

    walk(term)
    return out


def free_targets(term: Term) -> set[str]:
    """The distinct target references in *term* (for retargeting / composition)."""
    return {tg for tg, _ in accessors(term)}
