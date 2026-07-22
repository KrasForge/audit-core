"""Lower a SpecIR term to every p5 property backend (#2063).

p5 exposes five property-checking backends — Foundry, Halmos, SMTChecker, Certora
(CVL), and Scribble — and each used to get the "same" invariant re-encoded in its
own dialect by hand, which drifts. This module lowers a single :mod:`SpecIR`
term (#2062) to each backend, so a property is authored once and checked with
every prover the target supports.

Unsupported constructs **degrade with a recorded reason** rather than emitting
broken code: an assertion backend (Foundry/Halmos/SMTChecker) cannot express a
quantifier inline, so a top-level ``forall``/``exists`` is skipped for those with
a reason, while Scribble and Certora, which support quantifiers, lower it.
``old(...)`` framing is lowered to a pre-state snapshot for the assertion
backends (returned alongside the assertion so the harness declares it) and to the
backend's native ``old`` for Scribble/Certora.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from audit_core.specir import (
    BinaryOp,
    BinOp,
    Get,
    Lit,
    Not,
    Old,
    Quant,
    Term,
    Var,
)

# Backends whose form is an inline boolean assertion; they cannot express a
# top-level quantifier.
ASSERTION_BACKENDS = ("foundry", "halmos", "smtchecker")
BACKENDS = (*ASSERTION_BACKENDS, "certora", "scribble")


@dataclass(frozen=True, slots=True)
class LoweredProperty:
    """The result of lowering a term to one backend."""

    backend: str
    code: str = ""
    # (name, expr) pre-state captures an assertion backend must declare for old().
    snapshots: tuple[tuple[str, str], ...] = ()
    skipped_reason: str = ""

    @property
    def ok(self) -> bool:
        return not self.skipped_reason

    def to_dict(self) -> dict:
        d: dict = {"backend": self.backend}
        if self.skipped_reason:
            d["skippedReason"] = self.skipped_reason
        else:
            d["code"] = self.code
            if self.snapshots:
                d["snapshots"] = [{"var": n, "expr": e} for n, e in self.snapshots]
        return d


@dataclass
class _SolCtx:
    """Accumulates old() snapshots while rendering a Solidity-family expression."""

    snaps: dict[str, str] = field(default_factory=dict)


def _lit(v: int | bool | str) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _sol_expr(term: Term, ctx: _SolCtx) -> str:
    """Render a term as a Solidity boolean/numeric expression (Foundry/Halmos/SMT)."""
    match term:
        case Lit(value=v):
            return _lit(v)
        case Var(name=n):
            return n
        case Get(target=t, accessor=a, args=args):
            inner = ", ".join(_sol_expr(x, ctx) for x in args)
            return f"{t}.{a}({inner})"
        case Old(term=inner):
            expr = _sol_expr(inner, ctx)
            name = "_pre_" + "".join(c if c.isalnum() else "_" for c in expr).strip("_")
            ctx.snaps[name] = expr
            return name
        case Not(term=inner):
            return f"!({_sol_expr(inner, ctx)})"
        case BinOp(op=op, left=lhs, right=rhs):
            le, re = _sol_expr(lhs, ctx), _sol_expr(rhs, ctx)
            if op is BinaryOp.IMPLIES:
                return f"(!({le}) || ({re}))"
            return f"({le} {op.value} {re})"
        case Quant():  # pragma: no cover - guarded by the caller
            raise ValueError("quantifier not expressible as a Solidity assertion")


def _has_quantifier(term: Term) -> bool:
    match term:
        case Quant():
            return True
        case Old(term=i) | Not(term=i):
            return _has_quantifier(i)
        case BinOp(left=lhs, right=rhs):
            return _has_quantifier(lhs) or _has_quantifier(rhs)
        case Get(args=args):
            return any(_has_quantifier(x) for x in args)
        case _:
            return False


def _to_assertion(term: Term, backend: str) -> LoweredProperty:
    if _has_quantifier(term):
        return LoweredProperty(
            backend,
            skipped_reason=(
                "quantified property is not expressible as an inline "
                f"{backend} assertion; use Scribble or Certora"
            ),
        )
    ctx = _SolCtx()
    expr = _sol_expr(term, ctx)
    return LoweredProperty(
        backend,
        code=f"assert({expr});",
        snapshots=tuple(sorted(ctx.snaps.items())),
    )


# ── Scribble / Certora renderers (native old / quantifiers) ─────────────────


def _scribble_expr(term: Term) -> str:
    match term:
        case Lit(value=v):
            return _lit(v)
        case Var(name=n):
            return n
        case Get(target=t, accessor=a, args=args):
            return f"{t}.{a}({', '.join(_scribble_expr(x) for x in args)})"
        case Old(term=inner):
            return f"old({_scribble_expr(inner)})"
        case Not(term=inner):
            return f"!({_scribble_expr(inner)})"
        case BinOp(op=op, left=lhs, right=rhs):
            connective = "==>" if op is BinaryOp.IMPLIES else op.value
            return f"({_scribble_expr(lhs)} {connective} {_scribble_expr(rhs)})"
        case Quant(quant=q, var=v, domain=d, body=b):
            return f"({q.value} (uint {v} in {d}) {_scribble_expr(b)})"
        case _:  # pragma: no cover
            return ""


def _to_scribble(term: Term) -> LoweredProperty:
    return LoweredProperty("scribble", code=f"/// #if_succeeds {_scribble_expr(term)};")


def _to_certora(term: Term) -> LoweredProperty:
    # CVL invariant/rule scaffold — a best-effort lowering consistent with the
    # certora_prep scaffold tool; old() maps to CVL's postfix @old.
    def cvl(t: Term) -> str:
        match t:
            case Old(term=inner):
                return f"({cvl(inner)})@old"
            case Get(target=tg, accessor=a, args=args):
                return f"{tg}.{a}({', '.join(cvl(x) for x in args)})"
            case BinOp(op=op, left=lhs, right=rhs):
                connective = "=>" if op is BinaryOp.IMPLIES else op.value
                return f"({cvl(lhs)} {connective} {cvl(rhs)})"
            case Not(term=inner):
                return f"!({cvl(inner)})"
            case Quant(quant=q, var=v, body=b):
                return f"({q.value} uint {v}. {cvl(b)})"
            case Lit(value=v):
                return _lit(v)
            case Var(name=n):
                return n
            case _:  # pragma: no cover
                return ""

    return LoweredProperty("certora", code=f"invariant specIR() {cvl(term)};")


def lower(term: Term, backend: str) -> LoweredProperty:
    """Lower *term* to *backend* (one of :data:`BACKENDS`)."""
    if backend in ASSERTION_BACKENDS:
        return _to_assertion(term, backend)
    if backend == "scribble":
        return _to_scribble(term)
    if backend == "certora":
        return _to_certora(term)
    raise ValueError(f"unknown backend: {backend!r}")


def lower_all(term: Term) -> dict[str, LoweredProperty]:
    """Lower *term* to every backend; each entry is a run or a recorded skip."""
    return {b: lower(term, b) for b in BACKENDS}
