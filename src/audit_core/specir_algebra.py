"""SpecIR algebra — compose per-protocol invariants for cross-instance harnesses (#2066).

The invariant library is keyed by protocol type, but real targets compose types
(a vault that is also an AMM LP), and ``two_instance_harness`` /
``cross_instance_invariants`` want properties that relate *two* deployments.
Composing string-templated invariants is not feasible; composing :mod:`SpecIR`
terms is trivial — they are algebraic data.

This module adds the combinators: n-ary conjunction/disjunction, target
rewriting (so a library term keyed on an abstract ``target`` alias retargets to a
concrete deployment), and instance relation (build a property over two instances
from one template). Library entries become composable units the two-instance /
cross-instance generators combine and then lower (#2063).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from audit_core.specir import (
    BinOp,
    Get,
    Lit,
    Not,
    Old,
    Quant,
    Term,
    land,
    lor,
)

#: The abstract deploy-target alias a library invariant is written against.
TARGET_ALIAS = "target"


def map_targets(term: Term, fn: Callable[[str], str]) -> Term:
    """Rewrite every ``Get.target`` in *term* through *fn*, structurally."""
    match term:
        case Get(target=t, accessor=a, args=args):
            return Get(fn(t), a, tuple(map_targets(x, fn) for x in args))
        case Old(term=inner):
            return Old(map_targets(inner, fn))
        case Not(term=inner):
            return Not(map_targets(inner, fn))
        case BinOp(op=op, left=lhs, right=rhs):
            return BinOp(op, map_targets(lhs, fn), map_targets(rhs, fn))
        case Quant(quant=q, var=v, domain=d, body=b):
            return Quant(q, v, d, map_targets(b, fn))
        case _:  # Lit / Var have no targets
            return term


def retarget(term: Term, mapping: dict[str, str]) -> Term:
    """Replace target references per *mapping* (targets not in it are unchanged)."""
    return map_targets(term, lambda t: mapping.get(t, t))


def on_instance(term: Term, instance: str, *, alias: str = TARGET_ALIAS) -> Term:
    """Specialize a library term written against *alias* to a concrete *instance*."""
    return map_targets(term, lambda t: instance if t == alias else t)


def conjoin(terms: Iterable[Term]) -> Term:
    """N-ary conjunction; the empty conjunction is ``true``."""
    items = list(terms)
    if not items:
        return Lit(True)
    acc = items[0]
    for t in items[1:]:
        acc = land(acc, t)
    return acc


def disjoin(terms: Iterable[Term]) -> Term:
    """N-ary disjunction; the empty disjunction is ``false``."""
    items = list(terms)
    if not items:
        return Lit(False)
    acc = items[0]
    for t in items[1:]:
        acc = lor(acc, t)
    return acc


def relate_instances(
    template: Term,
    a: str,
    b: str,
    relation: Callable[[Term, Term], Term],
    *,
    alias: str = TARGET_ALIAS,
) -> Term:
    """Build a cross-instance property from a single-target *template*.

    ``relate_instances(get("target","totalAssets"), "vaultA", "vaultB", eq)``
    yields ``vaultA.totalAssets() == vaultB.totalAssets()`` — the shape the
    two-instance harness needs, without hand-writing it per engagement.
    """
    return relation(on_instance(template, a, alias=alias), on_instance(template, b, alias=alias))


def compose_library(terms: Iterable[Term], instance: str, *, alias: str = TARGET_ALIAS) -> Term:
    """Conjoin several library terms, each specialized to *instance*.

    The multi-protocol case: a vault-that-is-also-an-AMM gets both its ERC4626
    solvency term and its constant-product term, retargeted to the one deployment
    and combined into a single checkable property.
    """
    return conjoin(on_instance(t, instance, alias=alias) for t in terms)
