"""Lint the declarative surfaces before they run (#2079).

Because rules and terms are *data*, they carry the usual logic-language defects:
an unsafe rule (unbound head variable), an undefined or unused predicate,
unstratifiable negation, or a term referencing a non-existent accessor. Those
fail obscurely at evaluation time — or silently produce nothing. This module
statically checks the ``.dl`` rules (via the engine's own parser + safety pass),
the :mod:`SpecIR` terms, and the :mod:`detector_spec` literals, so a defect is a
lint error at author time.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.logic.datalog import DatalogError, parse_program
from audit_core.specir import BinOp, Get, Not, Old, Quant, Term, Var, accessors

_BUILTINS = frozenset({"lt", "le", "gt", "ge", "eq", "ne"})


@dataclass(frozen=True, slots=True)
class LintIssue:
    """One lint finding on a declarative artifact."""

    severity: str  # error | warning
    code: str
    message: str

    def __str__(self) -> str:
        return f"[{self.severity}] {self.code}: {self.message}"


def lint_datalog(
    text: str, *, inputs: set[str] | None = None, outputs: set[str] | None = None
) -> list[LintIssue]:
    """Lint a Datalog ruleset: parse/safety errors, undefined & unused predicates.

    A predicate used in a body but never derived is an **EDB input** (facts
    supplied at runtime, like ``taint.dl``'s ``source``/``assign``). Pass
    ``inputs`` to declare the expected input vocabulary — then a body-only
    predicate *not* in it is flagged as undefined (a likely typo). With ``inputs``
    omitted, body-only predicates are assumed to be intended inputs and not
    flagged. ``outputs`` names the queried predicates; a derived predicate that is
    neither used in another rule body nor an output is flagged unused.
    """
    try:
        atoms, rules = parse_program(text)
    except DatalogError as exc:
        # The engine's parser enforces safety + stratifiable negation, so an
        # unsafe/unstratifiable rule surfaces here.
        return [LintIssue("error", "parse-or-safety", str(exc))]

    heads = {r.head.pred for r in rules}
    facts = {a.pred for a in atoms}
    body_preds = {lit.atom.pred for r in rules for lit in r.body}
    defined = heads | facts
    outputs = outputs or set()

    issues: list[LintIssue] = []
    body_only = body_preds - defined - _BUILTINS
    if inputs is not None:
        for pred in sorted(body_only - inputs):
            issues.append(LintIssue(
                "error", "undefined-predicate",
                f"predicate {pred!r} is used in a body but is neither derived nor a "
                "declared input (likely a typo)",
            ))
    for pred in sorted(heads - body_preds - outputs):
        issues.append(LintIssue(
            "warning", "unused-predicate",
            f"predicate {pred!r} is derived but never used in another rule or queried",
        ))
    return issues


def lint_specir(term: Term, *, getters: dict[str, set[str]] | None = None) -> list[LintIssue]:
    """Lint a SpecIR term: empty accessors, vacuous quantifiers, unresolved getters."""
    issues: list[LintIssue] = []

    for target, name in sorted(accessors(term)):
        if not name:
            issues.append(LintIssue("error", "empty-accessor", f"empty accessor on target {target!r}"))
        if getters is not None:
            known = getters.get(target)
            if known is not None and name not in known:
                issues.append(LintIssue(
                    "error", "unresolved-accessor",
                    f"{target}.{name}() is not a getter of {target}",
                ))

    def check(t: Term) -> None:
        match t:
            case Quant(var=v, body=b):
                if not _mentions_var(b, v):
                    issues.append(LintIssue(
                        "warning", "vacuous-quantifier",
                        f"quantified variable {v!r} is unused in the body",
                    ))
                check(b)
            case Old(term=i) | Not(term=i):
                check(i)
            case BinOp(left=lhs, right=rhs):
                check(lhs)
                check(rhs)
            case Get(args=args):
                for x in args:
                    check(x)
            case _:
                pass

    check(term)
    return issues


def _mentions_var(term: Term, name: str) -> bool:
    match term:
        case Var(name=n):
            return n == name
        case Old(term=i) | Not(term=i):
            return _mentions_var(i, name)
        case BinOp(left=lhs, right=rhs):
            return _mentions_var(lhs, name) or _mentions_var(rhs, name)
        case Get(args=args):
            return any(_mentions_var(x, name) for x in args)
        case Quant(body=b):
            return _mentions_var(b, name)
        case _:
            return False


def lint_detector_spec(spec: object) -> list[LintIssue]:
    """Lint a :class:`~audit_core.detector_spec.DetectorSpec`: valid regex, fields set."""
    issues: list[LintIssue] = []
    pattern = getattr(spec, "pattern", "")
    if not pattern:
        issues.append(LintIssue("error", "empty-pattern", "detector spec has an empty pattern"))
    else:
        try:
            re.compile(pattern)
        except re.error as exc:
            issues.append(LintIssue("error", "invalid-regex", f"pattern does not compile: {exc}"))
    if not getattr(spec, "detector", ""):
        issues.append(LintIssue("error", "empty-detector-id", "detector spec has no detector id"))
    scope = getattr(spec, "scope", "source")
    if scope not in ("source", "function"):
        issues.append(LintIssue("error", "bad-scope", f"unknown scope {scope!r} (expected source|function)"))
    return issues


def has_errors(issues: list[LintIssue]) -> bool:
    """Whether any issue is an error (vs a warning)."""
    return any(i.severity == "error" for i in issues)
