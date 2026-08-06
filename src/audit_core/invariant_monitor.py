"""Invariant → runtime-monitor lowering (p2→p10) (#2115).

A protocol invariant lives three lives: derived in p2, checked statically /
dynamically in p5, and — ideally — monitored in production in p10. Today the p10
monitors are authored separately from the p2 invariants, so the production check
drifts from what the audit actually proved / assumed.

This lowers an invariant — from p2 ``derive_invariants``, the F3 relational
synthesizer (#2104), or the G4 refinement checker (#2107) — to an I1 event-pattern
(#2110). The mapping is direct: an invariant ``P`` holds in every reachable state,
so its **violation** ``¬P`` is exactly the "bad shape" a CEP pattern describes.
``totalSupply == Σ balances`` lowers to a per-block conservation check;
``assets ≥ liabilities`` to a solvency monitor — each firing precisely when the
audited property breaks. A conjunction lowers to one monitor per conjunct (a
violation of ``A ∧ B`` is a violation of ``A`` *or* of ``B``, and the IR has no
disjunction — so the disjunction lives in "any of these monitors fires").

Every emitted monitor carries provenance (the invariant, its kind, its source),
so the production check is tied to the audit's own property and can't silently
diverge.
"""

from __future__ import annotations

import re

from audit_core.monitor_dsl import Constraint, EventMatch, EventPattern

# The synthetic per-block event a state-predicate check triggers on: the backend
# lowers this to a handleBlock / block-trigger that reads state each block.
_BLOCK_EVENT = "Block"

# Negation of each comparison operator (violation of `LHS op RHS`).
_NEGATE = {">=": "<", "<=": ">", ">": "<=", "<": ">=", "==": "!=", "!=": "=="}
_CMP_RE = re.compile(r"^\s*(.+?)\s*(<=|>=|==|!=|<|>)\s*(.+?)\s*$")


def negate_op(op: str) -> str:
    """The operator whose truth means *op* was violated."""
    if op not in _NEGATE:
        raise ValueError(f"not a comparison operator: {op!r}")
    return _NEGATE[op]


def parse_atoms(predicate: str) -> list[tuple[str, str, str]]:
    """Split a conjunctive predicate into ``(lhs, op, rhs)`` comparison atoms.

    Conjunction is ``&&`` (Solidity/Quint) or ``and``; a non-comparison conjunct
    (or a disjunction) is dropped — the caller records it as unlowerable.
    """
    text = predicate.replace("∧", "&&")
    conjuncts = re.split(r"\s*&&\s*|\s+\band\b\s+", text)
    atoms: list[tuple[str, str, str]] = []
    for cj in conjuncts:
        cj = cj.strip()
        if not cj or "||" in cj or " or " in f" {cj} ":
            continue
        m = _CMP_RE.match(cj)
        if m:
            atoms.append((m.group(1).strip(), m.group(2), m.group(3).strip()))
    return atoms


def _predicate_of(inv: object) -> str:
    """Extract the predicate string from a str / dict / duck-typed invariant.

    ``expression`` is last in the chain and was missing entirely: the docstring
    above says this lowers a p2 ``derive_invariants`` invariant, and a p2
    ``InvariantEntry`` dict spells its machine-checkable predicate ``expression``
    (#1308) and nothing else. So every real p2 invariant read here returned the
    empty string and lowered to nothing. Prose ``description`` is deliberately
    NOT read: p5 already treats an entry without an ``expression`` as
    descriptive-only, and turning a sentence into a per-block comparison would
    fabricate a check the audit never made. (#3367)
    """
    if isinstance(inv, str):
        return inv
    if isinstance(inv, dict):
        return str(
            inv.get("invariant") or inv.get("predicate") or inv.get("formula")
            or inv.get("expression") or ""
        )
    pred = (
        getattr(inv, "predicate", None) or getattr(inv, "invariant", None)
        or getattr(inv, "expression", None)
    )
    return str(pred) if pred is not None else ""


def _meta_of(inv: object) -> tuple[str, str]:
    """Extract ``(kind, source)`` from a dict / duck-typed invariant (best effort)."""
    if isinstance(inv, dict):
        return str(inv.get("kind") or ""), str(inv.get("source") or "")
    return str(getattr(inv, "kind", "") or ""), str(getattr(inv, "source", "") or "")


def lower_predicate(
    predicate: str,
    *,
    name: str | None = None,
    kind: str = "",
    source: str = "",
    severity: str = "high",
) -> list[EventPattern]:
    """Lower a single invariant *predicate* to one monitor per comparison atom."""
    atoms = parse_atoms(predicate)
    base = name or _slug(predicate) or "invariant"
    out: list[EventPattern] = []
    for i, (lhs, op, rhs) in enumerate(atoms):
        # The monitor fires when the invariant is *violated*: LHS negate(op) RHS.
        violated = Constraint(lhs, negate_op(op), rhs)
        mon_name = base if len(atoms) == 1 else f"{base}_{i + 1}"
        prov: dict = {"invariant": predicate, "type": "invariant"}
        if kind:
            prov["kind"] = kind
        if source:
            prov["source"] = source
        out.append(EventPattern(
            name=mon_name,
            body=EventMatch(_BLOCK_EVENT, (violated,)),
            severity=severity,
            description=f"Alerts when the invariant '{predicate}' is violated (checked per block).",
            provenance=prov,
        ))
    return out


def lower_invariant(inv: object, **kwargs: object) -> list[EventPattern]:
    """Lower an invariant given as a string, a seed dict, or a duck-typed object."""
    predicate = _predicate_of(inv)
    if not predicate:
        return []
    kind, source = _meta_of(inv)
    name = kwargs.get("name")
    severity = kwargs.get("severity", "high")
    return lower_predicate(
        predicate,
        name=name if isinstance(name, str) else None,
        kind=kind,
        source=source,
        severity=severity if isinstance(severity, str) else "high",
    )


def lower_invariants(invariants: list[object], *, severity: str = "high") -> dict:
    """Producer: lower a list of invariants, recording the unlowerable ones.

    An invariant with no comparison atom (a pure disjunction, a prose property, a
    quantifier) can't be expressed as a per-block CEP check — it is *skipped* with
    a reason rather than silently dropped, matching the framework's contract.
    """
    monitors: list[dict] = []
    skipped: list[dict] = []
    for inv in invariants:
        predicate = _predicate_of(inv)
        eps = lower_invariant(inv, severity=severity)
        if eps:
            monitors.extend(ep.to_dict() for ep in eps)
        else:
            skipped.append({
                "invariant": predicate or repr(inv),
                "reason": "no comparison atom to check per block (disjunction / prose / quantifier)",
            })
    return {
        "monitors": monitors,
        "skipped": skipped,
        "summary": {
            "invariants": len(invariants),
            "monitors": len(monitors),
            "skipped": len(skipped),
        },
    }


def _slug(text: str) -> str:
    ident = re.sub(r"\W+", "_", text.strip().lower()).strip("_")
    return ident[:48] or "invariant"
