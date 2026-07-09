"""Cardano (Aiken) validator threat model (Phase 2, p2).

Produces a Cardano-specific p2 threat-model artefact for a program compiled to
Plutus/UPLC. Like the sibling packs there is no single canonical interface
artefact until ``aiken build`` runs, so the model is seeded heuristically from
the recovered validator/handler model in :mod:`audit_core.cardano.source` and
tied to the pack's taxonomy in :mod:`audit_core.cardano.taxonomy`.

The output is a plain ``dict`` with four sections:

``actors``
    Who can act on the program: whoever builds a transaction that spends a
    UTXO locked at the validator (unconstrained unless a signer check gates
    it), the signer/authority principal gated by ``extra_signatories``
    checks, and the upgrade/governance authority that can repoint a trusted
    hash.
``trustBoundaries``
    Where control or data crosses into attacker-influenced territory: the
    ``self: Transaction`` the ledger hands the validator (entirely attacker-
    constructed except for what the ledger itself enforces), the datum/
    redeemer payload, sibling script inputs sharing this transaction (the
    double-satisfaction boundary), the minting-policy surface, and reference-
    input oracle data.
``invariants``
    Properties that must hold: continuing-value conservation, continuing-
    datum integrity, script-input uniqueness, minted-asset constraints, and
    validity-range enforcement of any deadline the data model carries.
``assumptions``
    Environmental assumptions the program relies on, with a best-effort
    ``enforcedInCode`` flag.

Each trust boundary and invariant references a taxonomy category id so the
artefact carries the same stable category tags the detectors emit. Detection is
heuristic (regex over the recovered source); every "present"/evidence signal is
a lead, not ground truth.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from audit_core.cardano import source, taxonomy
from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import SourceFile
from audit_core.cardano.source import AikenFn

# ── signal patterns (heuristic) ──────────────────────────────────────────────


def _hay(fn: AikenFn) -> str:
    """All searchable text for one handler/function."""
    return f"{fn.name}\n{fn.params}\n{fn.body}"


def _matching(fns: list[AikenFn], pred: Callable[[str], object]) -> list[AikenFn]:
    """Handlers whose name/params/body satisfy *pred*, in source order."""
    return [fn for fn in fns if pred(_hay(fn))]


def _evidence(fns: list[AikenFn], *, limit: int = 12) -> list[dict[str, Any]]:
    """Deterministic evidence rows for *fns* (enclosing handler + location)."""
    rows = [
        {"context": _common.context_label(fn), "file": fn.file, "line": fn.line}
        for fn in fns
    ]
    rows.sort(key=lambda r: (r["file"], r["line"], r["context"]))
    return rows[:limit]


def _boundary(
    name: str,
    description: str,
    category: str,
    fns: list[AikenFn],
    *,
    present: bool | None = None,
) -> dict[str, Any]:
    """One trust boundary, tied to a taxonomy category."""
    cat = taxonomy.get(category)
    return {
        "name": name,
        "description": description,
        "category": category,
        "categoryTitle": cat.title,
        "severity": cat.default_severity,
        "present": bool(fns) if present is None else present,
        "evidence": _evidence(fns),
    }


def _invariant(inv_id: str, statement: str, category: str) -> dict[str, Any]:
    """One invariant, tied to a taxonomy category (severity/rationale reused)."""
    cat = taxonomy.get(category)
    return {
        "id": inv_id,
        "statement": statement,
        "category": category,
        "categoryTitle": cat.title,
        "severity": cat.default_severity,
        "rationale": cat.summary,
    }


def _actors(handlers: list[AikenFn], upgrade_fns: list[AikenFn]) -> list[dict[str, Any]]:
    """Actors: unconstrained tx-builder, signer/authority, upgrade authority."""
    entrypoints = sorted({_common.context_label(fn) for fn in handlers})
    signer_gated = sorted({
        _common.context_label(fn) for fn in handlers if _common.has_signer_check(fn.body)
    })
    upgrade_names = sorted({_common.context_label(fn) for fn in upgrade_fns})

    return [
        {
            "name": "transaction builder",
            "description": (
                "Whoever assembles the transaction that spends/mints against "
                "this validator. Untrusted unless an explicit "
                "must_be_signed_by / extra_signatories check gates the "
                "handler -- the ledger only proves who signed, not that the "
                "expected principal is among them."
            ),
            "trust": "untrusted",
            "category": "missing-signer-check",
            "powers": entrypoints,
        },
        {
            "name": "signer / authority principal",
            "description": (
                "The privileged principal gated by must_be_signed_by / "
                "extra_signatories checks; can drive signer-gated handlers."
            ),
            "trust": "trusted-privileged",
            "category": "missing-signer-check",
            "present": bool(signer_gated),
            "powers": signer_gated,
        },
        {
            "name": "upgrade / governance authority",
            "description": (
                "The principal permitted to repoint a trusted script hash / "
                "policy id / admin credential (Plutus scripts have no "
                "on-chain upgradeability -- this is always a hand-rolled "
                "indirection). Full control over which logic future spends "
                "trust."
            ),
            "trust": "trusted-privileged",
            "category": "upgrade-authority",
            "present": bool(upgrade_fns),
            "powers": upgrade_names,
        },
    ]


def _trust_boundaries(handlers: list[AikenFn]) -> list[dict[str, Any]]:
    """Trust boundaries: the tx itself, datum/redeemer, sibling inputs, mint, oracle."""
    upgrade_fns = _matching(handlers, source.UPGRADE_SIGNAL_RE.search)
    value_moving = _matching(handlers, lambda h: bool(_common.AMOUNT_HINT.search(h)))
    mint_handlers = [fn for fn in handlers if fn.purpose == "mint"]
    oracle_fns = _matching(
        handlers, lambda h: "oracle" in h.lower() or ".price" in h.lower()
    )
    return [
        _boundary(
            "self: Transaction (ledger-supplied, attacker-constructed)",
            "The whole Transaction a handler is given is built by whoever "
            "submits it; only the facts the ledger itself enforces (listed "
            "extra_signatories actually signed, self.mint reflects the real "
            "mint) can be trusted without an explicit check.",
            "missing-value-check",
            value_moving,
        ),
        _boundary(
            "datum / redeemer payload",
            "The redeemer is always attacker-chosen; the datum is "
            "attacker-chosen too whenever the spent UTXO was produced by a "
            "prior attacker-controlled transaction (or is the continuing "
            "output of a state machine this validator itself governs).",
            "input-validation",
            handlers,
        ),
        _boundary(
            "sibling script inputs (double satisfaction)",
            "Other script inputs sharing this transaction, possibly running "
            "the same validator logic. A check phrased as 'does some output "
            "pay X' rather than 'does the output paired with this input pay "
            "X' can be satisfied once and reused across every sibling input.",
            "double-satisfaction",
            [fn for fn in handlers if fn.purpose == "spend"],
        ),
        _boundary(
            "minting-policy surface",
            "self.mint under this policy id: every asset name/quantity "
            "minted or burned in the transaction, authorized in one shot by "
            "the mint handler returning True.",
            "unchecked-mint",
            mint_handlers,
        ),
        _boundary(
            "upgrade / governance-swap path",
            "The hand-rolled entrypoints that repoint a trusted script "
            "hash / policy id / admin credential (Plutus scripts have no "
            "on-chain upgradeability). Crossing this boundary without a "
            "signer/governance gate hands over everything that trusts the "
            "swapped value.",
            "upgrade-authority",
            upgrade_fns,
        ),
        _boundary(
            "reference-input oracle data",
            "Price/rate/timestamp data read from a reference input's datum "
            "(no consuming, no signature -- just visibility), trusted only "
            "as far as its freshness is checked against self.validity_range.",
            "oracle-datum-staleness",
            oracle_fns,
            present=bool(oracle_fns),
        ),
    ]


def _invariants() -> list[dict[str, Any]]:
    """Invariants tied to taxonomy categories."""
    return [
        _invariant(
            "inv-continuing-value",
            "Every spend handler that moves value re-locks it (or forwards "
            "it to an authorized destination) with the value actually "
            "checked against self.outputs -- no path lets an attacker "
            "redirect it by omission.",
            "missing-value-check",
        ),
        _invariant(
            "inv-continuing-datum",
            "A state-machine validator's continuing output datum is "
            "validated on every transition, so the next state cannot be "
            "rewritten while the value check alone is satisfied.",
            "missing-datum-check",
        ),
        _invariant(
            "inv-script-input-uniqueness",
            "A spend handler establishes how many of the transaction's "
            "inputs share its own script credential before trusting a "
            "shared output, so one redeemer cannot authorize value movement "
            "for multiple sibling inputs.",
            "double-satisfaction",
        ),
        _invariant(
            "inv-mint-constrained",
            "Every mint handler constrains both the asset name and the "
            "quantity minted/burned under its policy id; returning True "
            "with no such constraint forges an unlimited supply.",
            "unchecked-mint",
        ),
        _invariant(
            "inv-validity-range-enforced",
            "Any deadline-shaped datum/redeemer field is checked against "
            "self.validity_range; a field that exists in the data model but "
            "is never read by the handler enforces nothing.",
            "unbounded-validity-range",
        ),
        _invariant(
            "inv-bounded-iteration",
            "Iteration over a datum/redeemer list or a transaction-context "
            "list (self.inputs/self.outputs/...) is length-bounded, so no "
            "attacker can grief a handler past its execution-unit budget.",
            "unbounded-datum",
        ),
    ]


def _assumptions(handlers: list[AikenFn], text: str) -> list[dict[str, Any]]:
    """Environmental assumptions with a best-effort enforced-in-code flag."""
    return [
        {
            "assumption": (
                "A handler that guards a privileged action explicitly "
                "checks must_be_signed_by / extra_signatories; there is no "
                "implicit caller on Cardano."
            ),
            "rationale": (
                "The ledger only proves that whoever is listed in "
                "extra_signatories actually signed -- it never asserts that "
                "any particular principal is listed."
            ),
            "enforcedInCode": any(_common.has_signer_check(fn.body) for fn in handlers),
        },
        {
            "assumption": (
                "Amount-like arithmetic on datum/redeemer-sourced values is "
                "bound-checked before use (no bare subtraction that could "
                "go negative, no unvalidated quantity)."
            ),
            "rationale": (
                "Aiken's Int is unbounded but not implicitly safe -- an "
                "unguarded operation can still drive an invalid quantity "
                "into a Value or accounting field."
            ),
            "enforcedInCode": bool(_common.AMOUNT_HINT.search(text)),
        },
        {
            "assumption": (
                "Every spend handler that moves value reads self.outputs, "
                "and every state-machine spend handler reads the "
                "continuing output's .datum."
            ),
            "rationale": (
                "A validator that never inspects the transaction it is "
                "given constrains nothing about where value/state actually "
                "goes."
            ),
            "enforcedInCode": any(
                fn.purpose == "spend" and _common.references_outputs(fn.body)
                for fn in handlers
            ),
        },
    ]


def run_threat_model(
    program_dir: Path,
    *,
    sources: list[SourceFile] | None = None,
) -> dict[str, Any]:
    """Build the Cardano p2 threat model for the program at *program_dir*.

    Reads every ``.ak`` file under *program_dir* (or uses *sources* when
    provided, e.g. from tests) and returns a dict with ``actors``,
    ``trustBoundaries``, ``invariants``, and ``assumptions``.
    """
    program_dir = Path(program_dir)
    if sources is None:
        sources = source.load_program(program_dir)
    handlers = source.handler_functions(sources)
    text = source.joined_text(sources)
    upgrade_fns = [fn for fn in handlers if source.UPGRADE_SIGNAL_RE.search(_hay(fn))]

    return {
        "actors": _actors(handlers, upgrade_fns),
        "trustBoundaries": _trust_boundaries(handlers),
        "invariants": _invariants(),
        "assumptions": _assumptions(handlers, text),
    }
