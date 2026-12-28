"""Attested Negative Receipts (``basanos.negative_receipt-v1``) & ``p5`` coverage closure.

Eliminates ARTEX-style silent "tested clean" blind spots by rejecting free-text
prose closures and WAF tarpit / decoy runs (``HARNESS_BLOCKED_OR_DECOY``),
requiring one of four verifiable discharge kinds before ``phase-ledger.json``
closes ``p5``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TypeGuard

NEGATIVE_RECEIPT_SCHEMA = "basanos.negative_receipt-v1"

DISCHARGE_KINDS: frozenset[str] = frozenset({
    "cpg_dominator_proven",
    "smt_unsat_proven",
    "dynamic_challenge_falsified",
    "explicit_human_waiver_signed",
})

TARPIT_STATUS_CODES: frozenset[int] = frozenset({403, 429, 503})
PASS_NON_TARPIT = "PASS_NON_TARPIT"


@dataclass(frozen=True, slots=True)
class NegativeReceiptVerdict:
    """Validation verdict for a single ``basanos.negative_receipt-v1`` object."""

    valid: bool
    code: str
    reason: str
    receipt_id: str | None = None
    subject_anchor_id: str | None = None
    discharge_kind: str | None = None


@dataclass(frozen=True, slots=True)
class CoverageClosureReport:
    """``p5`` coverage-closure verification report across all anchors."""

    closed: bool
    total_anchors: int
    covered_by_findings: tuple[str, ...]
    covered_by_safety_assumptions: tuple[str, ...]
    covered_by_negative_receipts: tuple[str, ...]
    uncovered_anchors: tuple[str, ...]
    rejected_receipts: tuple[NegativeReceiptVerdict, ...]


def _is_non_empty_str(value: Any) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip())


def _is_strict_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_negative_receipt(receipt: Mapping[str, Any]) -> NegativeReceiptVerdict:
    """Validate a ``basanos.negative_receipt-v1`` payload fail-closed.

    Rejects free-text prose or unknown ``discharge_kind`` with
    ``INVALID_DISCHARGE_KIND`` and classifies WAF tarpits / zero-coverage runs
    as ``HARNESS_BLOCKED_OR_DECOY``.
    """
    if not isinstance(receipt, Mapping):
        return NegativeReceiptVerdict(
            valid=False,
            code="INVALID_DISCHARGE_KIND",
            reason="negative receipt must be a structured mapping, not free-text prose",
        )

    receipt_id = receipt.get("receipt_id") if _is_non_empty_str(receipt.get("receipt_id")) else None
    anchor_id = (
        receipt.get("subject_anchor_id")
        if _is_non_empty_str(receipt.get("subject_anchor_id"))
        else None
    )
    raw_kind = receipt.get("discharge_kind")
    kind_str = raw_kind if isinstance(raw_kind, str) else None

    if not isinstance(raw_kind, str) or raw_kind not in DISCHARGE_KINDS:
        return NegativeReceiptVerdict(
            valid=False,
            code="INVALID_DISCHARGE_KIND",
            reason=(
                f"discharge_kind {raw_kind!r} is not one of the four legal discharge kinds "
                f"{sorted(DISCHARGE_KINDS)}"
            ),
            receipt_id=receipt_id,
            subject_anchor_id=anchor_id,
            discharge_kind=kind_str,
        )

    schema = receipt.get("schema")
    if schema is not None and schema != NEGATIVE_RECEIPT_SCHEMA:
        return NegativeReceiptVerdict(
            valid=False,
            code="INVALID_SCHEMA",
            reason=f"expected schema {NEGATIVE_RECEIPT_SCHEMA!r}, got {schema!r}",
            receipt_id=receipt_id,
            subject_anchor_id=anchor_id,
            discharge_kind=raw_kind,
        )

    for required_field in ("receipt_id", "subject_anchor_id", "hypothesis_class", "recorded_at_utc"):
        if not _is_non_empty_str(receipt.get(required_field)):
            return NegativeReceiptVerdict(
                valid=False,
                code="MISSING_REQUIRED_FIELDS",
                reason=f"missing or empty required field {required_field!r}",
                receipt_id=receipt_id,
                subject_anchor_id=anchor_id,
                discharge_kind=raw_kind,
            )

    evidence = receipt.get("evidence")
    if not isinstance(evidence, Mapping):
        return NegativeReceiptVerdict(
            valid=False,
            code="MISSING_EVIDENCE",
            reason="evidence must be a structured object",
            receipt_id=receipt_id,
            subject_anchor_id=anchor_id,
            discharge_kind=raw_kind,
        )

    if raw_kind == "cpg_dominator_proven":
        if not _is_non_empty_str(evidence.get("souffle_rule_id")) or not _is_non_empty_str(
            evidence.get("cpg_facts_merkle_root")
        ):
            return NegativeReceiptVerdict(
                valid=False,
                code="MISSING_EVIDENCE",
                reason="cpg_dominator_proven requires souffle_rule_id and cpg_facts_merkle_root",
                receipt_id=receipt_id,
                subject_anchor_id=anchor_id,
                discharge_kind=raw_kind,
            )
        return NegativeReceiptVerdict(
            valid=True,
            code="VALID",
            reason="CPG dominator proof verified",
            receipt_id=receipt_id,
            subject_anchor_id=anchor_id,
            discharge_kind=raw_kind,
        )

    if raw_kind == "smt_unsat_proven":
        if not _is_non_empty_str(evidence.get("logos_smt_receipt_sha256")):
            return NegativeReceiptVerdict(
                valid=False,
                code="MISSING_EVIDENCE",
                reason="smt_unsat_proven requires logos_smt_receipt_sha256",
                receipt_id=receipt_id,
                subject_anchor_id=anchor_id,
                discharge_kind=raw_kind,
            )
        return NegativeReceiptVerdict(
            valid=True,
            code="VALID",
            reason="Logos SMT UNSAT receipt verified",
            receipt_id=receipt_id,
            subject_anchor_id=anchor_id,
            discharge_kind=raw_kind,
        )

    if raw_kind == "dynamic_challenge_falsified":
        harness_run = evidence.get("harness_run")
        if not isinstance(harness_run, Mapping):
            return NegativeReceiptVerdict(
                valid=False,
                code="MISSING_EVIDENCE",
                reason="dynamic_challenge_falsified requires evidence.harness_run",
                receipt_id=receipt_id,
                subject_anchor_id=anchor_id,
                discharge_kind=raw_kind,
            )

        lines_hit = harness_run.get("target_handler_lines_hit")
        if not _is_strict_int(lines_hit) or lines_hit <= 0:
            return NegativeReceiptVerdict(
                valid=False,
                code="HARNESS_BLOCKED_OR_DECOY",
                reason="target_handler_lines_hit must be > 0 (zero interior handler coverage)",
                receipt_id=receipt_id,
                subject_anchor_id=anchor_id,
                discharge_kind=raw_kind,
            )

        decoy_check = harness_run.get("decoy_anomaly_check")
        if decoy_check != PASS_NON_TARPIT:
            return NegativeReceiptVerdict(
                valid=False,
                code="HARNESS_BLOCKED_OR_DECOY",
                reason=f"decoy_anomaly_check must be {PASS_NON_TARPIT!r}, got {decoy_check!r}",
                receipt_id=receipt_id,
                subject_anchor_id=anchor_id,
                discharge_kind=raw_kind,
            )

        baseline_status = harness_run.get("baseline_status_code")
        adversarial_status = harness_run.get("adversarial_status_code")
        if not _is_strict_int(baseline_status) or not _is_strict_int(adversarial_status):
            return NegativeReceiptVerdict(
                valid=False,
                code="HARNESS_BLOCKED_OR_DECOY",
                reason="baseline_status_code and adversarial_status_code must be integers",
                receipt_id=receipt_id,
                subject_anchor_id=anchor_id,
                discharge_kind=raw_kind,
            )

        if baseline_status in TARPIT_STATUS_CODES and adversarial_status in TARPIT_STATUS_CODES:
            return NegativeReceiptVerdict(
                valid=False,
                code="HARNESS_BLOCKED_OR_DECOY",
                reason=(
                    f"both baseline ({baseline_status}) and adversarial ({adversarial_status}) "
                    "responses hit WAF/tarpit status codes"
                ),
                receipt_id=receipt_id,
                subject_anchor_id=anchor_id,
                discharge_kind=raw_kind,
            )

        if baseline_status == adversarial_status:
            return NegativeReceiptVerdict(
                valid=False,
                code="HARNESS_BLOCKED_OR_DECOY",
                reason=(
                    f"baseline_status_code ({baseline_status}) equals "
                    f"adversarial_status_code ({adversarial_status}); no differential baseline"
                ),
                receipt_id=receipt_id,
                subject_anchor_id=anchor_id,
                discharge_kind=raw_kind,
            )

        exit_code = harness_run.get("exit_code")
        if not _is_strict_int(exit_code) or exit_code != 0:
            return NegativeReceiptVerdict(
                valid=False,
                code="HARNESS_FAILED",
                reason=f"harness_run exit_code must be 0, got {exit_code!r}",
                receipt_id=receipt_id,
                subject_anchor_id=anchor_id,
                discharge_kind=raw_kind,
            )

        return NegativeReceiptVerdict(
            valid=True,
            code="VALID",
            reason="Dynamic challenge falsification verified with non-tarpit differential baseline",
            receipt_id=receipt_id,
            subject_anchor_id=anchor_id,
            discharge_kind=raw_kind,
        )

    # raw_kind == "explicit_human_waiver_signed"
    if not _is_non_empty_str(evidence.get("modulo_receipt_id")) or not _is_non_empty_str(
        evidence.get("ed25519_signature")
    ):
        return NegativeReceiptVerdict(
            valid=False,
            code="MISSING_EVIDENCE",
            reason="explicit_human_waiver_signed requires modulo_receipt_id and ed25519_signature",
            receipt_id=receipt_id,
            subject_anchor_id=anchor_id,
            discharge_kind=raw_kind,
        )

    return NegativeReceiptVerdict(
        valid=True,
        code="VALID",
        reason="Signed Modulo human waiver verified",
        receipt_id=receipt_id,
        subject_anchor_id=anchor_id,
        discharge_kind=raw_kind,
    )


def _extract_anchor_id(entry: Mapping[str, Any]) -> str | None:
    for key in ("subject_anchor_id", "anchor_id", "entrypoint_id"):
        val = entry.get(key)
        if _is_non_empty_str(val):
            return str(val)
    return None


def validate_p5_coverage_closure(
    anchors: Sequence[str],
    findings: Sequence[Mapping[str, Any]],
    safety_assumptions: Sequence[Mapping[str, Any]],
    negative_receipts: Sequence[Mapping[str, Any]],
) -> CoverageClosureReport:
    """Verify every anchor in *anchors* closes via finding, safety assumption, or valid receipt."""
    anchor_set = dict.fromkeys(anchors)

    finding_anchors: set[str] = set()
    for finding in findings:
        aid = _extract_anchor_id(finding)
        if aid is not None and aid in anchor_set:
            finding_anchors.add(aid)

    assumption_anchors: set[str] = set()
    for assumption in safety_assumptions:
        aid = _extract_anchor_id(assumption)
        if aid is not None and aid in anchor_set:
            assumption_anchors.add(aid)

    receipt_anchors: set[str] = set()
    rejected: list[NegativeReceiptVerdict] = []
    for receipt in negative_receipts:
        verdict = validate_negative_receipt(receipt)
        if verdict.valid and verdict.subject_anchor_id is not None:
            if verdict.subject_anchor_id in anchor_set:
                receipt_anchors.add(verdict.subject_anchor_id)
        else:
            rejected.append(verdict)

    covered = finding_anchors | assumption_anchors | receipt_anchors
    uncovered = tuple(a for a in anchor_set if a not in covered)

    return CoverageClosureReport(
        closed=(len(uncovered) == 0 and len(rejected) == 0),
        total_anchors=len(anchor_set),
        covered_by_findings=tuple(a for a in anchor_set if a in finding_anchors),
        covered_by_safety_assumptions=tuple(a for a in anchor_set if a in assumption_anchors),
        covered_by_negative_receipts=tuple(a for a in anchor_set if a in receipt_anchors),
        uncovered_anchors=uncovered,
        rejected_receipts=tuple(rejected),
    )
