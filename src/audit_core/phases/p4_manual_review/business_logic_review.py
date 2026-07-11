"""Phase 4.15 — business-logic / spec-conformance review lane.

The bugs static tools never find are the ones where the code faithfully does
something *other than what the spec says*. This lane maps every documented
invariant (`invariants.json`) and every spec-vs-code drift signal
(`recon.json` `specDrift[]`) to the concrete review action that confirms the
code upholds it — surfacing, in particular, spec claims with no corresponding
enforcement.
"""

from __future__ import annotations

from audit_core.exploit_chaining import SEVERITY_RANK, severity_rank
from audit_core.models import BusinessLogicReview, SpecConformanceItem

PHASE = "business-logic-review"

# Severity ordering is owned by ``audit_core.exploit_chaining`` (the canonical
# ladder shared across phases). The valid-severity set is derived from it so a
# critical/informational finding can never silently miss the ladder, and "info"
# stays a tolerated alias of the canonical "informational".
_VALID_SEV = set(SEVERITY_RANK)


def _norm_sev(sev: str, default: str = "medium") -> str:
    s = (sev or "").strip().lower()
    if s not in _VALID_SEV:
        return default
    # Standardise the info-spelling at this write boundary: "info" is a tolerated
    # input alias but findings are emitted as the canonical "informational".
    return "informational" if s == "info" else s


def _invariant_items(invariants: dict) -> list[SpecConformanceItem]:
    items: list[SpecConformanceItem] = []
    for category in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in invariants.get(category) or []:
            if not isinstance(inv, dict):
                continue
            desc = str(inv.get("description", "")).strip()
            if not desc:
                continue
            related = [r for r in (inv.get("related") or []) if isinstance(r, str)]
            items.append(SpecConformanceItem(
                spec=desc,
                category=category,
                status="unknown",
                enforcedAt=related,
                reviewerPrompt=(
                    f"Confirm the {category} invariant \"{desc}\" is enforced"
                    + (f" at {', '.join(related)}" if related else
                       " somewhere in the code")
                ),
                severity="medium",
            ))
    return items


def _drift_items(spec_drift: list) -> list[SpecConformanceItem]:
    items: list[SpecConformanceItem] = []
    for d in spec_drift or []:
        if not isinstance(d, dict):
            continue
        claim = str(d.get("claim", "")).strip()
        if not claim:
            continue
        actual = str(d.get("actual", "")).strip()
        location = str(d.get("location", "")).strip()
        items.append(SpecConformanceItem(
            spec=claim,
            category="spec-drift",
            status="drift",
            enforcedAt=[location] if location else [],
            reviewerPrompt=(
                f"Docs claim \"{claim}\" but the code "
                f"{actual or 'appears to differ'}"
                + (f" ({location})" if location else "")
                + " — resolve the spec-vs-code gap"
            ),
            severity=_norm_sev(d.get("severity", ""), "high"),
        ))
    return items


def _threat_drift_items(spec_drift_findings: list) -> list[SpecConformanceItem]:
    """Adapt threat-model ``specDriftFindings[]`` to conformance items.

    ``SpecDriftFinding`` uses ``layer``/``expected``/``actual``/``severity``
    (vs. recon ``specDrift``'s ``claim``/``actual``/``location``). Doc 4.15 names
    ``threat-model.specDriftFindings[]`` as an input but the lane only read
    ``recon.specDrift``, silently ignoring it. (#1085)
    """
    items: list[SpecConformanceItem] = []
    for d in spec_drift_findings or []:
        if not isinstance(d, dict):
            continue
        expected = str(d.get("expected", "")).strip()
        if not expected:
            continue
        actual = str(d.get("actual", "")).strip()
        layer = str(d.get("layer", "")).strip()
        items.append(SpecConformanceItem(
            spec=expected,
            category="spec-drift",
            status="drift",
            enforcedAt=[layer] if layer else [],
            reviewerPrompt=(
                f"Docs claim \"{expected}\" but the code "
                f"{actual or 'appears to differ'}"
                + (f" ({layer} layer)" if layer else "")
                + " — resolve the spec-vs-code gap"
            ),
            severity=_norm_sev(d.get("severity", ""), "high"),
        ))
    return items


def run_business_logic_review(
    invariants: dict | None,
    *,
    recon: dict | None = None,
    threat_model: dict | None = None,
) -> dict:
    """Build the business-logic / spec-conformance review lane.

    Reads ``invariants.json`` (documented invariants — the state-machine
    invariants live under the ``lifecycle`` category), and spec-vs-code drift
    from both ``recon.json`` ``specDrift[]`` and ``threat-model.json``
    ``specDriftFindings[]``. Returns a ``BusinessLogicReview`` payload.
    """
    invariants = invariants or {}
    recon = recon or {}
    threat_model = threat_model or {}

    inv_items = _invariant_items(invariants)
    drift_items = (
        _drift_items(recon.get("specDrift") or [])
        + _threat_drift_items(threat_model.get("specDriftFindings") or [])
    )
    # Both sources can report the same drift — keep the first per spec text.
    seen: set[str] = set()
    deduped: list[SpecConformanceItem] = []
    for it in drift_items:
        key = it.spec.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(it)
    drift_items = deduped
    items = drift_items + inv_items  # drift (real gaps) first

    items.sort(key=lambda x: (
        -severity_rank(x.severity),
        0 if x.status == "drift" else 1,
        x.spec,
    ))
    for i, item in enumerate(items, start=1):
        item.id = f"BL{i:03d}"

    if items:
        notes = (
            f"{len(inv_items)} documented invariant(s) to confirm and "
            f"{len(drift_items)} spec-drift gap(s) to resolve"
        )
    else:
        notes = (
            "no invariants or spec-drift signals available; run "
            "spec-reconstruction / doc-recon --llm upstream to populate this lane"
        )

    result = BusinessLogicReview(
        items=items,
        invariantCount=len(inv_items),
        driftCount=len(drift_items),
        notes=notes,
    )
    return result.to_dict()
