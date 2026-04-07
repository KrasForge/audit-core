"""
Phase 3.2.3 — False Positive Classification

Context-aware pass over an existing ``triage.json`` that re-evaluates
suspicious items and remaining findings against contextual data from
``fingerprint.json`` (compositionModel, upgradeModel) and
``actors.json`` (authModel, actors).

Moves items that match documented FP patterns to ``dismissed[]``
with a reason.  Every dismissal must have a documented reason.

→ enriches ``triage.json``
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from audit_core.models import (
    ConfirmedLead,
    DismissedItem,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.runner import log, save_raw

PHASE = "3.2.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── FP pattern rules ──────────────────────────────────────────────────────

# Each rule: (detector_pattern, context_pattern, reason_template)
# context_pattern is matched against the combined string of
# detector + description/reason + file path.
_STATIC_FP_RULES: list[tuple[str, str, str]] = [
    ("reentrancy", "view", "Reentrancy on view function — no state mutation"),
    ("reentrancy", "nonreentrant", "Reentrancy with nonReentrant guard"),
    ("uninitialized", "default", "Uninitialized variable with default-is-correct"),
    ("unused-return", "", "Unused return value on known-safe call"),
    ("strict-equality", "enum", "Strict equality on enum comparison — exact by design"),
    ("missing-zero-check", "constructor", "Missing zero-address check in constructor — deployer controls input"),
    ("constable-states", "", "State variable could be constant — informational"),
    ("naming-convention", "", "Naming convention violation — style only"),
    ("solc-version", "", "Compiler version pragma — informational"),
    ("dead-code", "", "Dead code detection — informational"),
    ("pragma", "", "Pragma-related finding — informational"),
    ("assembly", "", "Inline assembly usage — flagged but may be intentional"),
    ("similar-names", "", "Similar variable names — style only"),
    ("too-many-digits", "", "Too many digits in literal — style only"),
    ("external-function", "", "External function suggestion — optimization only"),
    ("boolean-equal", "", "Boolean equality comparison — style only"),
]

_TEST_PATH_SEGMENTS = (
    "test/", "tests/", "test_", ".t.sol",
    "mock/", "mocks/", "Mock",
    "script/", "scripts/",
)


# ── context extractors ────────────────────────────────────────────────────

def extract_context(
    fingerprint: dict,
    actors: dict,
) -> dict:
    """Extract relevant context for FP classification.

    Returns a dict with keys used by the classification rules:
    - ``authModel``: e.g. "ownable", "accessControl", "roles"
    - ``upgradeModel``: e.g. "transparent", "uups", "none"
    - ``compositionModel``: e.g. "monolithic", "diamond", "proxy"
    - ``has_access_control``: bool — whether any auth model is defined
    - ``is_upgradeable``: bool
    - ``actor_names``: set of lowercased actor names/roles
    """
    auth_model = actors.get("authModel", "").lower().strip()
    upgrade_model = fingerprint.get("upgradeModel", "").lower().strip()
    composition_model = fingerprint.get("compositionModel", "").lower().strip()

    actor_names: set[str] = set()
    for a in actors.get("actors", []):
        name = a.get("name", "")
        if name:
            actor_names.add(name.lower())

    return {
        "authModel": auth_model,
        "upgradeModel": upgrade_model,
        "compositionModel": composition_model,
        "has_access_control": bool(auth_model),
        "is_upgradeable": upgrade_model not in ("", "none", "immutable"),
        "actor_names": actor_names,
    }


# ── classification functions ──────────────────────────────────────────────

def classify_static_fp(
    detector: str,
    file: str,
    reason: str,
) -> str | None:
    """Match against static FP rules.  Returns dismissal reason or None."""
    det_lower = detector.lower()
    combined = f"{detector} {reason} {file}".lower()

    for det_pattern, ctx_pattern, fp_reason in _STATIC_FP_RULES:
        if det_pattern and det_pattern not in det_lower:
            continue
        if ctx_pattern and ctx_pattern not in combined:
            continue
        return fp_reason
    return None


def classify_context_fp(
    detector: str,
    file: str,
    reason: str,
    context: dict,
) -> str | None:
    """Context-aware FP classification using fingerprint/actors data.

    Returns dismissal reason or None.
    """
    det_lower = detector.lower()
    combined = f"{detector} {reason} {file}".lower()

    # ── access-control findings in a project without access control ────
    # If there's no auth model defined, access-control detectors
    # may be relevant (missing controls!) so we DON'T dismiss.
    # But if access control IS defined, certain "missing auth" findings
    # on admin/owner functions are likely FPs because they're guarded.
    if context.get("has_access_control"):
        auth = context["authModel"]
        if _is_access_control_detector(det_lower):
            # Check if the finding is about a function that's likely guarded
            for actor in context.get("actor_names", set()):
                if actor in combined:
                    return (
                        f"Access control finding on {actor}-guarded function "
                        f"— auth model is '{auth}'"
                    )
            # OnlyOwner pattern
            if "onlyowner" in combined or "ownable" in combined:
                return f"Access control finding with Ownable guard — auth model is '{auth}'"

    # ── upgrade-related findings in non-upgradeable contracts ──────────
    if not context.get("is_upgradeable"):
        if _is_upgrade_detector(det_lower):
            return "Upgrade-related finding in non-upgradeable contract"

    # ── low-level call in diamond/proxy composition ────────────────────
    comp = context.get("compositionModel", "")
    if comp in ("diamond", "proxy", "minimal-proxy"):
        if "low-level-call" in det_lower or "delegatecall" in det_lower:
            if "trusted" in combined or "internal" in combined:
                return (
                    f"Low-level call in {comp} architecture — "
                    f"likely trusted internal dispatch"
                )

    # ── initializer findings in non-upgradeable contracts ─────────────
    if not context.get("is_upgradeable"):
        if "initializ" in det_lower:
            return "Initializer finding in non-upgradeable contract — constructor suffices"

    return None


def _is_access_control_detector(detector: str) -> bool:
    """Check if a detector is related to access control."""
    keywords = (
        "missing-auth", "unprotected", "access-control",
        "centralization", "admin", "privilege",
        "suicidal", "self-destruct", "authorization",
    )
    return any(kw in detector for kw in keywords)


def _is_upgrade_detector(detector: str) -> bool:
    """Check if a detector is related to upgradeability."""
    keywords = (
        "upgrade", "initializ", "uninitialized-state",
        "delegatecall-in-loop", "proxy",
    )
    return any(kw in detector for kw in keywords)


def is_test_file(file_path: str) -> bool:
    """Check if a file path looks like a test/mock file."""
    return any(seg in file_path for seg in _TEST_PATH_SEGMENTS)


# ── orchestrator ───────────────────────────────────────────────────────────

def run_fp_classification(
    triage: dict,
    fingerprint: dict,
    actors: dict,
    *,
    output_dir: Path | None = None,
) -> Triage:
    """Phase 3.2.3 — false positive classification.

    Re-evaluates suspicious items from the triage against contextual
    data (auth model, upgrade model, composition model) and known
    FP patterns. Moves matching items to ``dismissed[]``.

    Returns an enriched :class:`Triage`.
    """
    _log("starting false positive classification")

    context = extract_context(fingerprint, actors)
    _log(
        f"context: authModel={context['authModel']!r}, "
        f"upgradeModel={context['upgradeModel']!r}, "
        f"compositionModel={context['compositionModel']!r}"
    )

    # ── load existing triage ────────────────────────────────────────────
    confirmed_in = [
        ConfirmedLead(**c) for c in triage.get("confirmedLeads", [])
    ]
    suspicious_in = [
        SuspiciousItem(**s) for s in triage.get("suspicious", [])
    ]
    dismissed_in = [
        DismissedItem(**d) for d in triage.get("dismissed", [])
    ]
    extra_in = [
        ExtraReviewTarget(**e) for e in triage.get("extraReviewTargets", [])
    ]
    notes_in = triage.get("notes", "")

    _log(f"input: {len(confirmed_in)} confirmed, {len(suspicious_in)} suspicious, {len(dismissed_in)} dismissed")

    # ── classify suspicious items ───────────────────────────────────────
    remaining_suspicious: list[SuspiciousItem] = []
    new_dismissed: list[DismissedItem] = []
    dismissed_count = 0

    for s in suspicious_in:
        # 1. Test file check
        if is_test_file(s.file):
            new_dismissed.append(DismissedItem(
                detector=s.detector, file=s.file, line=s.line,
                dismissalReason="Finding in test/mock file",
            ))
            dismissed_count += 1
            continue

        # 2. Static FP rules
        fp_reason = classify_static_fp(s.detector, s.file, s.reason)
        if fp_reason:
            new_dismissed.append(DismissedItem(
                detector=s.detector, file=s.file, line=s.line,
                dismissalReason=fp_reason,
            ))
            dismissed_count += 1
            continue

        # 3. Context-aware FP rules
        ctx_reason = classify_context_fp(s.detector, s.file, s.reason, context)
        if ctx_reason:
            new_dismissed.append(DismissedItem(
                detector=s.detector, file=s.file, line=s.line,
                dismissalReason=ctx_reason,
            ))
            dismissed_count += 1
            continue

        remaining_suspicious.append(s)

    # ── also check confirmed leads (rare but possible) ──────────────────
    remaining_confirmed: list[ConfirmedLead] = []
    demoted_count = 0

    for c in confirmed_in:
        ctx_reason = classify_context_fp(c.detector, c.file, c.reason, context)
        if ctx_reason:
            # Only demote if the sole reason was something that's now a FP
            # If it has a risk cluster match, keep it confirmed
            if c.matchesRiskCluster:
                remaining_confirmed.append(c)
            else:
                new_dismissed.append(DismissedItem(
                    detector=c.detector, file=c.file, line=c.line,
                    dismissalReason=ctx_reason,
                ))
                demoted_count += 1
        else:
            remaining_confirmed.append(c)

    _log(
        f"dismissed {dismissed_count} suspicious, "
        f"demoted {demoted_count} confirmed → dismissed"
    )

    # ── merge dismissed lists ───────────────────────────────────────────
    all_dismissed = dismissed_in + new_dismissed

    # ── notes ───────────────────────────────────────────────────────────
    notes = notes_in
    total_new = dismissed_count + demoted_count
    if total_new:
        addendum = f"Phase 3.2.3 dismissed {total_new} findings as false positives."
        notes = f"{notes}; {addendum}" if notes else addendum

    result = Triage(
        confirmedLeads=remaining_confirmed,
        suspicious=remaining_suspicious,
        dismissed=all_dismissed,
        extraReviewTargets=extra_in,
        notes=notes,
    )

    _log(
        f"result: {len(remaining_confirmed)} confirmed, "
        f"{len(remaining_suspicious)} suspicious, "
        f"{len(all_dismissed)} dismissed"
    )

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = _build_summary(
        remaining_confirmed, remaining_suspicious,
        all_dismissed, new_dismissed, demoted_count, context,
    )
    save_raw(output_dir, "phase-3.2.3-summary", "\n".join(summary_lines))

    return result


def _build_summary(
    confirmed: list[ConfirmedLead],
    suspicious: list[SuspiciousItem],
    all_dismissed: list[DismissedItem],
    new_dismissed: list[DismissedItem],
    demoted_count: int,
    context: dict,
) -> list[str]:
    lines = [
        "=== Phase 3.2.3 — False Positive Classification ===",
        "",
        f"Context: authModel={context['authModel']!r}, "
        f"upgradeModel={context['upgradeModel']!r}, "
        f"compositionModel={context['compositionModel']!r}",
        "",
        f"Confirmed leads remaining: {len(confirmed)}",
        f"Suspicious remaining: {len(suspicious)}",
        f"Total dismissed: {len(all_dismissed)} (new: {len(new_dismissed)}, demoted: {demoted_count})",
        "",
        "--- Newly Dismissed ---",
    ]
    for d in new_dismissed:
        lines.append(f"  [{d.detector}] {d.file}:{d.line} — {d.dismissalReason}")
    lines.append("")
    lines.append("--- Remaining Suspicious ---")
    for s in suspicious:
        lines.append(f"  [{s.detector}] {s.file}:{s.line} — {s.reason}")
    lines.append("")
    return lines
