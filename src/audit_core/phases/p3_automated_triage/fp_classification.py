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

from pathlib import Path

from audit_core import chains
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


# L2 keyword floor: the historically hardcoded tuple that must keep matching.
# starknet is not an EVM chain in the registry but must stay flagged; mantle
# is in the registry too but we keep it here to be explicit about the floor.
_LEGACY_L2_KEYWORDS = (
    "arbitrum", "optimism", "base", "zksync", "scroll",
    "linea", "polygon-zkevm", "starknet", "mantle",
)

# Effective L2 keyword set: the central chain registry's L2 names UNIONed with
# the legacy floor, so no chain that used to be flagged stops being flagged.
_L2_KEYWORDS: frozenset[str] = chains.l2_names() | frozenset(_LEGACY_L2_KEYWORDS)


# ── FP pattern rules ──────────────────────────────────────────────────────

# Each rule: (detector_pattern, context_pattern, reason_template)
# context_pattern is matched against the combined string of
# detector + description/reason + file path.
_STATIC_FP_RULES: list[tuple[str, str, str]] = [
    # Specific Slither reentrancy sub-variants must come BEFORE the generic
    # "reentrancy" rule so the more-specific match wins.
    ("reentrancy-benign", "", "Slither reentrancy-benign — state change after CALL with no exploitable desync"),
    ("reentrancy-events", "", "Slither reentrancy-events — event emission after external call; not exploitable"),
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

# Soroban / Rust equivalent — detector patterns from Clippy, cargo-audit, Semgrep
_SOROBAN_STATIC_FP_RULES: list[tuple[str, str, str]] = [
    ("needless_pass_by_value", "env", "Env passed by value — Soroban convention"),
    ("too_many_arguments", "", "Too many arguments — common in contract entry points"),
    ("missing_panics_doc", "", "Missing panics doc — informational"),
    ("module_name_repetitions", "", "Module name repetition — style only"),
    ("must_use_candidate", "", "Must-use candidate — informational"),
    ("unused-import", "", "Unused import — informational"),
    ("dead-code", "", "Dead code detection — informational"),
    ("dead_code", "", "Dead code detection — informational"),
    ("cast_possible_truncation", "wasm", "Integer truncation in wasm context — may be intentional"),
    ("clippy::redundant_closure", "", "Redundant closure — style only"),
    ("clippy::single_match", "", "Single match arm — style only"),
    ("clippy::match_bool", "", "Match on bool — style only"),
    ("unused_variables", "", "Unused variable — informational"),
    ("clippy::len_without_is_empty", "", "Missing is_empty — style only"),
    ("clippy::derive_partial_eq_without_eq", "", "Derive PartialEq without Eq — style only"),
]

_TEST_PATH_SEGMENTS = (
    "test/", "tests/", "test_", ".t.sol",
    "mock/", "mocks/", "Mock",
    "script/", "scripts/",
    "_test.rs",
)


# ── context extractors ────────────────────────────────────────────────────


def _has_transient_storage(fingerprint: dict) -> bool:
    """Check if the fingerprint indicates transient storage usage (tstore/tload)."""
    chain_checks = fingerprint.get("chainChecks", {})
    if chain_checks.get("transientStorage"):
        return True
    unusual = fingerprint.get("unusualPatterns", [])
    for pat in unusual:
        desc = pat.get("description", pat) if isinstance(pat, dict) else str(pat)
        if "tstore" in desc.lower() or "tload" in desc.lower() or "transient" in desc.lower():
            return True
    return False


def _has_loop_bounds(fingerprint: dict) -> bool:
    """Check if fingerprint notes bounded loops / known iteration limits."""
    lifecycle = fingerprint.get("lifecycle", [])
    for entry in lifecycle:
        if isinstance(entry, dict) and entry.get("bounded"):
            return True
    return False


def _is_l2_target(fingerprint: dict) -> bool:
    """Check if the target deploys on an L2 / rollup."""
    chain_checks = fingerprint.get("chainChecks", {})
    if chain_checks.get("sequencerDependency"):
        return True
    if chain_checks.get("push0Support") is False:
        return True  # explicit push0 incompatibility suggests L2 awareness
    fp_chains = fingerprint.get("chains", [])
    for ch in fp_chains:
        name = ch.get("name", ch) if isinstance(ch, dict) else str(ch)
        if any(kw in name.lower() for kw in _L2_KEYWORDS):
            return True
    return False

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

    framework = (fingerprint.get("framework") or "").lower()
    is_soroban = framework == "soroban"

    return {
        "authModel": auth_model,
        "upgradeModel": upgrade_model,
        "compositionModel": composition_model,
        "has_access_control": bool(auth_model),
        "is_upgradeable": upgrade_model not in ("", "none", "immutable"),
        "actor_names": actor_names,
        "uses_transient_storage": _has_transient_storage(fingerprint),
        "has_loop_bounds": _has_loop_bounds(fingerprint),
        "is_l2": _is_l2_target(fingerprint),
        "is_soroban": is_soroban,
    }


# ── classification functions ──────────────────────────────────────────────

def classify_static_fp(
    detector: str,
    file: str,
    reason: str,
    *,
    is_soroban: bool = False,
) -> str | None:
    """Match against static FP rules.  Returns dismissal reason or None."""
    det_lower = detector.lower()
    # Match detector + description only — NOT the file path. Including `file`
    # dismissed a High reentrancy in src/PriceView.sol via the ("reentrancy",
    # "view") rule (the path contains "view"). (#1017)
    combined = f"{detector} {reason}".lower()

    rules = _SOROBAN_STATIC_FP_RULES if is_soroban else _STATIC_FP_RULES
    for det_pattern, ctx_pattern, fp_reason in rules:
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
    # Match detector + description only — NOT the file path. A file/name hit
    # (an actor named "vault" on Vault.sol, or "Ownable" in a path) is not
    # proof that the flagged function is guarded. (#1016)
    combined = f"{detector} {reason}".lower()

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
    if context.get("upgradeModel") and not context.get("is_upgradeable"):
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
    if context.get("upgradeModel") and not context.get("is_upgradeable"):
        if "initializ" in det_lower:
            return "Initializer finding in non-upgradeable contract — constructor suffices"

    # ── transient-storage reentrancy guard ─────────────────────────────
    if context.get("uses_transient_storage"):
        if "reentrancy" in det_lower:
            if "tstore" in combined or "tload" in combined or "transient" in combined:
                return (
                    "Reentrancy finding on function using transient-storage "
                    "reentrancy guard (EIP-1153) — guard clears automatically"
                )

    # ── L2 sequencer-specific false positives ─────────────────────────
    if context.get("is_l2"):
        if "block.timestamp" in det_lower or "timestamp" in det_lower:
            if "sequencer" in combined or "l2" in combined:
                return (
                    "Timestamp finding on L2 target — sequencer controls "
                    "block.timestamp, documented as accepted assumption"
                )

    # ── bounded-loop DoS dismissal ────────────────────────────────────
    if context.get("has_loop_bounds"):
        if "unbounded" in det_lower or "dos" in det_lower:
            if "loop" in combined or "iteration" in combined:
                return (
                    "Unbounded-loop / DoS finding in contract with "
                    "documented loop bounds — verify bound is enforced"
                )

    # ── Soroban-specific context rules ────────────────────────────────
    if context.get("is_soroban"):
        # require_auth-guarded access-control findings
        if context.get("has_access_control"):
            if _is_access_control_detector(det_lower):
                if "require_auth" in combined:
                    return (
                        "Access control finding on require_auth-guarded function "
                        "— Soroban auth model active"
                    )

        # Checked arithmetic is the Rust default — overflow panics at runtime
        if "overflow" in det_lower or "underflow" in det_lower:
            if "checked" in combined or "saturating" in combined:
                return (
                    "Arithmetic overflow/underflow finding — Rust uses "
                    "checked arithmetic by default (panics on overflow)"
                )

        # Panic findings in functions with explicit require/assert guards
        if "panic" in det_lower or "unwrap" in det_lower:
            if "require" in combined or "assert" in combined or "expect" in combined:
                return (
                    "Panic/unwrap finding in function with explicit guard — "
                    "controlled abort path"
                )

    return None


# ── trace / flow spec FP classification ────────────────────────────────────

def classify_flow_spec_fp(
    detector: str,
    file: str,
    reason: str,
    trace_specs: list[dict],
    flow_specs: list[dict],
) -> str | None:
    """Dismiss findings that match a documented trace/flow spec.

    If a finding mentions a function or behaviour that is explicitly
    described in a ``traceSpec`` or ``flowSpec`` from the threat model,
    the finding is on a *documented, expected* code path and likely a
    false positive.

    Returns a dismissal reason or None.
    """
    det_lower = detector.lower()
    combined = f"{detector} {reason} {file}".lower()

    # ── trace specs: external calls / risks already documented ────────
    for ts in trace_specs:
        raw_external_calls = ts.get("externalCalls", [])
        raw_risks = ts.get("risks", [])

        # Match: finding is about an external call that TraceSpec documents
        if "unchecked" in det_lower or "external" in det_lower or "low-level" in det_lower:
            for ext_raw in raw_external_calls:
                if ext_raw and ext_raw.lower() in combined:
                    return (
                        f"External call finding on documented trace spec "
                        f"'{ts.get('flow', '')}' — call to {ext_raw} is expected"
                    )

        # Match: finding risk already acknowledged in TraceSpec.risks
        for risk_raw in raw_risks:
            if risk_raw and risk_raw.lower() in combined:
                return (
                    f"Finding risk already documented in trace spec "
                    f"'{ts.get('flow', '')}' — acknowledged risk: {risk_raw}"
                )

    # ── flow specs: documented edge cases & preconditions ─────────────
    for fs in flow_specs:
        edge_cases = [e.lower() for e in fs.get("edgeCases", [])]
        preconditions = [p.lower() for p in fs.get("preconditions", [])]

        # Match: finding matches a documented edge case
        for edge in edge_cases:
            if not edge:
                continue
            edge_tokens = [t for t in edge.split() if len(t) > 4]
            hits = sum(1 for t in edge_tokens if t in combined)
            if hits >= 2:
                return (
                    f"Finding matches documented edge case in flow spec "
                    f"'{fs.get('flow', '')}' — {edge[:80]}"
                )

        # Match: finding about a precondition that's documented
        for pre in preconditions:
            if not pre:
                continue
            pre_tokens = [t for t in pre.split() if len(t) > 4]
            hits = sum(1 for t in pre_tokens if t in combined)
            if hits >= 2:
                return (
                    f"Finding matches documented precondition in flow spec "
                    f"'{fs.get('flow', '')}' — {pre[:80]}"
                )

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
    threat_model: dict | None = None,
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

    # ── extract trace/flow specs from threat model ──────────────────────
    tm = threat_model or {}
    trace_specs = tm.get("traceSpecs", [])
    flow_specs = tm.get("flowSpecs", [])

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
        fp_reason = classify_static_fp(
            s.detector, s.file, s.reason,
            is_soroban=context.get("is_soroban", False),
        )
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

        # 4. Trace/flow spec FP rules
        flow_reason = classify_flow_spec_fp(
            s.detector, s.file, s.reason, trace_specs, flow_specs,
        )
        if flow_reason:
            new_dismissed.append(DismissedItem(
                detector=s.detector, file=s.file, line=s.line,
                dismissalReason=flow_reason,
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
