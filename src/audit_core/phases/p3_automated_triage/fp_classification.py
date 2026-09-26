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

import json
import re
from pathlib import Path

from audit_core import chains
from audit_core.models import (
    ConfirmedLead,
    DismissedItem,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.phase_inputs import phase_output_dir
from audit_core.phases.p3_automated_triage.triage_output import (
    _as_list,
    _coerce_fields,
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
    ("reentrancy-benign", "", "Slither reentrancy-benign: state change after CALL with no exploitable desync"),
    ("reentrancy-events", "", "Slither reentrancy-events: event emission after external call, not exploitable"),
    ("reentrancy", "view", "Reentrancy on view function: no state mutation"),
    ("reentrancy", "nonreentrant", "Reentrancy with nonReentrant guard"),
    ("uninitialized", "default", "Uninitialized variable with default-is-correct"),
    ("unused-return", "", "Unused return value on known-safe call"),
    ("strict-equality", "enum", "Strict equality on enum comparison: exact by design"),
    ("missing-zero-check", "constructor", "Missing zero-address check in constructor: deployer controls input"),
    ("constable-states", "", "State variable could be constant: informational"),
    ("naming-convention", "", "Naming convention violation: style only"),
    ("solc-version", "", "Compiler version pragma: informational"),
    ("dead-code", "", "Dead code detection: informational"),
    ("pragma", "", "Pragma-related finding: informational"),
    ("assembly", "", "Inline assembly usage: flagged but may be intentional"),
    ("similar-names", "", "Similar variable names: style only"),
    ("too-many-digits", "", "Too many digits in literal: style only"),
    ("external-function", "", "External function suggestion: optimization only"),
    ("boolean-equal", "", "Boolean equality comparison: style only"),
]

# Soroban / Rust equivalent — detector patterns from Clippy, cargo-audit, Semgrep
_SOROBAN_STATIC_FP_RULES: list[tuple[str, str, str]] = [
    ("needless_pass_by_value", "env", "Env passed by value: Soroban convention"),
    ("too_many_arguments", "", "Too many arguments: common in contract entry points"),
    ("missing_panics_doc", "", "Missing panics doc: informational"),
    ("module_name_repetitions", "", "Module name repetition: style only"),
    ("must_use_candidate", "", "Must-use candidate: informational"),
    ("unused-import", "", "Unused import: informational"),
    ("dead-code", "", "Dead code detection: informational"),
    ("dead_code", "", "Dead code detection: informational"),
    ("cast_possible_truncation", "wasm", "Integer truncation in wasm context: may be intentional"),
    ("clippy::redundant_closure", "", "Redundant closure: style only"),
    ("clippy::single_match", "", "Single match arm: style only"),
    ("clippy::match_bool", "", "Match on bool: style only"),
    ("unused_variables", "", "Unused variable: informational"),
    ("clippy::len_without_is_empty", "", "Missing is_empty: style only"),
    ("clippy::derive_partial_eq_without_eq", "", "Derive PartialEq without Eq: style only"),
]

_TEST_PATH_SEGMENTS = (
    "test/", "tests/", "test_", ".t.sol",
    "mock/", "mocks/", "Mock",
    "script/", "scripts/",
    "_test.rs",
)

# Minimum number of >4-char token overlaps required before a finding is dismissed
# as "matching a documented edge case / precondition". The old threshold of 2 —
# combined with the file path being in the match text — dismissed a real
# arithmetic-overflow in SharedVault.sol because "overflow"+"vault" overlapped a
# spec sentence. Match only detector+reason and require a stronger overlap. (#1850)
_FLOW_SPEC_MIN_OVERLAP = 3

# Detector-name markers that assert a guard is ABSENT. A finding from such a
# detector must never be dismissed as "guarded" — that inverts its meaning. (#1850)
_MISSING_GUARD_MARKERS = (
    "unprotected", "unguarded", "missing-auth", "missing_auth",
    "missing-access", "no-auth", "without-auth", "no-access-control",
    "unauthenticated", "unrestricted",
)

# Explicit access-control modifier / guard tokens — positive evidence that a
# function really IS guarded. An actor name alone is not, because the detector
# often names the unprotected function (e.g. "admin-setter-unprotected"). (#1850)
_GUARD_MODIFIER_TOKENS = (
    "onlyowner", "onlyadmin", "onlygov", "onlygovernance", "onlyrole",
    "onlyoperator", "onlymanager", "onlyminter", "onlyauthorized",
    "onlyguardian", "onlyself", "onlywhitelisted", "onlytrusted",
    "hasrole", "checkrole", "_checkrole", "requiresauth", "require_auth",
    "modifier only", "access-control modifier", "restricted to",
)

# unused-return fires on both real bugs (an unchecked ERC-20 transfer/approve
# whose boolean return is dropped) and genuine non-issues (a bool ignored on a
# trusted / SafeERC20 callee, or an informational finding). Only dismiss on a
# positive safe/informational signal — a blanket dismissal silences a real
# unchecked ``token.transfer()``. (#1850)
_UNUSED_RETURN_SAFE_SIGNALS = (
    "informational", "low severity", "low-severity", "known-safe",
    "known safe", "safeerc20", "safe erc20", "safe transfer", "safetransfer",
    "reverts on failure", "trusted internal", "view call", "pure call",
)
_UNUSED_RETURN_VALUE_MOVE = (
    "transfer", "transferfrom", "approve", ".send(", " send(",
)

# 3.2.1 keeps High/Medium findings suspicious on purpose and dismisses the
# informational/optimization ones itself. ``SuspiciousItem`` carries no severity
# field, so the band 3.2.1 decided survives only inside the ``reason`` string it
# wrote ("high/medium finding" / "low severity, no clear FP match"). Recover it
# here so 3.2.3 cannot re-dismiss a Medium through a blanket (empty-context)
# style rule: "jumpdest-dead-code" matched the "dead-code" rule and
# "outdated-pragma" matched the "pragma" rule, silently burying two Medium
# findings 3.2.1 had deliberately preserved. The complete fix is a real
# ``severity`` field on ``SuspiciousItem`` — see SHARED-EDITS; ``_severity_band``
# already prefers it when it exists. (#2594)
_HIGH_MED_REASON_MARKERS = ("high/medium finding", "high/medium")
_LOW_REASON_MARKERS = ("low severity",)
_HIGH_MED_SEVERITIES = ("critical", "high", "medium", "med")
_INFORMATIONAL_SEVERITIES = ("informational", "info", "optimization", "gas")


# ── context extractors ────────────────────────────────────────────────────


def _read_sibling(output_dir: Path | None, phase_dir: str, filename: str) -> dict | None:
    """Best-effort read of an upstream artefact from the audit-output tree.

    ``environment`` and ``scope`` have been declared parameters since #2731 /
    #2718, but no entrypoint passes them — so in a real pipeline run
    ``chainChecks`` and ``framework`` were still resolved from fingerprint.json
    alone, which carries neither, and every chain/framework probe kept returning
    its default. Resolve them from the tree this phase is already writing into so
    the signals are live no matter who calls; an explicitly passed artefact still
    wins. Declaring them in ``phase_inputs`` and wiring both entrypoints is the
    canonical fix — see SHARED-EDITS. A missing, unreadable or non-dict artefact
    degrades to "no signal", never a raise. (#3223)
    """
    if output_dir is None:
        return None
    path = phase_output_dir(output_dir, phase_dir) / filename
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _chain_checks(fingerprint: dict, environment: dict | None = None) -> dict:
    """The 1.1.3 L2/chain checklist, from whichever artefact carries it.

    ``chainChecks`` is a field of ``environment.json`` (the ``Environment``
    model, populated by 1.1.3), *not* of ``fingerprint.json`` — reading it off
    the fingerprint alone always came back empty, so every chain-derived signal
    below was dead. Read the environment first and fall back to the fingerprint
    for hand-authored/older artifacts, the same precedence
    ``trust_boundaries._boundaries_from_chain_checks`` and
    ``environment_audit._assumptions_from_chain_checks`` already use. (#2731)
    """
    cc = (environment or {}).get("chainChecks") or fingerprint.get("chainChecks") or {}
    return cc if isinstance(cc, dict) else {}


def _has_transient_storage(fingerprint: dict) -> bool:
    """Check if the fingerprint indicates transient storage usage (tstore/tload).

    The old ``chainChecks["transientStorage"]`` probe is gone: ``ChainChecks``
    declares no such field on any artefact, so it could never be true and only
    made the signal look better sourced than it was. ``unusualPatterns`` is the
    real (and only) transient-storage signal — the same one p2
    ``environment_audit`` reads. (#2731)
    """
    unusual = fingerprint.get("unusualPatterns") or []
    for pat in unusual:
        # A dict entry without a "description" key (or with a null one) must not
        # crash: default to "" and coerce, never fall back to the dict itself. (#1850)
        desc = str(pat.get("description") or "") if isinstance(pat, dict) else str(pat)
        if "tstore" in desc.lower() or "tload" in desc.lower() or "transient" in desc.lower():
            return True
    return False


def _is_l2_target(fingerprint: dict, environment: dict | None = None) -> bool:
    """Check if the target deploys on an L2 / rollup."""
    cc = _chain_checks(fingerprint, environment)
    # Real ``ChainChecks`` field names. The old probes read "sequencerDependency"
    # and "push0Support is False"; neither key is declared on any model, so both
    # were permanently dead on top of being read off the wrong artefact. (#2731)
    if cc.get("sequencerAware"):
        return True
    if cc.get("push0Risk"):
        return True  # PUSH0 emitted for a chain that lacks it — L2/altchain target
    # ``environment.chainChecks.targetChains`` is the populated chain list; the
    # fingerprint's own ``chains`` stays as a fallback. ``.get(k, [])`` only
    # defaults on an ABSENT key, so coerce an explicit null with ``or []``.
    fp_chains = list(cc.get("targetChains") or [])
    fp_chains += list(fingerprint.get("chains") or [])
    for ch in fp_chains:
        # ``.get("name", ch)`` returned the dict itself when "name" was absent and
        # None when it was explicitly null — both crash ``.lower()``, defeating the
        # very branch added to tolerate dict entries. Coerce with ``or ""``, the
        # idiom ``_has_transient_storage`` already uses. (#2727)
        name = str(ch.get("name") or "") if isinstance(ch, dict) else str(ch)
        if any(kw in name.lower() for kw in _L2_KEYWORDS):
            return True
    return False


def _resolve_is_soroban(
    fingerprint: dict,
    environment: dict | None = None,
    scope: dict | None = None,
) -> bool:
    """Whether the target is a Soroban/Rust repo.

    ``framework`` is produced by P1 ``detect_framework``, written to
    ``environment.json`` and mirrored onto ``scope.target``; the fingerprint only
    carries a copy once 1.2 ``surface_scan`` has run. Resolving it from the
    fingerprint alone left ``is_soroban`` False on any run where p1's surface
    scan is missing or predates that copy, so the 15 Soroban static rules and the
    4 Soroban context rules silently ran the EVM logic on a Rust repo. Use the
    same environment → fingerprint → scope.target precedence as the p4/p5
    resolvers. (#2718)
    """
    framework = (
        (environment or {}).get("framework")
        or fingerprint.get("framework")
        or ((scope or {}).get("target") or {}).get("framework")
        or ""
    ).lower()
    return "soroban" in framework


def extract_context(
    fingerprint: dict,
    actors: dict,
    *,
    environment: dict | None = None,
    scope: dict | None = None,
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
    # A present-but-null value (``{"authModel": null}``) returns None from
    # ``.get(key, "")`` — the default only applies when the key is ABSENT — so
    # guard with ``or ""`` before ``.lower()`` (as line ~167 already does). (#1850)
    auth_model = (actors.get("authModel") or "").lower().strip()
    upgrade_model = (fingerprint.get("upgradeModel") or "").lower().strip()
    composition_model = (fingerprint.get("compositionModel") or "").lower().strip()

    actor_names: set[str] = set()
    for a in actors.get("actors", []):
        name = a.get("name", "")
        if name:
            actor_names.add(name.lower())

    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    # ``has_loop_bounds`` is gone with the bounded-loop dismissal rule it fed:
    # it read ``lifecycle[].bounded`` off fingerprint.json, but ``lifecycle`` is
    # an ``AttackSurface`` field and ``LifecycleState`` declares no ``bounded``
    # key, so the signal was doubly dead and no artefact can establish it. A
    # dismissal of an unbounded-loop/DoS finding needs real evidence, so it is
    # withheld rather than guessed. (#2722)
    return {
        "authModel": auth_model,
        "upgradeModel": upgrade_model,
        "compositionModel": composition_model,
        "has_access_control": bool(auth_model),
        "is_upgradeable": upgrade_model not in ("", "none", "immutable"),
        "actor_names": actor_names,
        "uses_transient_storage": _has_transient_storage(fingerprint),
        "is_l2": _is_l2_target(fingerprint, environment),
        "is_soroban": is_soroban,
    }


# ── classification functions ──────────────────────────────────────────────

def classify_static_fp(
    detector: str,
    file: str,
    reason: str,
    *,
    is_soroban: bool = False,
    allow_blanket_rules: bool = True,
) -> str | None:
    """Match against static FP rules.  Returns dismissal reason or None.

    ``allow_blanket_rules=False`` disables the rules with no context pattern —
    the "this detector is always style/informational noise" rows — for a finding
    whose severity is known to be High/Medium. (#2594)
    """
    det_lower = detector.lower()
    # Match detector + description only — NOT the file path. Including `file`
    # dismissed a High reentrancy in src/PriceView.sol via the ("reentrancy",
    # "view") rule (the path contains "view"). (#1017)
    combined = f"{detector} {reason}".lower()

    rules = _SOROBAN_STATIC_FP_RULES if is_soroban else _STATIC_FP_RULES
    for det_pattern, ctx_pattern, fp_reason in rules:
        if det_pattern and det_pattern not in det_lower:
            continue
        # A rule with no context pattern is a blanket "this detector is always
        # style/informational noise" dismissal, and it matches on a SUBSTRING of
        # the detector name — so "dead-code" swallows "jumpdest-dead-code" and
        # "pragma" swallows "outdated-pragma". 3.2.1 gates exactly these rows on
        # informational/optimization severity (``_is_informational``); re-applying
        # them here ungated dismissed Medium findings 3.2.1 had deliberately kept
        # suspicious. (#2594)
        if not ctx_pattern and not allow_blanket_rules:
            continue
        # unused-return has an empty context pattern, so it would blanket-dismiss
        # EVERY unused-return item — including a real unchecked token.transfer().
        # Only treat it as a documented FP on a known-safe / informational
        # callee. (#1850)
        if det_pattern == "unused-return" and not _unused_return_is_safe(combined):
            continue
        # Match the context token on WORD BOUNDARIES, not as a raw substring: a
        # rule keyed on "view" must not fire because the reasoning text contains
        # "review"/"overview"/"preview", which would silently dismiss a real
        # reentrancy-eth finding. (re-review of #1846)
        if ctx_pattern and not re.search(
                rf"\b{re.escape(ctx_pattern)}\b", combined):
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
        # A detector that reports the ABSENCE of a guard (unprotected /
        # missing-* / unguarded) asserts the function is NOT guarded; an actor
        # name or path token is not evidence to the contrary. Dismissing such a
        # finding as "guarded" inverts its meaning, so skip these entirely — e.g.
        # ``unprotected-admin-function`` with an actor named ``admin`` must NOT
        # be dismissed as "admin-guarded". (#1850)
        if _is_access_control_detector(det_lower) and not _reports_missing_guard(det_lower):
            # OnlyOwner / Ownable is explicit positive guard evidence — but only
            # when it is not NEGATED: reasoning that says the function is
            # "missing onlyOwner" / "unprotected" is describing the bug, not a
            # guard, and must not be read as guard evidence. (re-review of #1850)
            if (("onlyowner" in combined or "ownable" in combined)
                    and not any(neg in combined for neg in (
                        "no onlyowner", "missing onlyowner", "without onlyowner",
                        "not restricted", "unprotected", "lacks", "no ownable"))):
                return f"Access control finding with Ownable guard: auth model is '{auth}'"
            # An actor name alone is too weak (the detector often names the
            # unprotected function). Require an explicit access-control modifier
            # token as positive evidence the function really is guarded before
            # attributing the guard to a named actor. (#1850)
            if _guard_modifier_in(combined):
                for actor in context.get("actor_names", set()):
                    if actor in combined:
                        return (
                            f"Access control finding on {actor}-guarded function: "
                            f"auth model is '{auth}'"
                        )

    # ── initializer findings in non-upgradeable contracts ─────────────
    # Checked BEFORE the generic upgrade branch below: ``_is_upgrade_detector``
    # already matches "initializ", so with the generic rule first this more
    # specific rationale was unreachable and every initializer finding got the
    # generic reason instead. (#2726)
    if context.get("upgradeModel") and not context.get("is_upgradeable"):
        if "initializ" in det_lower:
            return "Initializer finding in non-upgradeable contract: constructor suffices"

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
                    f"Low-level call in {comp} architecture: "
                    f"likely trusted internal dispatch"
                )

    # ── transient-storage reentrancy guard ─────────────────────────────
    if context.get("uses_transient_storage"):
        if "reentrancy" in det_lower:
            if "tstore" in combined or "tload" in combined or "transient" in combined:
                return (
                    "Reentrancy finding on function using transient-storage "
                    "reentrancy guard (EIP-1153): guard clears automatically"
                )

    # ── L2 sequencer-specific false positives ─────────────────────────
    if context.get("is_l2"):
        if "block.timestamp" in det_lower or "timestamp" in det_lower:
            if "sequencer" in combined or "l2" in combined:
                return (
                    "Timestamp finding on L2 target: the sequencer controls "
                    "block.timestamp, documented as accepted assumption"
                )

    # The bounded-loop DoS dismissal used to sit here. It fired on
    # ``context["has_loop_bounds"]``, which read ``lifecycle[].bounded`` off
    # fingerprint.json — but ``lifecycle`` belongs to ``AttackSurface`` and
    # ``LifecycleState`` has no ``bounded`` field, so the signal never existed
    # and nothing in the pipeline can supply it. Rather than guess a substitute,
    # withhold the dismissal: an unbounded-loop/DoS finding stays suspicious for
    # a human to bound. (#2722)

    # ── Soroban-specific context rules ────────────────────────────────
    if context.get("is_soroban"):
        # require_auth-guarded access-control findings
        if context.get("has_access_control"):
            if _is_access_control_detector(det_lower):
                if "require_auth" in combined:
                    return (
                        "Access control finding on require_auth-guarded function: "
                        "Soroban auth model active"
                    )

        # Checked arithmetic is the Rust default — overflow panics at runtime
        if "overflow" in det_lower or "underflow" in det_lower:
            if "checked" in combined or "saturating" in combined:
                return (
                    "Arithmetic overflow/underflow finding: Rust uses "
                    "checked arithmetic by default (panics on overflow)"
                )

        # Panic findings in functions with explicit require/assert guards
        if "panic" in det_lower or "unwrap" in det_lower:
            if "require" in combined or "assert" in combined or "expect" in combined:
                return (
                    "Panic/unwrap finding in function with explicit guard: "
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
    # Match detector + description only — NOT the file path. Including `file`
    # let a documented edge case dismiss a real finding whenever the path
    # happened to share tokens with the spec sentence (e.g. an
    # arithmetic-overflow in SharedVault.sol dismissed via "overflow"+"vault"
    # overlap). (#1850)
    combined = f"{detector} {reason}".lower()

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
                        f"'{ts.get('flow', '')}': call to {ext_raw} is expected"
                    )

        # Match: finding risk already acknowledged in TraceSpec.risks
        for risk_raw in raw_risks:
            if risk_raw and risk_raw.lower() in combined:
                return (
                    f"Finding risk already documented in trace spec "
                    f"'{ts.get('flow', '')}', acknowledged risk: {risk_raw}"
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
            if hits >= _FLOW_SPEC_MIN_OVERLAP:
                return (
                    f"Finding matches documented edge case in flow spec "
                    f"'{fs.get('flow', '')}': {edge[:80]}"
                )

        # Match: finding about a precondition that's documented
        for pre in preconditions:
            if not pre:
                continue
            pre_tokens = [t for t in pre.split() if len(t) > 4]
            hits = sum(1 for t in pre_tokens if t in combined)
            if hits >= _FLOW_SPEC_MIN_OVERLAP:
                return (
                    f"Finding matches documented precondition in flow spec "
                    f"'{fs.get('flow', '')}': {pre[:80]}"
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


def _reports_missing_guard(detector: str) -> bool:
    """True when the detector NAME asserts a guard is absent (unprotected /
    missing-* / unguarded).

    Such a finding claims the function is NOT guarded, so it must never be
    dismissed as "guarded" — that would invert its meaning. (#1850)
    """
    if detector.startswith("missing-") or detector.startswith("missing_"):
        return True
    return any(marker in detector for marker in _MISSING_GUARD_MARKERS)


def _guard_modifier_in(text: str) -> bool:
    """True when the finding text names an explicit access-control modifier /
    guard token — positive evidence the function is actually guarded. (#1850)
    """
    return any(tok in text for tok in _GUARD_MODIFIER_TOKENS)


def _unused_return_is_safe(combined: str) -> bool:
    """Decide whether an ``unused-return`` finding is a documented FP.

    Only when the finding text carries a positive safe/informational signal, or
    the ignored return is not from an ERC-20 value move. An unchecked
    ``token.transfer()`` / ``approve()`` boolean return is a real bug and must
    stay suspicious. (#1850)
    """
    has_safe_signal = any(s in combined for s in _UNUSED_RETURN_SAFE_SIGNALS)
    moves_value = any(c in combined for c in _UNUSED_RETURN_VALUE_MOVE)
    if moves_value and not has_safe_signal:
        return False
    return has_safe_signal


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


# ── typed-model (Jev) context and flow-spec judgements ─────────────────────
#
# The context rules read keyword presence in the finding's reason text: an
# access finding was "guarded" when the text named an actor and a modifier, a
# reentrancy finding "covered" when it said "transient". Neither read the code,
# and `reentrancyLockScope` — which says where a lock actually applies — had no
# reader at all. With TYPESAFE_API_KEY set these ask the function body instead
# (3.12), and the flow-spec token overlap that dismissed a real overflow (#1850)
# is checked against the statement it matched (3.13). Off without a key.

#: The Noul for a reentrancy finding, over the body and the lock scope rows.
REENTRANCY_LOCK_COVERED = (
    "Is the external call this finding reports covered by a reentrancy lock "
    "(a nonReentrant-style modifier, a transient-storage lock, or a global lock) "
    "that applies to THIS function, as the reentrancyLockScope rows describe? "
    "A lock declared in another contract, or on other functions, does not count."
)


def _flow_statement(detector: str, reason: str, trace_specs: list[dict],
                    flow_specs: list[dict]) -> str:
    """The spec statement ``classify_flow_spec_fp`` would dismiss by, or ``""``."""
    if classify_flow_spec_fp(detector, "", reason, trace_specs, flow_specs) is None:
        return ""
    combined = f"{detector} {reason}".lower()
    for ts in trace_specs:
        for raw in [*(ts.get("externalCalls") or []), *(ts.get("risks") or [])]:
            if raw and str(raw).lower() in combined:
                return str(raw)
    for fs in flow_specs:
        for st in [*(fs.get("edgeCases") or []), *(fs.get("preconditions") or [])]:
            toks = [t for t in str(st).lower().split() if len(t) > 4]
            if st and sum(1 for t in toks if t in combined) >= _FLOW_SPEC_MIN_OVERLAP:
                return str(st)
    return ""


def _benign_vetoed(item) -> bool:
    """True when 3.2.1's "known benign?" answer said this row is NOT benign, so
    the test-path and static-rule dismissals must not re-dismiss it here. (3.6)"""
    b = (getattr(item, "jevSignals", None) or {}).get("benign") or {}
    p = b.get("jevProbability")
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    return isinstance(p, (int, float)) and p < jt.BENIGN_THRESHOLD


def ask_jev_fp(
    js, repo: Path | None, items: list, trace_specs: list[dict],
    flow_specs: list[dict], lock_scope: dict | None,
) -> tuple[dict[int, tuple], dict[int, tuple], list]:
    """Ask the 3.12 context and 3.13 flow-spec questions. The imperative shell.

    Returns ``(context, flow, results)``: ``context`` maps ``id(item)`` to
    ``(kind, answer, P(false positive))``, ``flow`` maps it to ``(statement,
    answer)``. Empty when the model is off.
    """
    from audit_core.jev import Noul
    from audit_core.jev_questions import access_request
    from audit_core.jev_state import function_state
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    ctx: dict[int, tuple] = {}
    flow: dict[int, tuple] = {}
    if js is None or not js.enabled:
        return ctx, flow, []
    reqs: list[tuple] = []
    meta: list[tuple] = []
    for idx, it in enumerate(items):
        det = str(it.detector or "").lower()
        view = {"detector": it.detector, "file": it.file, "line": it.line,
                "reason": jt.strip_reasoning(_match_text(it)),
                "snippet": jt.snippet(repo, it.file, it.line)}
        cons = f"{jt.P3_DIR}/triage.json#fp[{it.file}:{it.line}:{it.detector}]"
        if _is_access_control_detector(det) and it.file and it.line:
            # Shares 1.8 / 4.2: the identical request p1 and p4 ask. (#3713)
            state, qs = access_request(repo, it.file, int(it.line))
            if not state.get("skippedReason"):
                reqs.append((state, {"unprivilegedReach": qs["unprivilegedReach"]}, cons))
                meta.append(("access", idx))
        elif "reentran" in det and it.file and it.line:
            state = function_state(repo, it.file, int(it.line), context={
                "finding": view, "reentrancyLockScope": lock_scope or {}})
            if not state.get("skippedReason"):
                reqs.append((state, {"lockCovers": Noul(REENTRANCY_LOCK_COVERED)}, cons))
                meta.append(("reentrancy", idx))
        stmt = _flow_statement(it.detector, jt.strip_reasoning(_match_text(it)),
                               trace_specs, flow_specs)
        if stmt:
            reqs.append(({"finding": view, "specStatement": stmt}, {
                "accepted": Noul(
                    "Is the behaviour this finding reports explicitly accepted by "
                    "this spec statement, so the finding describes documented, "
                    "intended behaviour rather than a bug?")}, cons))
            meta.append(("flow:" + stmt, idx))
    results = jt.ask_file_groups(js, reqs)
    for res, (kind, idx) in zip(results, meta):
        if not res.ok:
            continue
        it = items[idx]
        if kind == "access":
            a = res.get("unprivilegedReach")
            if a is not None:
                ctx[id(it)] = ("access", a, 1.0 - float(a.probability or 0.0))
        elif kind == "reentrancy":
            a = res.get("lockCovers")
            if a is not None:
                ctx[id(it)] = ("reentrancy", a, float(a.probability or 0.0))
        else:
            a = res.get("accepted")
            if a is not None:
                flow[id(it)] = (kind[len("flow:"):], a)
    return ctx, flow, results


def _jev_context_verdict(item, heuristic: str | None, ctx: dict) -> str | None:
    """3.12: the context-FP reason with a model answer, else *heuristic*.

    Records the answer and the keyword verdict on the item either way."""
    got = ctx.get(id(item))
    if got is None:
        return heuristic
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    kind, ans, p_fp = got
    item.jevSignals = {**item.jevSignals, "contextFp": jt.prov(
        ans, kind=kind, falsePositiveProbability=round(p_fp, 4))}
    item.heuristicValue = {**item.heuristicValue, "contextFp": heuristic or ""}
    if p_fp < jt.CONTEXT_FP_THRESHOLD:
        return None
    if heuristic:
        return heuristic
    what = ("guarded against unprivileged callers" if kind == "access"
            else "covered by the reentrancy lock in reentrancyLockScope")
    return (f"Jev judged this {kind} finding {what} "
            f"(p={p_fp:.2f}, {ans.decisionId})")


def _jev_flow_verdict(item, heuristic: str | None, flow: dict) -> str | None:
    """3.13: the flow-spec dismissal stands only when the model agrees."""
    got = flow.get(id(item))
    if got is None:
        return heuristic
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    stmt, ans = got
    item.jevSignals = {**item.jevSignals, "flowSpec": jt.prov(ans, statement=stmt[:200])}
    item.heuristicValue = {**item.heuristicValue, "flowSpec": heuristic or ""}
    return heuristic if ans.holds(jt.FLOW_SPEC_THRESHOLD) else None


def _dismissed_from(item, reason: str) -> DismissedItem:
    """A DismissedItem that keeps the row's provenance. (#2755, #3850)"""
    from audit_core.phases.p3_automated_triage.jev_triage import jev_row_fields

    return DismissedItem(
        detector=item.detector, file=item.file, line=item.line,
        dismissalReason=reason, **jev_row_fields(item),
        **({"llmReasoning": item.llmReasoning} if jev_row_fields(item) else {}),
    )


def _read_lock_scope(output_dir: Path | None) -> dict:
    sa = _read_sibling(output_dir, "p3_automated_triage", "static-analysis.json")
    scope = (sa or {}).get("reentrancyLockScope") if isinstance(sa, dict) else None
    return scope if isinstance(scope, dict) else {}


# ── orchestrator ───────────────────────────────────────────────────────────

def _match_text(item) -> str:
    """Text the FP rules should match a triage item against.

    The bare triage ``reason`` is frequently a generic severity label
    ("high/medium finding"), so the description-gated rules (``view``,
    ``nonreentrant``, ``enum``, ``constructor``, ``wasm``, ``require_auth`` …)
    would be unreachable if we matched ``reason`` alone. Fold in the item's own
    ``category`` and ``llmReasoning`` so whatever description survived is
    actually used rather than dropped. The finding's full description is lost
    upstream (it never reaches ``SuspiciousItem``); the complete fix is to
    propagate it there — see SHARED-EDITS. (#1850)
    """
    reasoning = getattr(item, "llmReasoning", "") or ""
    if "jev JEV-" in reasoning:
        # The model's provenance line is not description text: its tokens
        # ("model", "jev-latest") must not feed a keyword rule. (#3850)
        from audit_core.phases.p3_automated_triage.jev_triage import strip_reasoning

        reasoning = strip_reasoning(reasoning)
    parts = (
        getattr(item, "reason", "") or "",
        getattr(item, "category", "") or "",
        reasoning,
    )
    return " ".join(p for p in parts if p)


def _severity_band(item) -> str:
    """Severity band of a triage item: ``"highmed"``, ``"low"``, ``"info"`` or ``""``.

    ``""`` means *unknown* and must not be read as informational. Prefer an
    explicit ``severity`` field when the model grows one (see SHARED-EDITS);
    until then recover 3.2.1's decision from the ``reason`` string it wrote —
    3.2.2 only ever appends to that string, so the marker survives. (#2594)
    """
    sev = str(getattr(item, "severity", "") or "").lower().strip()
    if sev:
        if sev in _INFORMATIONAL_SEVERITIES:
            return "info"
        if sev == "low":
            return "low"
        if sev in _HIGH_MED_SEVERITIES:
            return "highmed"
        return ""
    reason = str(getattr(item, "reason", "") or "").lower()
    if any(m in reason for m in _HIGH_MED_REASON_MARKERS):
        return "highmed"
    if any(m in reason for m in _LOW_REASON_MARKERS):
        return "low"
    return ""


def run_fp_classification(
    triage: dict,
    fingerprint: dict,
    actors: dict,
    *,
    threat_model: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
    output_dir: Path | None = None,
    repo: Path | None = None,
) -> Triage:
    """Phase 3.2.3 — false positive classification.

    Re-evaluates suspicious items from the triage against contextual
    data (auth model, upgrade model, composition model) and known
    FP patterns. Moves matching items to ``dismissed[]``.

    ``environment`` (environment.json) and ``scope`` (scope.json) are optional:
    they carry the ``framework`` and ``chainChecks`` that fingerprint.json does
    not, so without them the Soroban and L2 rules run blind. (#2718, #2731)

    Returns an enriched :class:`Triage`.
    """
    _log("starting false positive classification")

    # Optional in the signature but not optional in effect: no caller passes
    # them, so the chain/framework probes were reading an artefact that carries
    # neither key and always fell back to their defaults. Fill them in from the
    # audit-output tree when the caller left them out. (#3223)
    if environment is None:
        environment = _read_sibling(
            output_dir, "p1_fingerprinting", "environment.json",
        )
    if scope is None:
        scope = _read_sibling(output_dir, "p0_scoping", "scope.json")

    context = extract_context(
        fingerprint, actors, environment=environment, scope=scope,
    )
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
    # Reconstruct defensively — a persisted triage.json may carry a present-but-
    # null list, a non-dict item, or a version-drift field. Mirror the guards the
    # sibling run_triage_output already applies so this CLI subcommand does not
    # crash where the other one degrades cleanly. (re-review of #1851)
    confirmed_in = [
        ConfirmedLead(**_coerce_fields(ConfirmedLead, c))
        for c in _as_list(triage.get("confirmedLeads")) if isinstance(c, dict)
    ]
    suspicious_in = [
        SuspiciousItem(**_coerce_fields(SuspiciousItem, s))
        for s in _as_list(triage.get("suspicious")) if isinstance(s, dict)
    ]
    dismissed_in = [
        DismissedItem(**_coerce_fields(DismissedItem, d))
        for d in _as_list(triage.get("dismissed")) if isinstance(d, dict)
    ]
    extra_in = [
        ExtraReviewTarget(**_coerce_fields(ExtraReviewTarget, e))
        for e in _as_list(triage.get("extraReviewTargets")) if isinstance(e, dict)
    ]
    notes_in = triage.get("notes", "")

    _log(f"input: {len(confirmed_in)} confirmed, {len(suspicious_in)} suspicious, {len(dismissed_in)} dismissed")

    # ── typed-model answers (Jev 3.12 / 3.13); empty without a key ─────
    from audit_core import jev
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    js = jev.session(jt.jev_root(output_dir), phase=jt.PHASE)
    jctx, jflow, jresults = ask_jev_fp(
        js, jt.resolve_repo(repo, output_dir), [*suspicious_in, *confirmed_in],
        trace_specs, flow_specs, _read_lock_scope(output_dir) if js.enabled else None,
    )

    # ── classify suspicious items ───────────────────────────────────────
    remaining_suspicious: list[SuspiciousItem] = []
    new_dismissed: list[DismissedItem] = []
    dismissed_count = 0

    for s in suspicious_in:
        # 1. Test file check — unless 3.2.1's model answer already judged this
        # row not benign: re-dismissing it here by path is the #3514 case.
        if is_test_file(s.file) and not _benign_vetoed(s):
            new_dismissed.append(_dismissed_from(s, "Finding in test/mock file"))
            dismissed_count += 1
            continue

        # Fold the item's description fields into the text the rules match, so
        # the description-gated rules aren't dead against the generic triage
        # reason. (#1850)
        s_text = _match_text(s)

        # 2. Static FP rules — the blanket (empty-context) rows stay off for an
        # item 3.2.1 classified High/Medium, which it deliberately kept
        # suspicious instead of dismissing as informational. (#2594)
        fp_reason = classify_static_fp(
            s.detector, s.file, s_text,
            is_soroban=context.get("is_soroban", False),
            allow_blanket_rules=_severity_band(s) != "highmed",
        )
        if fp_reason and not _benign_vetoed(s):
            new_dismissed.append(_dismissed_from(s, fp_reason))
            dismissed_count += 1
            continue

        # 3. Context-aware FP rules
        ctx_reason = _jev_context_verdict(
            s, classify_context_fp(s.detector, s.file, s_text, context), jctx)
        if ctx_reason:
            new_dismissed.append(_dismissed_from(s, ctx_reason))
            dismissed_count += 1
            continue

        # 4. Trace/flow spec FP rules
        flow_reason = _jev_flow_verdict(s, classify_flow_spec_fp(
            s.detector, s.file, s_text, trace_specs, flow_specs,
        ), jflow)
        if flow_reason:
            new_dismissed.append(_dismissed_from(s, flow_reason))
            dismissed_count += 1
            continue

        remaining_suspicious.append(s)

    # ── also check confirmed leads (rare but possible) ──────────────────
    remaining_confirmed: list[ConfirmedLead] = []
    demoted_count = 0

    for c in confirmed_in:
        heur_reason = classify_context_fp(c.detector, c.file, _match_text(c), context)
        # A model answer can withhold this demotion; it never makes one on its
        # own, because a confirmed lead is the one bucket a model answer never
        # moves a row out of. (3.12)
        ctx_reason = _jev_context_verdict(c, heur_reason, jctx) if heur_reason else heur_reason
        if heur_reason is None and id(c) in jctx:
            _jev_context_verdict(c, None, jctx)  # record the answer, change nothing
        if ctx_reason:
            # Only demote if the sole reason was something that's now a FP
            # If it has a risk cluster match, keep it confirmed
            if c.matchesRiskCluster:
                remaining_confirmed.append(c)
            else:
                new_dismissed.append(_dismissed_from(c, ctx_reason))
                demoted_count += 1
        else:
            remaining_confirmed.append(c)
    note = jt.skip_note(jresults, "false-positive")
    if note:
        notes_in = f"{notes_in}; {note}" if notes_in else note
    js.flush()

    _log(
        f"dismissed {dismissed_count} suspicious, "
        f"demoted {demoted_count} confirmed to dismissed"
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
        "=== Phase 3.2.3: False Positive Classification ===",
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
        lines.append(f"  [{d.detector}] {d.file}:{d.line}: {d.dismissalReason}")
    lines.append("")
    lines.append("--- Remaining Suspicious ---")
    for s in suspicious:
        lines.append(f"  [{s.detector}] {s.file}:{s.line}: {s.reason}")
    lines.append("")
    return lines
