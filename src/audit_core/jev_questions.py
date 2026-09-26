"""Typed questions that more than one phase asks. (#3710)

Several decision points are the SAME judgement made in different phases: the
p0 in-scope answer is what p1 classifies files by and what p3 drops findings
by; the p2 lane routing is what the p4 briefing routes by. The survey's rule
is one answer, several consumers ("one decision id, three consumers").

That works through the cache: a decision id is a digest of (state, ordered
questions, model), so two phases that build the *identical* state and ask the
*identical* questions get one request, one id and one record whose
``consumers`` lists both. This module is where that identity is fixed. A
consumer never re-words a shared question or re-shapes its state locally —
that silently forks the decision into two that can disagree.

Each ``*_request`` returns ``(state, questions)``; the caller hands both to
``JevSession.ask`` with its own ``consumer``. A state carrying a
``skippedReason`` must not be asked about.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from audit_core.jev import Choice, Noul, Question
from audit_core.jev_state import function_state

Request = tuple[dict[str, Any], dict[str, Question]]

#: Skeleton characters per file in a file-level state. The body is elided by
#: the skeleton already; this caps a pathological generated file.
_FILE_SKELETON_CHARS = 24_000


def _skeleton_of(repo: Path | str | None, rel: str) -> dict[str, Any]:
    p = Path(rel)
    if not p.is_absolute() and repo is not None:
        p = Path(repo) / p
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"path": str(rel), "skippedReason": f"Jev state not built. The file {rel} cannot be read."}
    try:
        from audit_core.phases.p1_fingerprinting.skeleton import skeletonize

        skel = skeletonize(text, p.suffix or ".sol")
    except Exception:  # noqa: BLE001 - fall back to the raw text
        skel = text
    if len(skel) > _FILE_SKELETON_CHARS:
        return {"path": str(rel), "skippedReason": (
            f"Jev state not built. The skeleton of {rel} is {len(skel)} characters and the "
            f"cap is {_FILE_SKELETON_CHARS}.")}
    from audit_core.redact import redact

    return {"path": str(rel).replace("\\", "/"), "skeleton": str(redact(skel))}


# ── 0.2 / 1.1 / 3.3: is this file audited target code? ──────────────────────

IN_SCOPE_FILE = Noul(
    "Is this file audited target code, rather than a test, a mock, a deploy or "
    "maintenance script, vendored third-party library code, or generated code? "
    "Judge from the declarations and imports, not only from the directory name.",
    true="The file is part of the protocol under audit.",
    false="The file is a test, mock, script, vendored dependency or generated file.",
)


def in_scope_file_request(repo: Path | str | None, rel: str) -> Request:
    """p0 ``select_solidity_files``, p1 ``_classify_sol_files``, p3 ``drop_out_of_scope_findings``."""
    return _skeleton_of(repo, rel), {"inScope": IN_SCOPE_FILE}


# ── 0.1 / 1.4: upgrade families ─────────────────────────────────────────────

UPGRADE_FAMILIES: dict[str, str] = {
    "UUPS": "an ERC-1822 / UUPS upgradeable implementation (upgradeTo / proxiableUUID)",
    "TransparentProxy": "a transparent proxy or its ProxyAdmin",
    "Beacon": "a beacon proxy or an upgradeable beacon",
    "Diamond": "an EIP-2535 diamond (facets, diamondCut)",
    "MinimalProxy": "EIP-1167 minimal-proxy clones made by a factory",
    "MetaProxy": "EIP-3448 meta-proxies",
    "ERC1967Storage": "ERC-1967 implementation / admin / beacon storage slots",
    "NamespacedStorage": "ERC-7201 namespaced storage for upgrade-safe layout",
    "MutableImplementation": (
        "any other mechanism that swaps the code behind an address: a settable "
        "implementation pointer, delegatecall to a mutable target, a registry"),
}


def upgrade_family_request(repo: Path | str | None, rel: str) -> Request:
    """p0 ``scan_upgrade_patterns`` and p1 ``UPGRADE_PATTERNS``: one Noul per family."""
    qs: dict[str, Question] = {
        fam: Noul(f"Does this code implement or depend on {desc}? A comment or an "
                  f"unused import does not count.")
        for fam, desc in UPGRADE_FAMILIES.items()
    }
    return _skeleton_of(repo, rel), qs


# ── 0.7 / 2.8: protocol type ────────────────────────────────────────────────


def protocol_types() -> list[str]:
    from audit_core.phases.p0_scoping.target_profile import _PROTOCOL_PATTERNS

    return [name for name, _ in _PROTOCOL_PATTERNS]


def _target_summary(repo: Path | str | None, files: list[str]) -> dict[str, Any]:
    parts = []
    for rel in sorted(files):
        st = _skeleton_of(repo, rel)
        if "skeleton" in st:
            parts.append({"path": st["path"], "skeleton": st["skeleton"]})
    return {"files": parts}


def protocol_type_request(repo: Path | str | None, files: list[str]) -> Request:
    """p0 ``detect_protocol_type``; read by p1 1.2 and p2 2.8. State: the in-scope skeletons."""
    labels = protocol_types()
    return _target_summary(repo, files), {
        "protocolType": Choice(
            "What kind of protocol is this code? Pick the one label that best "
            "describes what the in-scope contracts do, judged from the code and "
            "not from comments or names alone.",
            {lb: None for lb in labels} | {"other": "none of the listed kinds"},
        ),
    }


# ── 1.2 / 2.8 / 3.2: protocol category buckets ──────────────────────────────


def category_buckets() -> list[str]:
    from audit_core.phases.p1_fingerprinting.surface_scan import BUCKET_SIGNALS

    return list(BUCKET_SIGNALS)


def protocol_category_request(repo: Path | str | None, files: list[str]) -> Request:
    """p1 ``_resolve_categories``; read by p2 2.8 and p3 3.2. One Noul per bucket."""
    qs: dict[str, Question] = {
        b: Noul(f"Is this protocol a `{b}` protocol, judged from what the code does "
                f"(declarations, inheritance, external functions), not from comments?")
        for b in category_buckets()
    }
    return _target_summary(repo, files), qs


# ── 1.8 / 2.9 / 4.2: is the state write reachable by an unprivileged caller? ──

UNPRIVILEGED_REACH = Noul(
    "Can an unprivileged caller (any address with no role, not the owner, not "
    "an allow-listed keeper) reach the state write in this function? Guards "
    "behind an internal helper, a role library or a caller-derived record key "
    "count as guards. A pause or reentrancy modifier does NOT restrict who "
    "may call.",
    true="An arbitrary caller reaches the state write.",
    false="Only a privileged or specific caller reaches the state write.",
)

GUARD_KIND = Choice(
    "What restricts who can call this function?",
    {
        "none": "nothing: any caller",
        "owner/role": "an owner, admin or role check (modifier, inline require, or helper)",
        "pause-only": "only a pause / whenNotPaused / reentrancy guard, which restricts when, not who",
        "initializer": "an initializer / one-shot guard",
        "per-record": "the caller must own the record it touches (msg.sender-keyed mapping, signature, token owner)",
    },
)


def access_request(repo: Path | str | None, file: str, fn: str | int) -> Request:
    """p1 control-plane 1.8 and p4 ``_guarded_functions`` 4.2 (and p2 2.9 reads it)."""
    return function_state(repo, file, fn), {"unprivilegedReach": UNPRIVILEGED_REACH,
                                            "guardKind": GUARD_KIND}


# ── 1.10 / 4.6: MEV vectors per function ────────────────────────────────────

MEV_VECTORS: dict[str, str] = {
    "sandwich": "a swap or price-dependent trade an attacker can sandwich for profit",
    "frontrun": "a first-come action (claim, liquidation, mint, initialisation) a front-runner can take first",
    "backrun": "a state change that opens an arbitrage or liquidation an attacker can back-run",
    "oracleUpdate": "a price or oracle update whose ordering an attacker can exploit",
}
MEV_PROTECTION = Choice(
    "What protects this function's caller from transaction ordering?",
    {"slippage-and-deadline": None, "slippage-only": None, "deadline-only": None,
     "commit-reveal-or-private": None, "none": None, "not-applicable": None},
)


def mev_request(repo: Path | str | None, file: str, fn: str | int) -> Request:
    """p1 ``_build_mev_exposure`` 1.10 and p4 ``detect_mev_surfaces`` 4.6."""
    qs: dict[str, Question] = {
        k: Noul(f"Is this function exposed to {desc}?") for k, desc in MEV_VECTORS.items()
    }
    qs["protection"] = MEV_PROTECTION
    return function_state(repo, file, fn), qs


# ── 2.16 / 4.16: review lanes ───────────────────────────────────────────────

REVIEW_LANES: dict[str, str] = {
    "access-control": "authorization: missing or wrong access checks, privilege escalation, unprotected init",
    "accounting": "share / asset accounting, rounding, precision, fee math, inflation",
    "oracle-pricing": "price reads, spot-price manipulation, stale or unbounded oracle data",
    "reentrancy-composition": "external calls, callbacks, reentrancy (classic, read-only, cross-function)",
    "upgradeability": "proxies, storage layout, initializers, delegatecall",
    "cross-chain": "bridges, messaging, L2 aliasing, replay, trusted remotes",
    "mev-ordering": "front-running, sandwiching, slippage, deadlines, ordering dependence",
    "business-logic": "protocol-specific state machines and invariants no generic lane covers",
    "spec-conformance": "whether the code implements the documented policy (right basis, right party, right sink)",
    "account-abstraction": "ERC-4337 / 7579 / 7702 accounts, paymasters, validators, modules",
}


def review_lane_request(repo: Path | str | None, file: str, fn: str | int,
                        facts: dict[str, Any] | None = None) -> Request:
    """p2 ``lanes_for`` 2.16 and p4 ``lane_briefing`` routes 4.16.

    *facts* (the p1 ERC set, AA / bridge surface, policy targets) go into the
    state, so both consumers must pass the same facts to share the answer.
    """
    qs: dict[str, Question] = {
        lane: Noul(f"Does this function belong in the {lane} review lane ({desc})?")
        for lane, desc in REVIEW_LANES.items()
    }
    qs["primaryLane"] = Choice("Which single review lane owns this function first?",
                               dict(REVIEW_LANES))
    return function_state(repo, file, fn, context={"facts": facts or {}}), qs


# ── 2.30 / 4.21: invariant encodability ─────────────────────────────────────

ENCODABILITY = Choice(
    "Can this invariant be written as a Solidity boolean expression?",
    {
        "single-contract-predicate": "a predicate over one contract's state, checkable after any call",
        "needs-scenario": "only checkable around a specific call sequence (before/after, ghost variables)",
        "not-encodable": "not a machine-checkable state property (prose, economic, off-chain)",
    },
)


def invariant_encodability_request(invariant: dict[str, Any],
                                   candidates: list[dict[str, Any]] | None = None) -> Request:
    """p2 ``invariant_expressions.prepare`` 2.30 and p4 untested-invariant tasks 4.21.

    *candidates* is ``[{"contract": name, "members": [...]}, ...]`` from the
    skeleton; the contract Choice is asked only when there are candidates.
    """
    state = {"invariant": {k: invariant.get(k) for k in ("id", "description", "category",
                                                           "contract", "severity") if k in invariant},
             "candidates": candidates or []}
    qs: dict[str, Question] = {"encodability": ENCODABILITY}
    names = [str(c.get("contract")) for c in (candidates or []) if c.get("contract")]
    if names:
        qs["contract"] = Choice("Which contract's state does this invariant constrain?",
                                list(dict.fromkeys(names)))
    return state, qs


# ── 2.12 / 9.14: does fixing guard G close finding F? ───────────────────────

GUARD_CLOSES_FINDING = Noul(
    "If this guard were added or fixed exactly as described, would the finding "
    "no longer be exploitable? Answer about THIS finding's exploit path, not about "
    "the bug class in general.",
    true="The guard blocks this finding's exploit path.",
    false="The finding stays exploitable with the guard in place.",
)


def guard_closes_finding_request(guard: dict[str, Any], finding: dict[str, Any]) -> Request:
    """p2 ``mitigation_cutset._joins`` 2.12 and the p9 cut-set / fix priority 9.14."""
    keep = ("id", "title", "description", "rootCause", "locus", "file", "line",
            "classification", "attackPath")
    return ({"guard": guard, "finding": {k: finding.get(k) for k in keep if finding.get(k)}},
            {"closes": GUARD_CLOSES_FINDING})


# ── 9.4 / 10.5: exercisable emergency stop over the fund paths ──────────────

EMERGENCY_STOP = Noul(
    "Does this contract have an emergency stop that a key-holder can actually "
    "exercise and that halts every function which moves funds out?",
    true="A reachable pause/stop covers every fund-moving function.",
    false="There is no stop, it cannot be exercised, or a fund-moving path bypasses it.",
)
KEY_CONTROL = Noul(
    "Is the power to pause, upgrade or rescue held under meaningful key control "
    "(a multisig, a timelock, or a governance vote) rather than a single EOA?",
)


def operational_control_request(repo: Path | str | None, rel: str) -> Request:
    """p9 ``assess_operational_readiness`` 9.4 and p10 ``detect_pause_paths`` 10.5."""
    return _skeleton_of(repo, rel), {"emergencyStop": EMERGENCY_STOP, "keyControl": KEY_CONTROL}


__all__ = [
    "ENCODABILITY", "EMERGENCY_STOP", "GUARD_CLOSES_FINDING", "GUARD_KIND", "IN_SCOPE_FILE",
    "KEY_CONTROL", "MEV_VECTORS", "REVIEW_LANES", "UNPRIVILEGED_REACH", "UPGRADE_FAMILIES",
    "access_request", "category_buckets", "guard_closes_finding_request",
    "in_scope_file_request", "invariant_encodability_request", "mev_request",
    "operational_control_request", "protocol_category_request", "protocol_type_request",
    "protocol_types", "review_lane_request", "upgrade_family_request",
]
