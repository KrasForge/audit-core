"""
Composability Bug Detectors — standalone entry points.

Exposes five focused composability analyses that also run as part of
the broader value-flow scan (Phase 1.2.3) and graph analysis (Phase 1.7.5).
These standalone variants produce dedicated JSON artifacts and can be
invoked independently for quick composability-focused reviews.

  1. return-value-assumptions  → composability-assumptions.json
  2. token-compatibility       → token-compatibility.json
  3. read-only-reentrancy      → read-only-reentrancy.json
  4. permit2                   → permit2-usage.json
  5. composability (aggregate) → composability.json

The list stopped at 3 while five entry points existed, so a reader looking
for the Permit2 scan or the aggregate concluded this module did not own
them. Note also where the reentrancy-lock-scope analysis lands: only the
aggregate emits it, into ``composability.json``'s ``reentrancyLockScope``.
``read-only-reentrancy.json`` carries the view-function surface map alone.
(#3224)
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path, PurePosixPath

from audit_core.models import (
    Permit2Entry,
    ReadOnlyReentrancyEntry,
    ReturnValueAssumption,
    TokenCompatibilityEntry,
)
from audit_core.runner import log
from audit_core.sol_scope import rebase_scope_to_repo

PHASE = "1.2.6"

# Artifact arrays are capped so a huge target cannot produce a multi-megabyte
# JSON. The summary counters are computed over the FULL set, so the cap used to
# be invisible: a consumer could not tell "200 findings" from "200 of 900".
# Every summary now carries ``returned``/``truncated``, the convention the
# sibling integration scan established. (#3033)
_ENTRY_CAP = 200


def _log(msg: str) -> None:
    log(PHASE, msg)


# ---------------------------------------------------------------------------
# Scope handling — shared by every entry point
# ---------------------------------------------------------------------------


def _scope_paths(scope: object, key: str) -> list[str]:
    """Return the string scope paths declared under ``key``.

    ``scope`` is user-supplied (``_load_json`` will happily pick up the target
    repo's own ``scope.json``), so the value can be a JSON ``null``, a bare
    string, or a list of objects. The entry points used to iterate it
    unconditionally: ``null`` raised ``TypeError: 'NoneType' object is not
    iterable`` and aborted the phase, a dict entry raised inside
    ``str.startswith``, and a bare ``"src/"`` degraded to per-character prefix
    matching so every path starting with ``s``/``r``/``c`` counted as in-scope.
    A malformed value now degrades to "no constraint" — over-inclusive, but it
    never silently drops findings or kills the run. (#2765)
    """
    if not isinstance(scope, dict):
        return []
    raw = scope.get(key)
    if not isinstance(raw, list):
        return []
    return [s for s in raw if isinstance(s, str) and s]


def _path_in_scope(
    rel: str, in_scope: list[str], out_scope: list[str],
) -> bool:
    """Path-prefix in/out-of-scope test shared by all the sub-scans."""
    if in_scope and not any(rel.startswith(s) for s in in_scope):
        return False
    return not any(rel.startswith(s) for s in out_scope)


def _scope_entry_covers(entry: str, source_file: str, contract: str) -> bool:
    """True when the scope entry *entry* names this finding's file or contract.

    A scope entry that names a PATH is decided on the path alone. The old
    fallback (``contract in s``) matched the contract NAME as a substring of any
    scope path, so the everyday declaration
    ``outOfScope: ["test/mocks/MockPool.sol"]`` excluded every finding for the
    in-scope contract ``Pool``, and symmetrically ``inScope: ["src/Pool.sol"]``
    kept findings from ``periphery/Pool.sol`` — a file the scope never included.
    A *bare* contract-name entry ("Vault") still matches, but only by exact
    name, never as a substring. (#2651, #944)
    """
    if _looks_like_path(entry):
        if source_file:
            return source_file.startswith(entry)
        # No source file to test against: fall back to the entry's file stem,
        # an exact name match rather than a substring.
        return PurePosixPath(entry).stem == contract
    return contract == entry


def scope_admits(scope: dict, source_file: str, contract: str) -> bool:
    """Whether a finding in *source_file* / *contract* survives the scope filter.

    The per-finding half of the scope vocabulary, lifted out of
    ``run_read_only_reentrancy_scan``'s inner closure so the OTHER call path
    into the same detectors can apply the SAME test. ``graph_analysis`` re-runs
    ``_scan_read_only_reentrancy`` and ``_scan_hook_inventory`` over the repo
    itself and filtered neither, so one engagement read 4 read-only-reentrancy
    findings out of ``read-only-reentrancy.json`` and 10 out of
    ``graph-analysis.json`` — same detector, same phase, the extra 6 being
    out-of-scope contracts plus byte-identical copies of in-scope files sitting
    under a prior audit's ``audits/`` directory. An empty/absent scope admits
    everything, which keeps a target that declared no scope unfiltered. (#3721)
    """
    in_scope = _scope_paths(scope, "inScope")
    out_scope = _scope_paths(scope, "outOfScope")
    if not in_scope and not out_scope:
        return True
    if in_scope and not any(
        _scope_entry_covers(s, source_file, contract) for s in in_scope
    ):
        return False
    return not any(
        _scope_entry_covers(s, source_file, contract) for s in out_scope
    )


def _collect_scoped_sources(repo: Path, scope: dict) -> list[tuple[str, str]]:
    """Collect ``(rel_path, text)`` for every in-scope source file — once.

    The aggregate used to hand each sub-scan the repo and let every one of them
    re-walk the tree and re-read every file, so a single logical pass cost seven
    ``rglob`` walks and seven ``read_text`` calls per file. Collecting here lets
    the source-level sub-scans share one walk and one read. (#3038)
    """
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _collect_source_files,
    )

    # Per-root run of a container-rooted scope: without this every entry
    # prefix-fails against every repo-relative path and the walk keeps nothing.
    # (#3742)
    scope = rebase_scope_to_repo(scope, repo)
    in_scope = _scope_paths(scope, "inScope")
    out_scope = _scope_paths(scope, "outOfScope")

    sources: list[tuple[str, str]] = []
    seen: set[str] = set()
    for f in _collect_source_files(repo):
        rel = str(f.relative_to(repo))
        if not _path_in_scope(rel, in_scope, out_scope):
            continue
        # Guard the one thing the old per-entry dedup keys were protecting
        # against — the same file being scanned twice — at the file level, so
        # the scanners' genuinely distinct findings within one file survive.
        # (#3030, #2771)
        if rel in seen:
            continue
        seen.add(rel)
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        sources.append((rel, text))
    return sources


# ---------------------------------------------------------------------------
# 1. Return Value Assumption Analysis
# ---------------------------------------------------------------------------


def run_return_value_assumptions(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    sources: list[tuple[str, str]] | None = None,
) -> dict:
    """Scan for external-call return-value handling issues.

    Returns a dict ready for JSON serialisation::

        {"returnValueAssumptions": [...], "summary": {...}}

    ``output_dir`` is accepted for signature parity with the CLI/MCP wrapper
    (which owns artifact writing); this in-memory scan writes nothing and so
    ignores it. ``sources`` lets the aggregate pass in already-collected
    ``(rel_path, text)`` pairs instead of re-walking the repo. (#3038)
    """
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _scan_return_value_assumptions,
    )

    _log("starting return-value assumption analysis")

    if sources is None:
        sources = _collect_scoped_sources(repo, scope)

    # No per-entry dedup: the scanner emits one finding per external call, so
    # ``token.transfer(a, x); token.transfer(b, y);`` on one line is two
    # findings. Keying on (file, line) discarded the second from both the array
    # and ``summary.total`` — an unchecked transfer reported as absent. Files
    # are collected exactly once, so cross-file duplicates cannot arise. (#3030)
    findings: list[ReturnValueAssumption] = []
    inventory: dict[str, int] = {}
    for rel, text in sources:
        findings.extend(_scan_return_value_assumptions(text, rel, inventory))

    _log(f"found {len(findings)} return-value assumption issues")

    emitted = findings[:_ENTRY_CAP]
    data = {
        "returnValueAssumptions": [asdict(a) for a in emitted],
        "summary": {
            "total": len(findings),
            "high": sum(1 for a in findings if a.risk == "high"),
            "medium": sum(1 for a in findings if a.risk == "medium"),
            "low": sum(1 for a in findings if a.risk == "low"),
            "returned": len(emitted),
            "truncated": len(findings) > _ENTRY_CAP,
            "byHandling": _count_by(findings, "returnHandling"),
            **_return_value_coverage(len(sources), inventory),
        },
    }
    return data


#: What this scan actually models. Both lists are closed and deliberately so:
#: the ERC-20 bool return that gets dropped, and the price/quote read that gets
#: consumed in arithmetic. An arbitrary interface call whose bool return gates
#: authorisation is a cross-contract TRUST assumption, which is a different
#: analysis (assume-guarantee / trust boundary) and not this one. Widening the
#: vocabulary to cover it would report every method call in the codebase.
#: (#3727)
_OUT_OF_VOCABULARY_COVERAGE = (
    "no external call in this scan's vocabulary was found. This scan "
    "classifies two kinds of return value: the ERC-20 bool from transfer, "
    "transferFrom, approve and send, and the quote from a fixed list of "
    "oracle, AMM and ERC-4626 read methods. A call to any other method is not "
    "classified, so an empty byHandling map means 'no call of those two kinds', "
    "NOT 'this codebase makes no cross-contract return-value assumptions'. For "
    "a call whose return value gates authorisation, see the trust-boundary and "
    "assume-guarantee analyses instead."
)


def _return_value_coverage(
    file_count: int, inventory: dict[str, int],
) -> dict:
    """The what-was-examined half of the return-value summary. (#3727)"""
    considered = inventory.get("callSitesConsidered", 0)
    in_vocab = inventory.get("callSitesInVocabulary", 0)
    outside = inventory.get("callSitesOutsideVocabulary", 0)

    if not file_count:
        coverage = (
            "no source file was read. This is 'nothing was examined', NOT 'no "
            "return-value assumptions'."
        )
    elif not considered:
        coverage = (
            f"{file_count} source file(s) read and no external call site was "
            "found in them. This is 'nothing was examined', NOT 'no "
            "return-value assumptions'."
        )
    elif not in_vocab:
        coverage = _OUT_OF_VOCABULARY_COVERAGE
    else:
        coverage = (
            f"{considered} external call site(s) examined across {file_count} "
            f"source file(s); {in_vocab} fell inside this scan's vocabulary and "
            f"were classified, {outside} did not and were not"
        )

    return {
        "inventoryExamined": {
            "sourceFiles": file_count,
            "callSitesConsidered": considered,
            "callSitesInVocabulary": in_vocab,
            "callSitesOutsideVocabulary": outside,
        },
        "examined": bool(considered),
        "decided": bool(in_vocab),
        "coverage": coverage,
    }


# ---------------------------------------------------------------------------
# 2. Token Integration Compatibility Matrix
# ---------------------------------------------------------------------------


def run_token_compatibility_matrix(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    sources: list[tuple[str, str]] | None = None,
) -> dict:
    """Check each value-moving function against 7 token weird-behaviour classes.

    Returns a dict ready for JSON serialisation::

        {"tokenCompatibilityMatrix": [...], "summary": {...}}

    ``output_dir`` is accepted for signature parity with the CLI/MCP wrapper
    (which owns artifact writing); this in-memory scan writes nothing and so
    ignores it. ``sources`` lets the aggregate pass in already-collected
    ``(rel_path, text)`` pairs instead of re-walking the repo. (#3038)
    """
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _scan_token_compatibility,
    )

    _log("starting token compatibility matrix analysis")

    if sources is None:
        sources = _collect_scoped_sources(repo, scope)

    # No dedup on (file, function): Solidity overloads share a name, so the key
    # collapsed the ERC-4626 ``withdraw(uint256)`` / ``withdraw(uint256,address,
    # address)`` pair to whichever came first — an unsafe raw-``transfer``
    # overload was dropped from the matrix and from ``unsafeCounts``, reporting
    # it as token-safe. Files are collected exactly once, so the key was only
    # ever guarding against a repeated file scan. (#2771)
    entries: list[TokenCompatibilityEntry] = []
    for rel, text in sources:
        entries.extend(_scan_token_compatibility(text, rel))

    _log(f"analysed {len(entries)} value-moving functions")

    emitted = entries[:_ENTRY_CAP]
    data = {
        "tokenCompatibilityMatrix": [asdict(e) for e in emitted],
        "summary": {
            "functionsAnalysed": len(entries),
            **_token_compat_summary(entries),
            "returned": len(emitted),
            "truncated": len(entries) > _ENTRY_CAP,
        },
    }
    return data


_TOKEN_COMPAT_CHECKS = (
    "feeOnTransfer", "rebasing", "erc777Callback",
    "zeroDecimals", "noReturnTransfer", "pausable", "blocklist",
)


def _status_of(entry: object, check: str) -> str:
    """The four-state verdict for one dimension, tolerating a legacy row.

    A ``TokenCompatibilityEntry`` produced before #3302 (or reconstructed from an
    older artifact) carries only ``safe``; map it to the two states that bool
    could express so a mixed-vintage artifact still totals correctly.
    """
    cell = getattr(entry, check, None)
    status = getattr(cell, "status", "") or ""
    if status:
        return str(status)
    return "safe" if getattr(cell, "safe", False) else "unsafe"


def _token_compat_summary(entries: list) -> dict:
    """Counts that keep *unexamined* distinguishable from *clean*. (#3302)

    ``unsafeCounts`` alone made the two indistinguishable in both directions: a
    dimension nobody could decide and a dimension genuinely handled both landed
    at zero, and the empty-matrix case ("no function was examined") produced the
    exact same all-zero block as a fully token-safe protocol. Each dimension now
    reports its four states separately, and ``examined`` / ``coverage`` state
    plainly whether anything was looked at at all.
    """
    unsafe: dict[str, int] = {}
    unknown: dict[str, int] = {}
    not_applicable: dict[str, int] = {}
    safe: dict[str, int] = {}
    for check in _TOKEN_COMPAT_CHECKS:
        statuses = [_status_of(e, check) for e in entries]
        safe[check] = statuses.count("safe")
        unsafe[check] = statuses.count("unsafe")
        unknown[check] = statuses.count("unknown")
        not_applicable[check] = statuses.count("notApplicable")

    def _all(entry: object, *wanted: str) -> bool:
        return all(_status_of(entry, c) in wanted for c in _TOKEN_COMPAT_CHECKS)

    fully_compatible = sum(1 for e in entries if _all(e, "safe", "notApplicable"))
    undetermined = sum(
        1 for e in entries
        if any(_status_of(e, c) == "unknown" for c in _TOKEN_COMPAT_CHECKS)
    )
    return {
        "unsafeCounts": unsafe,
        "unknownCounts": unknown,
        "notApplicableCounts": not_applicable,
        "safeCounts": safe,
        "fullyCompatible": fully_compatible,
        # Functions with at least one dimension the scan could not decide —
        # value leaving through a library/helper it cannot follow.
        "undetermined": undetermined,
        "examined": bool(entries),
        "coverage": (
            "no value-moving function was found in the in-scope sources. This "
            "is 'nothing was examined', NOT 'no token-compatibility risk'"
            if not entries
            else f"{len(entries)} value-moving function(s) examined; "
                 f"{undetermined} carry at least one undetermined dimension"
        ),
        "selectedByName": sum(
            1 for e in entries if getattr(e, "selectedBy", "") == "name"
        ),
    }


# ---------------------------------------------------------------------------
# 3. Read-Only Reentrancy Surface Map
# ---------------------------------------------------------------------------


def run_read_only_reentrancy_scan(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Identify view functions whose backing storage is dirty during external calls.

    Returns a dict ready for JSON serialisation::

        {"readOnlyReentrancy": [...], "summary": {...}}

    ``output_dir`` is accepted for signature parity with the CLI/MCP wrapper
    (which owns artifact writing); this in-memory scan writes nothing and so
    ignores it.
    """
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        _scan_read_only_reentrancy,
    )

    _log("starting read-only reentrancy surface scan")

    # ``entry.sourceFile`` is relative to THIS repo, so a container-rooted scope
    # excludes every finding it should keep. (#3742)
    scope = rebase_scope_to_repo(scope, repo)

    inventory: dict[str, int] = {}
    findings: list[ReadOnlyReentrancyEntry] = _scan_read_only_reentrancy(
        repo, inventory=inventory,
    )

    # Scope filter — only keep findings in-scope. The test itself lives in
    # ``scope_admits`` (module level) because ``graph_analysis`` runs the very
    # same detector on its own and has to reach the same verdict. (#3721)
    findings = [
        entry for entry in findings
        if scope_admits(
            scope,
            entry.sourceFile,
            (
                entry.viewFunction.split(".")[0]
                if "." in entry.viewFunction
                else entry.viewFunction
            ),
        )
    ]

    _log(f"found {len(findings)} read-only reentrancy surfaces")

    emitted = findings[:_ENTRY_CAP]
    data = {
        "readOnlyReentrancy": [asdict(e) for e in emitted],
        "summary": {
            "total": len(findings),
            "critical": sum(1 for e in findings if e.risk == "critical"),
            "high": sum(1 for e in findings if e.risk == "high"),
            "medium": sum(1 for e in findings if e.risk == "medium"),
            "returned": len(emitted),
            "truncated": len(findings) > _ENTRY_CAP,
            # ``sorted`` — these were ``list(set)``, whose order follows the
            # per-process string hash seed, so two runs over an unchanged repo
            # emitted different JSON and every artifact diff (re-audit delta,
            # committed audit-output, golden tests) showed a spurious change.
            # (#3036)
            #
            # These two are AFFECTED sets, derived from ``findings`` — the
            # renderer has always titled them "Affected View Functions" and
            # "Mutating Functions with External Calls". The KEY names read as an
            # inventory of what the scan examined, and one engagement took them
            # that way: 42 contracts and 201 declared view functions in, two
            # empty lists out, read as "the scan never parsed the sources". They
            # were correct and empty. ``inventoryExamined`` below is the actual
            # inventory, kept as a separate block so the two claims cannot be
            # confused again. (#3727)
            "viewFunctions": sorted({e.viewFunction for e in findings}),
            "mutatingFunctions": sorted(
                {e.dirtyDuring.mutatingFunction for e in findings}
            ),
            **_read_only_reentrancy_coverage(inventory),
        },
    }
    return data


#: The cross-reference this scan performs needs BOTH halves present in one
#: contract: a public view function reading state, and a state-writing function
#: that opens an external-call window. ``_RE_EXTERNAL_CALL`` recognises a window
#: by a closed list of value-moving method names (``call``, ``delegatecall``,
#: ``transfer``, ``send``, ``safeTransfer``, ``transferFrom``, ``withdraw``,
#: ``deposit``, ``mint``, ``burn``, ``swap``, ``flashLoan``). A codebase whose
#: only cross-contract calls are outside that list yields zero windows, and then
#: ``total: 0`` is a statement about the window vocabulary, not about the
#: codebase. Say which one it is. (#3727)
#:
#: The same sentence belongs in the NON-zero coverage, and #3727 put it only in
#: the zero branch. That left the common case asserting more than the scan does:
#: "42 public view function(s) cross-referenced against 16 function(s) holding
#: an external-call window" reads as the codebase's external-call set, so a
#: reader takes an absent function for a function the scan cleared. On a
#: 4626 vault whose exits reach their external call through an overridden
#: ``_update`` hook, two of the three genuinely dirty windows were never windows
#: to this scan, and the artifact said ``decided: true`` over the gap. The
#: window count is a FLOOR under both branches, so it is stated under both.
#: (#3739)
_WINDOW_RECOGNITION = (
    "A window is recognised only where the call appears in the state-writing "
    "function's own body, under a fixed list of method names: call, "
    "delegatecall, transfer, send, safeTransfer, safeTransferFrom, "
    "transferFrom, withdraw, deposit, mint, burn, swap, flashLoan. A "
    "cross-contract call with any other name is not a window to this scan. "
    "Neither is a call reached one frame down, through an internal function or "
    "an overridden hook such as _update, _beforeTokenTransfer or "
    "_afterTokenTransfer, and a state write made inside such a frame is not "
    "seen either. This scan follows no call into another function."
)
_NO_WINDOW_COVERAGE = (
    "no external-call window was found. This scan pairs a public view function "
    "against a state-writing function that makes a value-moving external call. "
    f"{_WINDOW_RECOGNITION} "
    "A total of 0 here means 'no window of that shape', NOT 'no read-only "
    "reentrancy risk'."
)


def _read_only_reentrancy_coverage(inventory: dict[str, int]) -> dict:
    """The what-was-examined half of the read-only-reentrancy summary. (#3727)"""
    files = inventory.get("solFilesRead", 0)
    contracts = inventory.get("contractsParsed", 0)
    views = inventory.get("publicViewFunctionsParsed", 0)
    non_views = inventory.get("nonViewFunctionsParsed", 0)
    windows = inventory.get("externalCallWindowsFound", 0)

    if not files or not contracts:
        coverage = (
            "no Solidity contract was parsed. This is 'nothing was examined', "
            "NOT 'no read-only reentrancy risk'."
        )
    elif not windows:
        coverage = _NO_WINDOW_COVERAGE
    else:
        coverage = (
            f"{contracts} contract(s) examined across {files} Solidity file(s); "
            f"{views} public view function(s) cross-referenced against "
            f"{windows} function(s) holding an external-call window. "
            f"{_WINDOW_RECOGNITION} "
            f"So {windows} is a floor on this codebase's external-call "
            "windows, not its total, and a state-writing function absent from "
            "this result is a function the scan did not pair, NOT a function "
            "it cleared. (#3739)"
        )

    return {
        "inventoryExamined": {
            "solFiles": files,
            "contracts": contracts,
            "stateVariables": inventory.get("stateVariablesFound", 0),
            "publicViewFunctions": views,
            "nonViewFunctions": non_views,
            "stateWritingFunctions": inventory.get(
                "stateWritingFunctionsFound", 0,
            ),
            "externalCallWindows": windows,
        },
        "examined": bool(contracts),
        "decided": bool(contracts and windows),
        "coverage": coverage,
    }


# ---------------------------------------------------------------------------
# 4. Permit2 Approval & Signature-Transfer Exposure
# ---------------------------------------------------------------------------


def run_permit2_scan(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    sources: list[tuple[str, str]] | None = None,
) -> dict:
    """Scan for Permit2 allowance-transfer / signature-transfer usage.

    Returns a dict ready for JSON serialisation::

        {"permit2Usage": [...], "summary": {...}}

    ``output_dir`` is accepted for signature parity with the CLI/MCP wrapper
    (which owns artifact writing); this in-memory scan writes nothing and so
    ignores it. ``sources`` lets the aggregate pass in already-collected
    ``(rel_path, text)`` pairs instead of re-walking the repo. (#3038)
    """
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _scan_permit2_usage,
    )

    _log("starting Permit2 usage scan")

    if sources is None:
        sources = _collect_scoped_sources(repo, scope)

    # No dedup on (file, line, kind): two ``permit2.approve(...)`` calls of the
    # same kind on one source line are two distinct approvals, and the key
    # collapsed them. Files are collected exactly once. (#3030)
    entries: list[Permit2Entry] = []
    for rel, text in sources:
        entries.extend(_scan_permit2_usage(text, rel))

    _log(f"found {len(entries)} Permit2 usage sites")

    emitted = entries[:_ENTRY_CAP]
    data = {
        "permit2Usage": [asdict(e) for e in emitted],
        "summary": {
            "total": len(entries),
            # ``critical`` is a documented Permit2Entry risk level; counting it
            # keeps the aggregate severity roll-up sound instead of silently
            # dropping a critical entry. (#3042)
            "critical": sum(1 for e in entries if e.risk == "critical"),
            "high": sum(1 for e in entries if e.risk == "high"),
            "medium": sum(1 for e in entries if e.risk == "medium"),
            "low": sum(1 for e in entries if e.risk == "low"),
            "returned": len(emitted),
            "truncated": len(entries) > _ENTRY_CAP,
            "byKind": _count_by(entries, "kind"),
        },
    }
    return data


# ---------------------------------------------------------------------------
# Aggregate — run every composability detector in one shot
# ---------------------------------------------------------------------------


def run_composability_scan(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    fingerprint: dict | None = None,
    value_flow: dict | None = None,
    attack_surface: dict | None = None,
) -> dict:
    """Run all composability detectors and return a consolidated artifact.

    Aggregates the source-level composability passes (return-value assumptions,
    token-compatibility matrix, read-only reentrancy, Permit2 usage, integration
    version packs), the ERC-compliance diff, reentrancy-lock-scope, and the
    cross-artifact ``correlations`` section into one ``composability.json``-shaped
    dict with a rolled-up summary.

    ``output_dir`` is accepted for signature parity with the CLI/MCP wrapper
    (which owns artifact writing) and forwarded to the sub-scans; none of them
    write here. It is also where the sibling Phase-1 artifacts the correlation
    helpers consume are looked up — ``value-flow.json`` (custody) and
    ``attack-surface.json`` (dependencies); pass ``value_flow`` /
    ``attack_surface`` to supply them directly instead. (#3224)
    """
    from audit_core.phases.p1_fingerprinting.integration_version_packs import (
        run_integration_packs_scan,
    )
    from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
        scan_erc_compliance_diff,
    )
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        scan_reentrancy_lock_scope,
    )

    _log("running aggregate composability scan")

    # Rebase once, here, so the erc-diff filter below and every sub-scan (which
    # rebases again, idempotently) all decide scope the same way. (#3742)
    rebased = rebase_scope_to_repo(scope, repo)
    if rebased is not scope:
        _log(f"re-rooted scope paths onto sub-repo {repo.name}/")
        scope = rebased

    # One walk + one read for the three source-level sub-scans that live here,
    # instead of one each. (#3038)
    sources = _collect_scoped_sources(repo, scope)

    rva = run_return_value_assumptions(
        repo, scope, output_dir=output_dir, sources=sources,
    )
    tcm = run_token_compatibility_matrix(
        repo, scope, output_dir=output_dir, sources=sources,
    )
    ror = run_read_only_reentrancy_scan(repo, scope, output_dir=output_dir)
    permit2 = run_permit2_scan(
        repo, scope, output_dir=output_dir, sources=sources,
    )
    integrations = run_integration_packs_scan(repo, scope, output_dir=output_dir)
    # ``scan_erc_compliance_diff`` takes no scope and walks every .sol in the
    # repo, so this section used to hand the auditor findings from files the
    # engagement explicitly excluded while every other section of the same
    # artifact honoured the scope. Filter on the diff's ``contract`` (a
    # repo-relative path) with the same prefix test the sub-scans use. (#2775)
    in_scope = _scope_paths(scope, "inScope")
    out_scope = _scope_paths(scope, "outOfScope")
    erc_diff = [
        asdict(d)
        for d in scan_erc_compliance_diff(repo, fingerprint or {})
        if _path_in_scope(d.contract, in_scope, out_scope)
    ]
    lock_scope = asdict(scan_reentrancy_lock_scope(repo, scope))

    # The three correlation helpers below this function were reachable from
    # nothing but their own tests, so the custody / risky-dependency
    # cross-reference they perform — the only place in the phase where a
    # composability finding is tied back to "this file actually holds funds"
    # or "this view reads a Curve/Balancer slot" — never reached an artifact.
    # Fold them into the aggregate. (#3224)
    if value_flow is None:
        value_flow = _load_upstream(output_dir, "value-flow.json")
    if attack_surface is None:
        attack_surface = _load_upstream(output_dir, "attack-surface.json")
    correlations = _correlate(rva, tcm, ror, value_flow, attack_surface)

    def _sev(entries: list[dict], field: str, *vals: str) -> int:
        return sum(1 for e in entries if e.get(field) in vals)

    erc_high = _sev(erc_diff, "risk", "critical", "high")
    # Roll up by severity LEVEL, the same way for every detector. The old
    # ``critical`` sum added Permit2's *high* entries to everyone else's
    # *critical* ones and never looked at return-value or read-only-reentrancy
    # ``high`` at all, so a repo with 5 unchecked-transfer highs and 3
    # read-only-reentrancy highs reported "0" while a single Permit2 high
    # elsewhere reported "1". Token compatibility carries no severity and is
    # deliberately absent from both counters. (#3042)
    critical_count = (
        ror["summary"].get("critical", 0)
        + permit2["summary"].get("critical", 0)
        + integrations["summary"].get("critical", 0)
        + _sev(erc_diff, "risk", "critical")
    )
    high_count = (
        rva["summary"].get("high", 0)
        + ror["summary"].get("high", 0)
        + permit2["summary"].get("high", 0)
        + integrations["summary"].get("high", 0)
        + _sev(erc_diff, "risk", "high")
    )
    # ``highestSeverityCount`` means what its name says: how many findings sit
    # at the highest severity level actually present.
    highest = critical_count or high_count

    return {
        "returnValueAssumptions": rva,
        "tokenCompatibilityMatrix": tcm,
        "readOnlyReentrancy": ror,
        "permit2Usage": permit2,
        "integrationHazards": integrations,
        "ercComplianceDiff": erc_diff,
        "reentrancyLockScope": lock_scope,
        "correlations": correlations,
        # Per-sub-scan outcome, so `0` stops meaning three different things and
        # a checklist reconciliation can consume the field instead of inferring
        # a verdict from a count. (#3311)
        "outcomes": composability_outcomes(
            sources,
            permit2_count=permit2["summary"].get("total", 0),
            ro_reentrancy_count=ror["summary"].get("total", 0),
            integration_count=integrations["summary"].get("total", 0),
            erc_diff_count=len(erc_diff),
            integration_deps=len(
                (attack_surface or {}).get("dependencies") or [],
            ),
            fingerprint_ercs=len((fingerprint or {}).get("ercsDetected") or []),
        ),
        "summary": {
            "returnValueAssumptions": rva["summary"].get("total", 0),
            # Only functions with ≥1 unsafe check are gaps; a fully
            # token-safe protocol must report zero, not every analysed
            # function. (functionsAnalysed and fullyCompatible are both
            # computed over the full, non-truncated set.) (#945)
            # A function is "fully compatible" when every dimension is safe or
            # not applicable; one whose value leaves through an unfollowable
            # helper is neither compatible nor a confirmed gap, so it lands here
            # and is broken out as `tokenCompatibilityUndetermined`. (#3302)
            "tokenCompatibilityGaps": max(
                0,
                tcm["summary"].get("functionsAnalysed", 0)
                - tcm["summary"].get("fullyCompatible", 0),
            ),
            "tokenCompatibilityUndetermined": tcm["summary"].get("undetermined", 0),
            # False means no value-moving function was found at all — read it as
            # "nothing was examined", never as "no token risk". (#3302)
            "tokenCompatibilityExamined": tcm["summary"].get("examined", False),
            "readOnlyReentrancy": ror["summary"].get("total", 0),
            "permit2Usage": permit2["summary"].get("total", 0),
            "integrationHazards": integrations["summary"].get("total", 0),
            "ercComplianceIssues": len(erc_diff),
            "ercComplianceHighOrCritical": erc_high,
            "criticalCount": critical_count,
            "highCount": high_count,
            "highestSeverityCount": highest,
            # Correlation counts. These re-project findings the counters above
            # already cover, so they deliberately do NOT feed criticalCount /
            # highCount — that would count the same finding twice. (#3224)
            "manipulationSensitiveArithmetic": len(
                correlations["manipulationSensitiveArithmetic"]
            ),
            "custodyConfirmedArithmetic": sum(
                1 for e in correlations["manipulationSensitiveArithmetic"]
                if e["custodyConfirmed"]
            ),
            "dangerousTokenProperties": len(
                correlations["dangerousTokenProperties"]
            ),
            "readOnlyReentrancyExposed": sum(
                1 for e in correlations["readOnlyReentrancyExposure"]
                if e["hasExternalDepMatch"]
            ),
        },
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _load_upstream(output_dir: Path | None, name: str) -> dict | None:
    """Best-effort read of a sibling Phase-1 artifact the correlations need.

    Returns ``None`` — not ``{}`` — when the artifact is absent, unreadable or
    malformed, so the caller can tell "we have no custody/dependency data" from
    "the data says nothing". A missing upstream artifact degrades the
    correlation section; it never raises. The wrappers pass the
    ``p1_fingerprinting`` directory itself, but the audit-output root is
    accepted too so a caller does not have to know which. (#3224)
    """
    if output_dir is None:
        return None
    for path in (output_dir / name, output_dir / "p1_fingerprinting" / name):
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(errors="replace"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None
    return None


def _correlate(
    rva: dict,
    tcm: dict,
    ror: dict,
    value_flow: dict | None,
    attack_surface: dict | None,
) -> dict:
    """Cross-reference the sub-scan results against the sibling p1 artifacts.

    Custody is an *annotation* on findings that stand on their own (risky
    return handling, a dangerous token property), so those two lists are
    emitted either way and ``inputs.valueFlow`` records whether the
    ``custodyConfirmed`` / ``inCustody`` flags mean anything — without
    ``value-flow.json`` every flag is false, which must not be read as "no file
    holds funds".

    The read-only-reentrancy exposure list is different: its entire content
    beyond the surface map is the risky-dependency cross-reference, and with no
    ``attack-surface.json`` every view scores a uniform "medium" — a fabricated
    ranking that reads as a clean assessment. Withhold it with a reason instead
    of guessing. (#3224)
    """
    custody_ok = isinstance(value_flow, dict)
    deps_ok = isinstance(attack_surface, dict)

    notes: list[str] = []
    if not custody_ok:
        notes.append(
            "value-flow.json unavailable: custodyConfirmed/inCustody are "
            "undetermined, not 'this file holds no funds'"
        )
    if not deps_ok:
        notes.append(
            "attack-surface.json unavailable: read-only-reentrancy exposure "
            "scoring withheld rather than scored against zero dependencies"
        )

    return {
        "manipulationSensitiveArithmetic": find_manipulation_sensitive_arithmetic(
            rva, value_flow or {},
        ),
        "dangerousTokenProperties": find_token_compatibility_gaps(
            tcm, value_flow or {},
        ),
        "readOnlyReentrancyExposure": (
            score_ro_reentrancy_exposure(ror, attack_surface or {})
            if deps_ok else []
        ),
        "inputs": {"valueFlow": custody_ok, "attackSurface": deps_ok},
        "degraded": bool(notes),
        "notes": notes,
    }


def _count_by(
    items: Sequence[object], attr: str,
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        val = getattr(item, attr, "")
        counts[val] = counts.get(val, 0) + 1
    return counts


def _looks_like_path(entry: str) -> bool:
    """True when a scope entry names a file/directory rather than a contract.

    ``src/``, ``test/mocks/MockPool.sol`` and ``Pool.sol`` are paths; ``Vault``
    is a bare contract name. (#2651)
    """
    return "/" in entry or "\\" in entry or entry.endswith(".sol")


def _custody_paths(value_flow: dict) -> list[str]:
    """Repo-relative paths that hold value, per the value-flow scan.

    ``valueCustody.direct`` entries are *annotated*: ``_build_value_custody``
    appends bridge-custody files as ``"<path> (bridge custody: <signals>)"``
    (and the sibling lists use ``"<path> → <protocols>"`` / ``"<path>: <vars>"``),
    so a raw comparison never matched a bridge/lock-unlock contract — the very
    files whose whole purpose is custody were reported as not holding funds.
    Strip the annotation and drop empty entries. (#3045)
    """
    if not isinstance(value_flow, dict):
        return []
    custody = value_flow.get("valueCustody") or {}
    if not isinstance(custody, dict):
        return []
    raw = custody.get("direct") or []
    if not isinstance(raw, list):
        return []
    paths: list[str] = []
    for entry in raw:
        if not isinstance(entry, str):
            continue
        path = entry.split(" (")[0].split(" → ")[0].split(": ")[0].strip()
        if path:
            paths.append(path)
    return paths


def _same_file(a: str, b: str) -> bool:
    """True when two repo-relative paths denote the same file.

    Compares whole path components: ``src/Vault.sol`` matches ``Vault.sol`` but
    not ``src/MyVault.sol``, which a bare ``endswith`` did match. An empty
    string never matches — ``f.endswith("")`` is true for every path, so a
    single empty custody entry used to mark every finding custody-confirmed.
    (#3045)
    """
    if not a or not b:
        return False
    pa = PurePosixPath(a.replace("\\", "/")).parts
    pb = PurePosixPath(b.replace("\\", "/")).parts
    n = min(len(pa), len(pb))
    return bool(n) and pa[-n:] == pb[-n:]


# ---------------------------------------------------------------------------
# Analysis helpers — post-processing of composability/token/read-only data
# ---------------------------------------------------------------------------


def find_manipulation_sensitive_arithmetic(
    composability: dict,
    value_flow: dict,
) -> list[dict]:
    """Return return-value assumptions where arithmetic/control-flow handling
    is present in files that also hold direct custody of funds.

    Entries are sorted by risk descending (high before medium).  Each entry::

        {
            "file": str, "line": int, "externalCall": str,
            "returnHandling": str, "risk": str, "note": str,
            "custodyConfirmed": bool
        }
    """
    _SENSITIVE = {"arithmetic", "control-flow"}
    _RISKY = {"medium", "high"}
    # This helper consumes the *individual-scan* shape, where the key holds a
    # plain list of assumption dicts. If handed the aggregate shape — where
    # run_composability_scan nests {"returnValueAssumptions": [...], "summary":
    # {...}} under the same key — degrade to an empty result instead of
    # iterating dict keys and crashing on `str.get`. (#1818)
    assumptions = composability.get("returnValueAssumptions", [])
    if not isinstance(assumptions, list):
        assumptions = []
    custody_files = _custody_paths(value_flow)

    filtered: list[dict] = []
    for entry in assumptions:
        if entry.get("returnHandling") in _SENSITIVE and entry.get("risk") in _RISKY:
            f = entry.get("file", "")
            in_custody = any(_same_file(f, c) for c in custody_files)
            filtered.append({
                "file": f,
                "line": entry.get("line", 0),
                "externalCall": entry.get("externalCall", ""),
                "returnHandling": entry.get("returnHandling", ""),
                "risk": entry.get("risk", ""),
                "note": entry.get("note", ""),
                "custodyConfirmed": in_custody,
            })

    _RISK_ORDER = {"high": 0, "medium": 1, "low": 2}
    filtered.sort(
        key=lambda e: (_RISK_ORDER.get(e["risk"], 9), not e["custodyConfirmed"])
    )
    return filtered


def find_token_compatibility_gaps(
    token_compat: dict,
    value_flow: dict,
) -> list[dict]:
    """Return token-compatibility matrix entries with unsafe dangerous properties.

    Dangerous properties are those with direct exploit history:
    ``feeOnTransfer``, ``rebasing``, ``erc777Callback``.

    A property counts as dangerous only when its verdict is affirmatively
    ``unsafe``. A dimension the scan could not decide (``unknown`` — the value
    left through a library/helper) is reported under ``undeterminedProperties``
    instead, so "we found a bug here" stays distinct from "we could not look".
    Pre-#3302 rows carry no ``status``; their ``safe=False`` is read as
    ``unsafe``, which is how the bool always behaved.

    Each entry::

        {
            "function": str, "file": str,
            "dangerousProperties": [str],
            "undeterminedProperties": [str],
            "inCustody": bool
        }
    """
    _DANGEROUS = ("feeOnTransfer", "rebasing", "erc777Callback")
    # Individual-scan shape: the key holds a plain list. Guard against the
    # aggregate shape (a nested {"tokenCompatibilityMatrix": [...], "summary":
    # {...}} dict under the same key) so we degrade to empty rather than
    # iterating dict keys and crashing on `str.get`. (#1818)
    matrix = token_compat.get("tokenCompatibilityMatrix", [])
    if not isinstance(matrix, list):
        matrix = []
    # Annotation-stripped, component-wise custody match — see _custody_paths /
    # _same_file for what the raw `endswith` comparison got wrong. (#3045)
    custody_files = _custody_paths(value_flow)

    results: list[dict] = []
    for entry in matrix:
        dangerous: list[str] = []
        undetermined: list[str] = []
        for prop in _DANGEROUS:
            prop_data = entry.get(prop, {})
            if not isinstance(prop_data, dict):
                continue
            status = prop_data.get("status") or (
                "safe" if prop_data.get("safe", True) else "unsafe"
            )
            if status == "unsafe":
                dangerous.append(prop)
            elif status == "unknown":
                undetermined.append(prop)
        if not dangerous and not undetermined:
            continue
        f = entry.get("file", "")
        in_custody = any(_same_file(f, c) for c in custody_files)
        results.append({
            "function": entry.get("function", ""),
            "file": f,
            "dangerousProperties": dangerous,
            "undeterminedProperties": undetermined,
            "inCustody": in_custody,
        })

    return results


def score_ro_reentrancy_exposure(
    ro_reentrancy: dict,
    attack_surface: dict,
) -> list[dict]:
    """Cross-reference read-only reentrancy surfaces against risky dependencies.

    Dependencies historically vulnerable to read-only reentrancy (Curve,
    Balancer, Uniswap V3 via callbacks) elevate risk of in-scope view
    functions that read from shared storage slots.

    Each entry::

        {
            "viewFunction": str, "readsSlots": [str],
            "hasExternalDepMatch": bool,
            "matchedDeps": [str],
            "riskScore": "critical" | "high" | "medium"
        }
    """
    _RO_RE_KEYWORDS = frozenset({
        "read-only reentrancy", "virtual price", "reentrancy",
    })
    _HIGH_RISK_DEP_PREFIXES = ("curve", "balancer", "uniswap")

    def _dep_key(name: str) -> str:
        """First alphanumeric token, lowercased.

        ``uniswap-v3`` → ``uniswap``, ``@balancer-labs/v2`` → ``balancer``,
        ``Curve Finance`` → ``curve`` — so a dependency can be prefix-matched
        and correlated to a function by name.
        """
        for tok in re.split(r"[^a-z0-9]+", name.lower()):
            if tok:
                return tok
        return ""

    # Same aggregate-shape guard the two sibling helpers carry: this consumes
    # the *individual-scan* shape, where the key holds a plain list. Handed the
    # aggregate composability.json — where run_composability_scan nests
    # {"readOnlyReentrancy": [...], "summary": {...}} under the same key — the
    # loop bound `entry` to a dict KEY and crashed on `str.get`. Degrade to an
    # empty result instead. (#2986, #1818)
    view_entries = ro_reentrancy.get("readOnlyReentrancy", [])
    if not isinstance(view_entries, list):
        view_entries = []
    deps = attack_surface.get("dependencies", [])
    if not isinstance(deps, list):
        deps = []

    # Find deps with read-only reentrancy / virtual price bug families, or a
    # high-risk protocol family. Prefix-match so "uniswap-v3" / "curve-fi"
    # match despite the version suffix. (#907)
    risky_dep_names: list[str] = []
    for dep in deps:
        dep_name = dep.get("name", "")
        bug_families: list[str] = [bf.lower() for bf in dep.get("bugFamilies", [])]
        has_ror = any(
            any(kw in bf for kw in _RO_RE_KEYWORDS)
            for bf in bug_families
        )
        key = _dep_key(dep_name)
        is_high_risk = any(key.startswith(p) for p in _HIGH_RISK_DEP_PREFIXES)
        if dep_name.strip() and (has_ror or is_high_risk):
            risky_dep_names.append(dep_name)

    _RISK_ORDER = {"critical": 0, "high": 1, "medium": 2}
    results: list[dict] = []
    for entry in view_entries:
        func = entry.get("viewFunction", "")
        slots = entry.get("readsSlots", [])
        note = entry.get("note", "")
        # Correlate risky deps to THIS function: match only when the dep's
        # name-key appears in the function name, its read slots, or its note.
        # An unrelated view is no longer stamped critical merely because a
        # risky dependency exists somewhere else in the project. (#907)
        haystack = " ".join([func, note, *slots]).lower()
        matched = [
            d for d in risky_dep_names
            if (dk := _dep_key(d)) and dk in haystack
        ]
        has_match = bool(matched)
        # Count distinct risk *families*, not raw dep names: `uniswap-v2` and
        # `uniswap-v3` both key to "uniswap" (one risk family), so two versions
        # of a single protocol must not escalate a view to "critical" — only
        # two genuinely different families do. (#1818)
        if len({_dep_key(d) for d in matched}) >= 2:
            risk = "critical"
        elif has_match:
            risk = "high"
        else:
            risk = "medium"

        results.append({
            "viewFunction": func,
            "readsSlots": slots,
            "hasExternalDepMatch": has_match,
            "matchedDeps": matched,
            "riskScore": risk,
        })

    results.sort(key=lambda e: _RISK_ORDER.get(e["riskScore"], 9))
    return results


# ── precondition outcomes: notApplicable ≠ clean ≠ findings (#3311) ──────
#
# Three composability sub-scans reported `0` on Connext. Those zeros were very
# likely correct — the target has no Permit2 integration and no public view
# deriving a value from balances. But the artifact could not distinguish that
# from "examined and found nothing wrong", and neither from "failed to look",
# which is the failure mode behind four silently-dead analyzers.
#
# A reviewer reconciling the phase checklist sees `0` and records the tool as
# *run, clean*. The honest record is *not applicable — no such surface*.

#: A Permit2 integration: the canonical address, the interface, or a
#: signature-transfer selector.
_PERMIT2_PRECONDITION = re.compile(
    r"\bIPermit2\b|\bpermit2\b|\bpermitTransferFrom\b|\bAllowanceTransfer\b"
    r"|0x000000000022D473030F116dDEE9F6B43aC78BA3",
    re.IGNORECASE,
)
#: The read-only-reentrancy precondition: a view function deriving a value from
#: a balance or a reserve — without one there is no stale read to make.
_RO_REENTRANCY_PRECONDITION = re.compile(
    r"\bfunction\s+\w+\s*\([^)]*\)[^{;]*\bview\b[^{;]*\{[^}]*"
    r"(?:balanceOf|address\(this\)\.balance|getReserves|totalSupply|"
    r"get_virtual_price|totalAssets)",
    re.DOTALL,
)


def _precondition_present(sources: list[tuple[str, str]], rx: re.Pattern) -> bool:
    return any(rx.search(text) for _rel, text in sources)


def scan_outcome(
    *,
    precondition: bool,
    finding_count: int,
    reason: str,
) -> dict:
    """The three distinguishable outcomes of a precondition-gated sub-scan.

    ``notApplicable`` — the precondition is absent, so there was nothing to
    examine and a zero is not a verdict. ``clean`` — the surface exists, was
    examined, and nothing was found. ``findings`` — the surface exists and
    something was found. An integer alone collapses the first two, which is how
    "we did not look" comes to read as "we looked and it was fine". (#3311)
    """
    if not precondition:
        return {
            "outcome": "notApplicable",
            "reason": reason,
            "count": 0,
            "examined": False,
        }
    return {
        "outcome": "findings" if finding_count else "clean",
        "reason": "",
        "count": finding_count,
        "examined": True,
    }


def composability_outcomes(
    sources: list[tuple[str, str]],
    *,
    permit2_count: int,
    ro_reentrancy_count: int,
    integration_count: int,
    erc_diff_count: int,
    integration_deps: int,
    fingerprint_ercs: int,
) -> dict:
    """Per-sub-scan outcome, so a checklist can consume the field directly.

    The precondition each scan needs is already computable — a Permit2
    import/selector, a balance-derived view, a versioned dependency, a detected
    standard — so this is a presentational fix over facts the pipeline has.
    """
    return {
        "permit2Usage": scan_outcome(
            precondition=_precondition_present(sources, _PERMIT2_PRECONDITION),
            finding_count=permit2_count,
            reason="no Permit2 import, interface or signature-transfer selector "
                   "in the in-scope sources, so there is no Permit2 surface to "
                   "examine",
        ),
        "readOnlyReentrancy": scan_outcome(
            precondition=_precondition_present(
                sources, _RO_REENTRANCY_PRECONDITION,
            ),
            finding_count=ro_reentrancy_count,
            reason="no public view derives a value from a balance/reserve. "
                   "Without one there is no stale read for a read-only "
                   "reentrancy to exploit",
        ),
        "integrationHazards": scan_outcome(
            precondition=integration_deps > 0,
            finding_count=integration_count,
            reason="no versioned external dependency was identified, so there "
                   "is no integration to check a version hazard against",
        ),
        "ercComplianceDiff": scan_outcome(
            precondition=fingerprint_ercs > 0,
            finding_count=erc_diff_count,
            reason="no ERC/token standard was detected on this target, so there "
                   "is no declared standard to diff the implementation against",
        ),
    }
