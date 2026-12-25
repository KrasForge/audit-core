"""Phase 3 - Aggregate scan runner.

Runs every source-level detector pass in one shot: the repo's Solidity is
gathered once and fed to each pass's uniform findings entry point, and every
pass contributes one named ``StaticAnalysisRun`` to a single
``static-analysis.json``. Reentrancy graph analysis and the external
static-analyzer wrappers are run separately, not here.
"""

from __future__ import annotations

import logging
import time
from dataclasses import asdict
from importlib import import_module
from pathlib import Path

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

from ._sa_merge import merge_runs

_logger = logging.getLogger(__name__)

_BASE = "audit_core.phases.p3_automated_triage."

# (run tool name, module, findings function). Order is stable and deterministic.
_PASSES: tuple[tuple[str, str, str], ...] = (
    ("oracle-scan", "oracle_scan", "scan_findings"),
    ("arithmetic-scan", "arithmetic_scan", "scan_findings"),
    ("access-scan", "access_scan", "scan_findings"),
    ("proxy-scan", "proxy_scan", "scan_findings"),
    ("dos-scan", "dos_scan", "scan_findings"),
    ("mev-scan", "mev_scan", "scan_findings"),
    ("slippage-scan", "slippage_scan", "scan_findings"),
    ("lowlevel-scan", "lowlevel_scan", "scan_findings"),
    ("randomness-scan", "randomness_scan", "scan_findings"),
    ("vrf-scan", "vrf_scan", "scan_findings"),
    ("vault-scan", "vault_scan", "scan_findings"),
    ("governance-scan", "governance_scan", "scan_findings"),
    ("bridge-scan", "bridge_scan", "scan_findings"),
    ("gas-scan", "gas_scan", "scan_findings"),
    ("validation-scan", "validation_scan", "scan_findings"),
    ("nft-scan", "nft_scan", "scan_findings"),
    ("emergency-scan", "emergency_scan", "scan_findings"),
    ("ethvalue-scan", "ethvalue_scan", "scan_findings"),
    ("storage-scan", "storage_scan", "scan_findings"),
    ("storage-copy-scan", "storage_copy_scan", "scan_findings"),
    ("slot-alias-scan", "slot_alias_scan", "scan_findings"),
    ("encoding-scan", "encoding_scan", "scan_findings"),
    ("balance-scan", "balance_scan", "scan_findings"),
    ("oracle-guard-scan", "oracle_guard_scan", "scan_findings"),
    ("account-compat-scan", "account_compat_scan", "scan_findings"),
    ("rounding-scan", "rounding_scan", "scan_findings"),
    ("token-scan", "token_signature_scan", "token_findings"),
    ("signature-scan", "token_signature_scan", "signature_findings"),
    ("hook-scan", "hook_scan", "scan_findings"),
    ("eip7702-scan", "eip7702_scan", "scan_findings"),
    ("aa-scan", "aa_scan", "scan_findings"),
    ("async-vault-scan", "async_vault_scan", "scan_findings"),
    ("restaking-scan", "restaking_scan", "scan_findings"),
    ("intent-scan", "intent_scan", "scan_findings"),
    ("modular-account-scan", "modular_account_scan", "scan_findings"),
    ("tba-scan", "tba_scan", "scan_findings"),
    ("account-sig-scan", "account_sig_scan", "scan_findings"),
    ("xerc20-scan", "xerc20_scan", "scan_findings"),
    ("aa-ext-scan", "aa_ext_scan", "scan_findings"),
    ("erc3009-scan", "erc3009_scan", "scan_findings"),
    ("erc2771-scan", "erc2771_scan", "scan_findings"),
    ("permit-scan", "permit_scan", "scan_findings"),
    ("token-standard-scan", "token_standard_scan", "scan_findings"),
    ("checkpoint-scan", "checkpoint_scan", "scan_findings"),
    ("transient-scan", "transient_scan", "scan_findings"),
    ("safe-module-scan", "safe_module_scan", "scan_findings"),
    ("attested-settlement-scan", "attested_settlement_scan", "scan_findings"),
    ("precompile-crypto-scan", "precompile_crypto_scan", "scan_findings"),
    ("fiat-shamir-scan", "fiat_shamir_scan", "scan_findings"),
    ("circom-scan", "circom_scan", "scan_findings"),
    ("l2-scan", "l2_scan", "scan_findings"),
    ("accrual-scan", "accrual_scan", "scan_findings"),
    ("callback-auth-scan", "callback_auth_scan", "scan_findings"),
    ("blob-scan", "blob_scan", "scan_findings"),
)
#: Passes taken out of the default sweep because ``audit-core attribution`` or
#: static noise/redundancy analysis found zero yield or overlap with a higher-
#: signal pass. (AUDIT-208) Still run by name, by the detector benchmark, and
#: when a Phase 9 fix is re-checked. Nobody owes one: ``phase_status`` settles
#: it as N/A with the reason given in :data:`DEMOTED`.
_DEMOTED_PASSES: tuple[tuple[str, str, str], ...] = (
    ("pragma-scan", "pragma_scan", "scan_findings"),
    ("unicode-scan", "unicode_scan", "scan_findings"),
    ("identifier-scan", "identifier_scan", "scan_findings"),
    ("erc20-scan", "erc20_scan", "scan_findings"),
    ("gasparam-scan", "gasparam_scan", "scan_findings"),
    ("context-hazard-scan", "context_hazard_scan", "scan_findings"),
    ("selfdestruct-scan", "selfdestruct_scan", "scan_findings"),
    ("array-length-scan", "array_length_scan", "scan_findings"),
    ("codeless-call-scan", "codeless_call_scan", "scan_findings"),
    ("stuck-value-scan", "stuck_value_scan", "scan_findings"),
    ("erc777-scan", "erc777_scan", "scan_findings"),
)

#: tool → the measurement that demoted it. Dated, because the way back in is a
#: newer measurement.
DEMOTED: dict[str, str] = {
    "pragma-scan": (
        "2026-12: 1981 hits over 26 engagements, 2 rated findings nearby where "
        "chance predicts 20, and no rated finding about a pragma or compiler version"
    ),
    "unicode-scan": (
        "2026-12: purely lexical Trojan-Source/zero-width check (unexercised by "
        "realistic Solidity contracts, zero audit yield); kept opt-in by name"
    ),
    "identifier-scan": (
        "2026-12: purely lexical parameter-shadowing (already warned by solc) and "
        "homoglyph check with zero audit yield; kept opt-in by name"
    ),
    "erc20-scan": (
        "2026-12: redundant with token-scan (ERC-20 return-value safety is already "
        "covered by token_signature_scan); kept opt-in by name"
    ),
    "gasparam-scan": (
        "2026-12: redundant with gas-scan (fixed-gas stipend coverage overlaps "
        "gas-scan with noisy hardcoded-gas heuristics); kept opt-in by name"
    ),
    "context-hazard-scan": (
        "2026-12: low-yield latent-context heuristics (proxy immutables overlap "
        "proxy-scan; tx.gasprice branches rarely exploitable); kept opt-in by name"
    ),
    "selfdestruct-scan": (
        "2026-12: EIP-6780 deprecated SELFDESTRUCT post-Dencun (zero yield on "
        "modern Solidity targets); kept opt-in by name"
    ),
    "array-length-scan": (
        "2026-12: redundant parallel-array length heuristic overlapping "
        "validation-scan and nft-scan; kept opt-in by name"
    ),
    "codeless-call-scan": (
        "2026-12: noisy extcodesize/code.length heuristic with zero yield in "
        "default sweep; kept opt-in by name"
    ),
    "stuck-value-scan": (
        "2026-12: redundant with ethvalue-scan (sink-with-no-drain already pinned "
        "by ethvalue-scan and negative_space); kept opt-in by name"
    ),
    "erc777-scan": (
        "2026-12: deprecated ERC-777 hook-reentrancy heuristic (generic reentrancy "
        "pass already covers callback reentrancy); kept opt-in by name"
    ),
}

# NOTE: a few source-level detectors expose scan_findings() but are deliberately
# NOT in _PASSES, so the aggregate stays a zero-false-positive vulnerability
# sweep (see tests/test_evm_precision.py, #746):
#   * vyper_scan          — scans .vy sources the Solidity gatherer never collects
#   * code_hygiene_scan   — informational hygiene (magic numbers, evaluation
#   * process_defect_scan   order, missing NatSpec); fires on clean idiomatic
#                           code, so it is an opt-in standalone pass, not part of
#                           the curated aggregate.
#   * pause_coverage_scan — advisory: a permissionless value path a Pausable
#                           contract does not pause is often intentional (letting
#                           users withdraw their own funds while paused is a
#                           deliberate design), which is indistinguishable at the
#                           source level from a forgotten guard; opt-in standalone.
#   * spec_conformance_scan — diffs the implementation against a reconstructed
#                           intended policy; without that policy it has no ground
#                           truth, so it is advisory and opt-in.
#   * conservation_scan   — sound-analysis passes (semantics track, ADR-006 G2/G3):
#   * effect_scan           they classify proven-safe / violable / unknown and emit
#                           the violable+unknown set as review leads for p3/p4, not
#                           zero-FP confirmed vulns; opt-in standalone, folded in
#                           via fold_into_static_analysis rather than the aggregate.
#   * taint_scan          — inter-procedural source-to-sink reachability, run on
#                           demand rather than in the sweep.
#   * interval_scan       — semantics-track abstract interpretation (K2): its
#                           verdicts are proven-safe / violable / unknown over an
#                           interval domain, and an "unknown" folded into the
#                           curated aggregate would read as a confirmed vuln.
#                           Opt-in standalone, like conservation_scan /
#                           effect_scan. (#3080) Runnable on demand as
#                           `audit-core interval-scan` / `mcp interval_scan`
#                           (registered in _SCAN_SPECS / _SCAN_TOOL_SPECS,
#                           deliberately absent from _PASSES); its scan_findings
#                           reports only the violable+silent wrap sites, so the
#                           standalone run stays zero-FP.
# This list had drifted to four entries while six detectors were excluded, and
# docs/pipeline/phases.md repeated the short version. (#2668) It then drifted again:
# conservation_scan and effect_scan were pinned in the guard's allowlist but never
# named here, and the closing pointer cited a test name that exists nowhere in the
# repo — so the comment an auditor reads as the source of truth for the curated
# boundary was both incomplete and unverifiable. (#2739)
# tests/test_scan_all.py::test_scan_findings_modules_registration_is_accounted_for
# pins this exclusion set; test_passes_exclusion_note_matches_the_pinned_allowlist
# keeps this NOTE in step with it.


#: Passes whose corpus is the target's ZK circuits rather than its Solidity.
#: :func:`run_findings` hands them only the circuit rows and every other pass
#: only the rest, so adding circuit text to the gathered corpus cannot reach a
#: detector whose regexes were written for Solidity (the reason #3703 kept the
#: circuit enumerator a sibling of ``iter_source_paths``). (#3705)
_CIRCUIT_PASSES: frozenset[str] = frozenset({"circom-scan"})
_CIRCUIT_SUFFIXES: tuple[str, ...] = (".circom",)


def _is_circuit(row: object) -> bool:
    return (isinstance(row, (list, tuple)) and len(row) == 2
            and str(row[0]).endswith(_CIRCUIT_SUFFIXES))


def registered_tools() -> list[str]:
    """The run tool names produced by an aggregate scan, in order."""
    return [tool for tool, _mod, _fn in _PASSES]


def run_findings(
    sources: list[tuple[str, str]],
    *,
    include_demoted: bool = False,
    seconds: dict[str, float] | None = None,
) -> list[tuple[str, list[StaticAnalysisFinding]]]:
    """Run every registered pass over pre-gathered sources.

    *include_demoted* adds :data:`_DEMOTED_PASSES`. *seconds*, when given, is
    filled with what each pass cost.

    Each pass is isolated: honouring the graceful-degradation contract, a pass
    that raises (a bad import, or an internal crash on a malformed source) is
    logged and degrades to an empty run rather than aborting the whole
    aggregate, so the remaining passes still contribute their findings and the
    one-entry-per-pass shape is preserved.

    *sources* may mix Solidity and circuit rows; each pass sees only its own
    corpus (:data:`_CIRCUIT_PASSES`). A Solidity-only list — every caller
    before #3705 — reaches the Solidity passes byte-identically.
    """
    rows = list(sources or [])
    circuits = [r for r in rows if _is_circuit(r)]
    solidity = [r for r in rows if not _is_circuit(r)]
    results: list[tuple[str, list[StaticAnalysisFinding]]] = []
    for tool, mod, fn in _PASSES + (_DEMOTED_PASSES if include_demoted else ()):
        started = time.monotonic()
        try:
            func = getattr(import_module(_BASE + mod), fn)
            findings = func(circuits if tool in _CIRCUIT_PASSES else solidity)
        except Exception as exc:  # noqa: BLE001 - one bad pass must not sink the rest
            _logger.warning("[scan-all] pass %s failed, skipping: %s", tool, exc)
            findings = []
        if seconds is not None:
            seconds[tool] = time.monotonic() - started
        results.append((tool, findings))
    return results


def scan_repo(
    repo: Path, scope: dict | None = None, *,
    seconds: dict[str, float] | None = None,
) -> list[tuple[str, list[StaticAnalysisFinding]]]:
    """Run every registered pass over the repo's IN-SCOPE sources. (#3723)

    *scope* is the engagement's ``scope.json``. Without it this called
    ``gather_sources(repo)`` bare, and ``gather_sources`` applies only a
    directory-name heuristic over ``src/`` + ``contracts/`` -- it treats
    ``scope.inScope`` as a widener that rescues a file from that heuristic, and
    has no exclusion rule at all. So a contract sitting in the same directory as
    the audited ones but absent from ``inScope`` was scanned by all 64
    detectors: on the reported run 67 of 174 findings (38%) were about
    `contracts/flux.sol`, `dam.sol`, `market.sol` and `marketV2.sol`, every one
    of which the engagement lists in ``outOfScope``.

    The filter is :func:`~audit_core.sol_scope.out_of_scope_finding`, the same
    predicate the artefact write applies to the findings, so this cannot drop a
    source whose findings would have been kept -- it only stops the detectors
    spending a pass on code whose output is discarded downstream. Passing no
    scope keeps the previous corpus exactly.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import (
        gather_circuit_sources,
        gather_sources,
    )
    from audit_core.sol_scope import out_of_scope_finding

    sources = [
        (rel, text) for rel, text in gather_sources(Path(repo), scope)
        if not out_of_scope_finding(rel, scope)
    ]
    # The circuit corpus rides along for the circuit passes only; run_findings
    # partitions it back out, so no Solidity pass sees a `.circom` row. (#3705)
    sources += [
        (rel, text) for rel, text in gather_circuit_sources(Path(repo))
        if str(rel).endswith(_CIRCUIT_SUFFIXES)
        and not out_of_scope_finding(rel, scope)
    ]
    return run_findings(sources, seconds=seconds)


def fold_into_static_analysis(
    existing: dict | None,
    results: list[tuple[str, list[StaticAnalysisFinding]]],
    repo: Path | None = None,
) -> dict:
    """Fold one run per pass into a static-analysis artefact dict.

    Rows are keyed by ``tool`` and *replaced*, not appended: the previous
    append-only behaviour stacked a duplicate row on every re-run, so recovering
    from an overwrite by re-running the aggregate inflated the array (74 → 85 → 90)
    and double-counted those detectors' findings downstream. (#3290)
    """
    from ._sa_merge import annotate_source_coverage

    data = dict(existing) if existing else StaticAnalysis().to_dict()
    incoming = [
        asdict(StaticAnalysisRun(
            tool=tool, command=f"audit-core {tool}",
            pathFilters=[], findings=findings))
        for tool, findings in results
    ]
    data["runs"] = merge_runs(data.get("runs"), annotate_source_coverage(incoming, repo))
    return data
