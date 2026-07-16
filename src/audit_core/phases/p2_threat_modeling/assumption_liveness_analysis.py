"""Phase 2.9 — Assumption Liveness Analysis.

Detect operational, liveness, and weird-assumption failures in smart-contract
protocols.  Build an assumption ledger and generate scenarios caused not by
direct exploitation but by neglected environment assumptions, low-traffic
conditions, operator behavior, partial participation, stale state, restore
costs, or recovery friction.
"""
from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Sequence
from pathlib import Path

from audit_core.models import (
    AssumptionLedgerRow,
    AssumptionLivenessInput,
    AssumptionLivenessReport,
    LivenessScenario,
    OperationalBurden,
    RecoveryPath,
)

PHASE = "2.9"

_logger = logging.getLogger(__name__)


def _log(msg: str) -> None:
    _logger.info("[assumption-liveness] %s", msg)


# ── Dependency type classification ───────────────────────────────────

_DEP_KEYWORDS: dict[str, list[str]] = {
    "environment": ["gas", "block", "chain", "rpc", "network", "evm", "fork"],
    "config": ["config", "parameter", "setting", "threshold", "limit", "flag"],
    "external-actor": ["oracle", "keeper", "relayer", "executor", "verifier",
                       "validator", "operator", "sequencer", "dvn"],
    "timing": ["time", "deadline", "expir", "timeout", "epoch", "slot",
               "archiv", "restor", "stale", "ttl", "delay"],
    "fee": ["fee", "gas", "rent", "cost", "price", "premium", "bounty", "tip"],
}

# Ordered most-severe first: `_classify_impact` returns the FIRST class whose
# keywords hit, so exploitability must precede operational-friction — otherwise
# the ubiquitous privileged-actor words (admin/governance/upgrade/migrate)
# shadow the theft verbs and "governance can bypass the timelock and drain the
# treasury" is mislabelled operational-friction, which also suppresses the
# expensive-recovery scenario that value-at-risk assumption should raise.
_IMPACT_KEYWORDS: dict[str, list[str]] = {
    "exploitability": ["drain", "steal", "extract", "manipulat", "spoof",
                       "bypass", "escalat"],
    # "blocked"/"blocks" (protocol is blocked) — NOT bare "block", which
    # greedily matched "block.timestamp", "block production", and weird-erc20
    # "blocklisting", mislabelling timestamp/MEV assumptions as liveness. (#982)
    # "dead"/"locked" are matched word-anchored (see _WORD_ANCHORED) so they no
    # longer greedily match "deadline"/"unlocked" the same way. (#1834)
    "liveness-failure": ["stuck", "halt", "blocked", "blocks", "freeze",
                          "pause", "stop", "unavailable", "dead", "locked"],
    "operational-friction": ["manual", "operator", "admin", "governance",
                             "upgrade", "migrate"],
    "ux-degradation": ["delay", "slow", "wait", "retry", "confus", "unexpected"],
}


# Keywords that must match as whole words, not bare substrings — otherwise they
# greedily mislabel larger words (the class of bug #982 fixed for "block"):
# "dead" ⊂ "deadline", "locked" ⊂ "unlocked", "log" ⊂ "logic"/"backlog",
# "event" ⊂ "prevent", "chain" ⊂ "chainlink", "ttl" ⊂ "settlement". Anchored
# with \b…\b so only the standalone word (and its common inflections) matches.
# Stem keywords (e.g. "expir", "manipulat", "archiv") stay plain substrings. (#1834)
_WORD_ANCHORED: dict[str, re.Pattern[str]] = {
    "dead": re.compile(r"\bdead(?:lock(?:ed|s|ing)?|man)?\b"),
    "locked": re.compile(r"\block(ed|s)?\b"),
    "log": re.compile(r"\blog(s|ged|ging|ger)?\b"),
    "event": re.compile(r"\bevent(s)?\b"),
    "chain": re.compile(r"\bchain(s)?\b"),
    "ttl": re.compile(r"\bttl\b"),
}


def _kw_hit(low: str, kw: str) -> bool:
    """Keyword membership test — word-anchored for keywords in _WORD_ANCHORED.

    ``low`` must already be lower-cased. Keeps the cheap ``in`` test for stem
    keywords while anchoring whole-word keywords that would otherwise greedily
    match a larger enclosing word.
    """
    pat = _WORD_ANCHORED.get(kw)
    if pat is not None:
        return pat.search(low) is not None
    return kw in low


def _classify_dependency(stmt: str) -> str:
    low = stmt.lower()
    for dep_type, kws in _DEP_KEYWORDS.items():
        if any(_kw_hit(low, k) for k in kws):
            return dep_type
    return "unknown"


def _classify_impact(stmt: str) -> str:
    low = stmt.lower()
    for cls, kws in _IMPACT_KEYWORDS.items():
        if any(_kw_hit(low, k) for k in kws):
            return cls
    return "operational-friction"


def _classify_detectability(stmt: str) -> str:
    low = stmt.lower()
    if any(_kw_hit(low, k) for k in ("monitor", "alert", "log", "event", "emit")):
        return "observable"
    if any(_kw_hit(low, k) for k in ("silent", "gradual", "slow", "accumulat")):
        return "hard-to-detect"
    return "moderate"


def _classify_recoverability(stmt: str) -> str:
    low = stmt.lower()
    if any(k in low for k in ("irrecoverab", "permanent", "irreversi")):
        return "irrecoverable"
    if any(k in low for k in ("manual", "admin", "owner", "governance", "privilege")):
        return "privileged-recovery"
    if any(k in low for k in ("auto", "retry", "permissionless", "self-heal")):
        return "permissionless-recovery"
    return "uncertain"


# ── Assumption ledger builder ────────────────────────────────────────

_SOURCE_MAP = {
    "manualAssumptions": "manual",
    "environmentAssumptions": "environment",
    "configDependencies": "config",
    "externalActorAssumptions": "external-actor",
    "timingAssumptions": "timing",
    "feeAssumptions": "fee",
}


def build_ledger(inp: AssumptionLivenessInput) -> list[AssumptionLedgerRow]:
    """Construct the assumption ledger from all input sources."""
    rows: list[AssumptionLedgerRow] = []
    counter = 0
    for field_name, source_label in _SOURCE_MAP.items():
        stmts: list[str] = getattr(inp, field_name, [])
        for stmt in stmts:
            if not stmt.strip():
                continue
            counter += 1
            aid = f"A-{counter:03d}"
            dep_type = _classify_dependency(stmt)
            impact = _classify_impact(stmt)
            detectability = _classify_detectability(stmt)
            recoverability = _classify_recoverability(stmt)
            permissionless = recoverability == "permissionless-recovery"
            owner = _infer_owner(stmt, dep_type)
            what_breaks = _infer_what_breaks(stmt, impact)
            who_pays = _infer_who_pays(stmt, permissionless)
            status = inp.annotations.get(f"{aid}:status",
                     inp.annotations.get(f"{stmt}:status", "unverified"))
            rows.append(AssumptionLedgerRow(
                id=aid,
                statement=stmt,
                owner=owner,
                dependencyType=dep_type if dep_type != "unknown" else source_label,
                whatBreaksIfFalse=what_breaks,
                detectability=detectability,
                recoverability=recoverability,
                permissionlessRecovery=permissionless,
                whoPaysRecoveryCost=who_pays,
                impactClass=impact,
                status=status,
                source=source_label,
            ))
    return rows


def _infer_owner(stmt: str, dep_type: str) -> str:
    low = stmt.lower()
    if any(k in low for k in ("oracle", "price feed", "chainlink")):
        return "oracle-provider"
    if any(k in low for k in ("operator", "admin", "owner", "deployer")):
        return "protocol-operator"
    if any(k in low for k in ("relayer", "executor", "keeper", "dvn")):
        return "infrastructure-provider"
    if any(k in low for k in ("validator", "verifier", "sequencer")):
        return "network-participant"
    if any(k in low for k in ("user", "sender", "receiver")):
        return "end-user"
    _DEP_TO_OWNER = {
        "environment": "network",
        "config": "protocol-operator",
        "external-actor": "infrastructure-provider",
        "timing": "protocol-operator",
        "fee": "network",
    }
    return _DEP_TO_OWNER.get(dep_type, "unspecified")


def _infer_what_breaks(stmt: str, impact: str) -> str:
    low = stmt.lower()
    if "price" in low or "oracle" in low:
        return "Stale or manipulated price data leads to incorrect valuations"
    if "gas" in low or "fee" in low:
        return "Transactions fail or become uneconomical"
    if "relayer" in low or "executor" in low or "keeper" in low:
        return "Pending operations never executed; messages stuck"
    if "quorum" in low or "verifier" in low or "dvn" in low:
        return "Verification stalls; messages cannot be confirmed"
    if "config" in low:
        return "Protocol behavior changes unexpectedly"
    if "time" in low or "deadline" in low or "expir" in low:
        return "Time-sensitive operations fail or produce stale results"
    _IMPACT_BREAK = {
        "liveness-failure": "Protocol halts or becomes unusable",
        "operational-friction": "Manual intervention required to restore service",
        "ux-degradation": "User experience degraded; delays or confusion",
        "exploitability": "Funds or access at risk",
    }
    return _IMPACT_BREAK.get(impact, "Uncertain operational impact")


def _infer_who_pays(stmt: str, permissionless: bool) -> str:
    low = stmt.lower()
    if permissionless:
        if "gas" in low or "fee" in low:
            return "caller (gas costs)"
        return "anyone (permissionless)"
    if any(k in low for k in ("owner", "admin", "operator", "governance")):
        return "protocol-operator"
    if any(k in low for k in ("user", "sender")):
        return "end-user"
    return "protocol-operator (likely)"


# ── Prior-phase artifact import ──────────────────────────────────────


def import_assumptions_from_artifacts(
    artifact_paths: Sequence[str | Path],
) -> list[str]:
    """Extract assumption strings from prior audit phase JSON artefacts.

    Looks for 'assumptions', 'assumption', 'environmentNotes', and
    'configDependencies' keys in each artifact file.
    """
    extracted: list[str] = []
    _KEYS = ("assumptions", "assumption", "environmentNotes",
             "configDependencies", "externalDependencies",
             "timingAssumptions", "feeAssumptions")
    for p in artifact_paths:
        path = Path(p)
        if not path.is_file():
            _log(f"Artifact not found: {path}")
            continue
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            _log(f"Cannot parse artifact: {path}")
            continue
        if not isinstance(data, dict):
            # A valid JSON whose top level is a list/number/string has no keys
            # to read; skip it rather than crash on data.get(). (#1001)
            _log(f"Artifact is not a JSON object, skipping: {path}")
            continue
        for key in _KEYS:
            val = data.get(key)
            if isinstance(val, list):
                extracted.extend(str(v) for v in val if v)
            elif isinstance(val, str) and val:
                extracted.append(val)
    return extracted


# ── Scenario generators ──────────────────────────────────────────────

_ScenarioGen = Callable[
    [list[AssumptionLedgerRow], AssumptionLivenessInput],
    list[LivenessScenario],
]
_SCENARIO_GENERATORS: list[_ScenarioGen] = []


def _register_gen(fn: _ScenarioGen) -> _ScenarioGen:
    _SCENARIO_GENERATORS.append(fn)
    return fn


@_register_gen
def _gen_no_traffic(
    ledger: list[AssumptionLedgerRow],
    inp: AssumptionLivenessInput,
) -> list[LivenessScenario]:
    """No traffic for extended period — stale state accumulates."""
    triggered = [r.id for r in ledger if any(
        k in r.statement.lower()
        for k in ("traffic", "activity", "throughput", "volume", "idle")
    )]
    if not triggered and not _has_timing(ledger):
        return []
    if not triggered:
        triggered = [r.id for r in ledger if r.dependencyType in ("timing", "environment")][:1]
    if not triggered:
        return []
    return [LivenessScenario(
        id="no-traffic-extended",
        title="No traffic for extended period",
        triggeringAssumptions=triggered,
        symptoms=["Stale cached values", "Expired authorizations not refreshed",
                   "Accumulated dust or pending state"],
        impactClass="liveness-failure",
        category="low-traffic",
        severity="medium",
        recoveryPath=RecoveryPath(
            id="rp-no-traffic", description="Send heartbeat or poke transaction",
            permissionless=True, estimatedCost="low (gas only)",
            steps=["Send poke/heartbeat tx to refresh state"],
        ),
        operationalBurden=OperationalBurden(
            operatorActions=["Monitor for staleness", "Set up heartbeat job"],
            monitoringHooks=["lastActivityTimestamp check"],
        ),
        recommendedTests=["Advance block.timestamp by 30 days; call core functions; "
                          "verify no revert or stale output"],
        mitigationNote="Protocol should handle long idle periods gracefully",
    )]


def _has_timing(ledger: list[AssumptionLedgerRow]) -> bool:
    return any(r.dependencyType == "timing" for r in ledger)


@_register_gen
def _gen_partial_verifier(
    ledger: list[AssumptionLedgerRow],
    inp: AssumptionLivenessInput,
) -> list[LivenessScenario]:
    """Partial verifier / DVN participation below quorum."""
    triggered = [r.id for r in ledger if any(
        k in r.statement.lower()
        for k in ("verifier", "dvn", "quorum", "validator", "signer")
    )]
    if not triggered:
        return []
    return [LivenessScenario(
        id="partial-verifier-participation",
        title="Partial verifier participation below quorum",
        triggeringAssumptions=triggered,
        symptoms=["Messages cannot be verified", "Delivery stalls",
                   "Pending queue grows unboundedly"],
        impactClass="liveness-failure",
        category="partial-participation",
        severity="high",
        recoveryPath=RecoveryPath(
            id="rp-partial-verifier",
            description="Wait for verifiers to come back online or reconfigure quorum",
            permissionless=False, requiredRole="protocol-operator",
            estimatedCost="moderate (governance + config tx)",
            steps=["Assess which verifiers are offline",
                   "Reconfigure quorum threshold if allowed",
                   "Restart verification for pending messages"],
        ),
        operationalBurden=OperationalBurden(
            operatorActions=["Monitor verifier liveness", "Maintain backup verifiers"],
            userActions=["Wait for resolution"],
            monitoringHooks=["quorum-health metric", "verifier-heartbeat"],
            requiresGovernance=True,
        ),
        recommendedTests=["Simulate N-1 of N verifiers offline; verify graceful degradation"],
        mitigationNote="Implement fallback quorum or verifier rotation mechanism",
    )]


@_register_gen
def _gen_stale_price_feed(
    ledger: list[AssumptionLedgerRow],
    inp: AssumptionLivenessInput,
) -> list[LivenessScenario]:
    """Stale or manipulated price feed."""
    triggered = [r.id for r in ledger if any(
        k in r.statement.lower()
        for k in ("price", "oracle", "feed", "chainlink")
    )]
    if not triggered:
        return []
    return [LivenessScenario(
        id="stale-price-feed",
        title="Stale or unresponsive price feed",
        triggeringAssumptions=triggered,
        symptoms=["Incorrect valuations", "Liquidations fail or mis-price",
                   "Arbitrage against stale price"],
        impactClass="exploitability",
        category="stale-data",
        severity="critical",
        recoveryPath=RecoveryPath(
            id="rp-stale-price",
            description="Switch to backup oracle or pause price-dependent operations",
            permissionless=False, requiredRole="protocol-operator",
            estimatedCost="high (lost value during stale window)",
            steps=["Detect staleness via heartbeat check",
                   "Pause price-dependent operations",
                   "Switch oracle source or wait for refresh"],
        ),
        operationalBurden=OperationalBurden(
            operatorActions=["Monitor oracle freshness", "Maintain backup feeds"],
            userActions=["Avoid price-sensitive operations until resolved"],
            monitoringHooks=["oracle-heartbeat", "price-deviation-alert"],
        ),
        recommendedTests=["Mock oracle returning stale timestamp; verify protocol pauses "
                          "or reverts price-dependent operations"],
        mitigationNote="Enforce freshness check (block.timestamp - lastUpdate < maxStaleness)",
    )]


@_register_gen
def _gen_mispriced_executor(
    ledger: list[AssumptionLedgerRow],
    inp: AssumptionLivenessInput,
) -> list[LivenessScenario]:
    """Executor becomes uneconomical due to mispricing."""
    triggered = [r.id for r in ledger if any(
        k in r.statement.lower()
        for k in ("executor", "relayer", "keeper", "bounty", "incentiv")
    )]
    if not triggered:
        return []
    return [LivenessScenario(
        id="mispriced-executor",
        title="Executor / relayer uneconomical due to fee mispricing",
        triggeringAssumptions=triggered,
        symptoms=["Messages not relayed", "Growing pending queue",
                   "Executor stops participating"],
        impactClass="liveness-failure",
        category="fee-mispricing",
        severity="high",
        recoveryPath=RecoveryPath(
            id="rp-mispriced-executor",
            description="Adjust fee parameters or subsidize executors",
            permissionless=False, requiredRole="protocol-operator",
            estimatedCost="variable (depends on backlog size)",
            steps=["Update fee oracle / premium", "Clear pending message backlog"],
        ),
        operationalBurden=OperationalBurden(
            operatorActions=["Monitor executor economics", "Adjust fee parameters"],
            userActions=["Pay higher fees or wait"],
            monitoringHooks=["executor-profit-margin", "pending-queue-length"],
            estimatedDowntime="hours to days",
        ),
        recommendedTests=["Set executor fee to 0; send messages; verify they still "
                          "get relayed or protocol handles gracefully"],
        mitigationNote="Dynamic fee adjustment or fallback permissionless execution path",
    )]


@_register_gen
def _gen_config_change_midflight(
    ledger: list[AssumptionLedgerRow],
    inp: AssumptionLivenessInput,
) -> list[LivenessScenario]:
    """Config change while operations are in-flight."""
    triggered = [r.id for r in ledger if any(
        k in r.statement.lower()
        for k in ("config", "parameter", "setting", "threshold")
    )]
    if not triggered:
        return []
    return [LivenessScenario(
        id="config-change-midflight",
        title="Config change while operations are in-flight",
        triggeringAssumptions=triggered,
        symptoms=["In-flight operations validated against new config",
                   "Transactions fail that were valid when submitted",
                   "Split-brain between old and new parameter set"],
        impactClass="operational-friction",
        category="config-drift",
        severity="medium",
        recoveryPath=RecoveryPath(
            id="rp-config-midflight",
            description="Wait for in-flight operations to drain, then apply config",
            permissionless=False, requiredRole="protocol-operator",
            estimatedCost="low (governance tx)",
            steps=["Pause new operations", "Wait for in-flight drain",
                   "Apply config change", "Resume"],
        ),
        operationalBurden=OperationalBurden(
            operatorActions=["Coordinate config changes with operational state"],
            monitoringHooks=["in-flight-operations-gauge"],
        ),
        recommendedTests=["Submit operation; change config before it completes; "
                          "verify operation still succeeds or fails cleanly"],
        mitigationNote="Use time-locked config changes or snapshot config per-operation",
    )]


@_register_gen
def _gen_archived_restorable_state(
    ledger: list[AssumptionLedgerRow],
    inp: AssumptionLivenessInput,
) -> list[LivenessScenario]:
    """State archived but restoration is expensive or gated."""
    triggered = [r.id for r in ledger if any(
        k in r.statement.lower()
        for k in ("archiv", "restor", "prun", "complet", "histor", "snapshot")
    )]
    if not triggered:
        return []
    return [LivenessScenario(
        id="archived-restorable-state",
        title="Archived state requires expensive restoration",
        triggeringAssumptions=triggered,
        symptoms=["Historical data unavailable for verification",
                   "Restoration requires special node or archive access",
                   "Recovery cost exceeds benefit"],
        impactClass="operational-friction",
        category="stale-archive",
        severity="medium",
        recoveryPath=RecoveryPath(
            id="rp-archived",
            description="Access archive node or restore from snapshot",
            permissionless=True,
            estimatedCost="high (archive node costs)",
            steps=["Identify required historical range",
                   "Provision archive node or request data",
                   "Reconstruct needed state"],
        ),
        operationalBurden=OperationalBurden(
            operatorActions=["Maintain archive access", "Plan for state restoration"],
            monitoringHooks=["state-pruning-age"],
            estimatedDowntime="days (for full restoration)",
        ),
        recommendedTests=["Query state older than pruning window; verify fallback behavior"],
        mitigationNote="Maintain on-chain checkpoints or off-chain attestations for critical state",
    )]


@_register_gen
def _gen_expensive_recovery(
    ledger: list[AssumptionLedgerRow],
    inp: AssumptionLivenessInput,
) -> list[LivenessScenario]:
    """Recovery path exists but is prohibitively expensive."""
    triggered = [r.id for r in ledger
                 if r.recoverability == "privileged-recovery"
                 and r.impactClass in ("liveness-failure", "exploitability")]
    if not triggered:
        return []
    return [LivenessScenario(
        id="expensive-recovery-path",
        title="Recovery path exists but is expensive or privileged",
        triggeringAssumptions=triggered,
        symptoms=["Protocol stuck until privileged actor intervenes",
                   "Recovery cost may exceed value at risk",
                   "Time pressure amplifies cost"],
        impactClass="operational-friction",
        category="recovery-friction",
        severity="high",
        recoveryPath=RecoveryPath(
            id="rp-expensive",
            description="Execute privileged recovery (governance, multisig, or admin)",
            permissionless=False, requiredRole="protocol-operator",
            estimatedCost="high (tx + coordination + opportunity cost)",
            steps=["Identify failed assumption", "Coordinate privileged recovery",
                   "Execute recovery transaction"],
        ),
        operationalBurden=OperationalBurden(
            operatorActions=["Maintain recovery runbook", "Test recovery path regularly"],
            monitoringHooks=["assumption-violation-alert"],
            requiresGovernance=True,
        ),
        recommendedTests=["Trigger assumption violation; execute full recovery path; "
                          "measure cost and time"],
        mitigationNote="Add permissionless recovery fallback or escape hatch",
    )]


@_register_gen
def _gen_simulation_footprint_omission(
    ledger: list[AssumptionLedgerRow],
    inp: AssumptionLivenessInput,
) -> list[LivenessScenario]:
    """Simulation / estimateGas does not capture full execution footprint."""
    triggered = [r.id for r in ledger if any(
        k in r.statement.lower()
        for k in ("simulat", "estimat", "gas limit", "footprint", "calldata")
    )]
    if not triggered:
        return []
    return [LivenessScenario(
        id="simulation-footprint-omission",
        title="Simulation / gas estimation misses execution footprint",
        triggeringAssumptions=triggered,
        symptoms=["Transactions revert on-chain despite passing simulation",
                   "Under-estimated gas leads to partial execution",
                   "Callback gas not accounted for"],
        impactClass="ux-degradation",
        category="simulation-gap",
        severity="medium",
        recoveryPath=RecoveryPath(
            id="rp-simulation",
            description="Add gas buffer or fix simulation model",
            permissionless=True,
            estimatedCost="low (gas overhead)",
            steps=["Identify missing gas component",
                   "Add safety margin or fix estimator"],
        ),
        operationalBurden=OperationalBurden(
            operatorActions=["Maintain accurate gas estimation models"],
            userActions=["Add gas buffer to transactions"],
            monitoringHooks=["simulation-vs-actual-gas-delta"],
        ),
        recommendedTests=["Compare eth_estimateGas result with actual gas used across "
                          "diverse payloads; assert delta < threshold"],
        mitigationNote="Overestimate gas by safety margin; expose gas-estimation helper",
    )]


@_register_gen
def _gen_quorum_change_pending(
    ledger: list[AssumptionLedgerRow],
    inp: AssumptionLivenessInput,
) -> list[LivenessScenario]:
    """Quorum / threshold change while jobs are pending."""
    triggered = [r.id for r in ledger if any(
        k in r.statement.lower()
        for k in ("quorum", "threshold", "multisig", "required sign")
    )]
    if not triggered:
        return []
    return [LivenessScenario(
        id="quorum-change-pending-jobs",
        title="Quorum change while jobs are pending",
        triggeringAssumptions=triggered,
        symptoms=["Pending jobs validated under old quorum become invalid",
                   "Stuck operations require re-signing",
                   "Brief window of reduced security"],
        impactClass="liveness-failure",
        category="config-drift",
        severity="high",
        recoveryPath=RecoveryPath(
            id="rp-quorum-pending",
            description="Re-collect signatures under new quorum or revert change",
            permissionless=False, requiredRole="protocol-operator",
            estimatedCost="moderate (coordination cost)",
            steps=["Identify jobs pending under old quorum",
                   "Re-collect signatures or re-submit",
                   "Process backlog"],
        ),
        operationalBurden=OperationalBurden(
            operatorActions=["Drain pending queue before quorum change"],
            monitoringHooks=["pending-jobs-gauge"],
            requiresGovernance=True,
        ),
        recommendedTests=["Submit job with N-of-M signatures; change quorum to M+1; "
                          "verify job handling"],
        mitigationNote="Enforce drain period before quorum changes take effect",
    )]


@_register_gen
def _gen_receiver_never_clears(
    ledger: list[AssumptionLedgerRow],
    inp: AssumptionLivenessInput,
) -> list[LivenessScenario]:
    """Receiver never clears pending inbound — messages accumulate."""
    # NB: "receiver" is already in the primary keyword list, so a fallback that
    # re-scanned external-actor rows for "receiver" could never add a match — it
    # was dead code and has been removed. (#1834)
    triggered = [r.id for r in ledger if any(
        k in r.statement.lower()
        for k in ("receiver", "clear", "inbound", "pending", "queue", "backlog")
    )]
    if not triggered:
        return []
    return [LivenessScenario(
        id="receiver-never-clears",
        title="Receiver never clears pending inbound messages",
        triggeringAssumptions=triggered,
        symptoms=["Message queue grows unboundedly",
                   "Sender-side state not cleaned up",
                   "Protocol storage bloat"],
        impactClass="liveness-failure",
        category="low-traffic",
        severity="medium",
        recoveryPath=RecoveryPath(
            id="rp-receiver-clears",
            description="Clear messages permissionlessly or via operator",
            permissionless=True,
            estimatedCost="moderate (gas per pending message)",
            steps=["Enumerate pending messages", "Clear/process each one"],
        ),
        operationalBurden=OperationalBurden(
            operatorActions=["Monitor pending queue size"],
            userActions=["Clear own pending messages"],
            monitoringHooks=["pending-inbound-count"],
        ),
        recommendedTests=["Send 100 messages without clearing; check storage growth "
                          "and ability to bulk-clear"],
        mitigationNote="Implement TTL or auto-clear mechanism for unclaimed messages",
    )]


# ── Risk scoring ─────────────────────────────────────────────────────


def compute_risk_summary(
    scenarios: list[LivenessScenario],
    ledger: list[AssumptionLedgerRow],
) -> str:
    """Aggregate risk across scenarios and ledger rows."""
    if not scenarios:
        return "low — no weird-condition scenarios detected"
    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    max_sev = max(sev_order.get(s.severity, 0) for s in scenarios)

    contradicted = [r for r in ledger if r.status == "contradicted"]
    privileged_only = [s for s in scenarios
                       if not s.recoveryPath.permissionless and s.severity in ("high", "critical")]

    parts: list[str] = []
    sev_label = {4: "critical", 3: "high", 2: "medium", 1: "low"}.get(max_sev, "low")
    parts.append(f"{sev_label} — {len(scenarios)} weird-condition scenario(s)")
    if contradicted:
        parts.append(f"{len(contradicted)} contradicted assumption(s)")
    if privileged_only:
        parts.append(f"{len(privileged_only)} privileged-recovery-only scenario(s)")
    return "; ".join(parts)


# ── Validation ───────────────────────────────────────────────────────


def _validate_input(inp: AssumptionLivenessInput) -> list[str]:
    errs: list[str] = []
    total = (len(inp.manualAssumptions) + len(inp.environmentAssumptions)
             + len(inp.configDependencies) + len(inp.externalActorAssumptions)
             + len(inp.timingAssumptions) + len(inp.feeAssumptions))
    if total == 0 and not inp.priorPhaseArtifacts:
        errs.append("No assumptions provided and no prior-phase artifacts specified")
    all_stmts: list[str] = []
    for field_name in _SOURCE_MAP:
        all_stmts.extend(getattr(inp, field_name, []))
    seen: set[str] = set()
    for s in all_stmts:
        if s in seen:
            errs.append(f"Duplicate assumption: {s!r}")
        seen.add(s)
    return errs


# ── Markdown rendering ───────────────────────────────────────────────


def _render_markdown(report: AssumptionLivenessReport) -> str:
    lines: list[str] = ["# Assumption Liveness Analysis\n"]

    # ── Validation errors
    if report.validationErrors:
        lines.append("## Validation Errors\n")
        for e in report.validationErrors:
            lines.append(f"- {e}")
        lines.append("")

    # ── Assumption ledger
    lines.append("## Assumption Ledger\n")
    if report.ledger:
        lines.append("| ID | Statement | Owner | Dep Type | Breaks If False "
                      "| Detectability | Recoverability | Permissionless? "
                      "| Who Pays | Impact | Status |")
        lines.append("|" + "|".join(["---"] * 11) + "|")
        for r in report.ledger:
            perm = "yes" if r.permissionlessRecovery else "no"
            lines.append(
                f"| {r.id} | {r.statement} | {r.owner} | {r.dependencyType} "
                f"| {r.whatBreaksIfFalse} | {r.detectability} | {r.recoverability} "
                f"| {perm} | {r.whoPaysRecoveryCost} | {r.impactClass} | {r.status} |"
            )
    else:
        lines.append("No assumptions recorded in ledger.\n")
    lines.append("")

    # ── Weird-condition scenario matrix
    lines.append("## Weird-Condition Scenario Matrix\n")
    if report.scenarios:
        for sc in report.scenarios:
            lines.append(f"### {sc.id}: {sc.title}\n")
            lines.append(f"- **Category:** {sc.category}")
            lines.append(f"- **Severity:** {sc.severity}")
            lines.append(f"- **Impact class:** {sc.impactClass}")
            lines.append(f"- **Triggering assumptions:** {', '.join(sc.triggeringAssumptions)}")
            if sc.symptoms:
                lines.append(f"- **Symptoms:** {'; '.join(sc.symptoms)}")
            if sc.mitigationNote:
                lines.append(f"- **Mitigation:** {sc.mitigationNote}")
            lines.append("")
            # Recovery
            rp = sc.recoveryPath
            if rp.description:
                lines.append(f"**Recovery:** {rp.description}")
                perm_label = "permissionless" if rp.permissionless else f"privileged ({rp.requiredRole})"
                lines.append(f"- Access: {perm_label}")
                lines.append(f"- Estimated cost: {rp.estimatedCost}")
                if rp.steps:
                    lines.append("- Steps:")
                    for step in rp.steps:
                        lines.append(f"  1. {step}")
            lines.append("")
            # Burden
            ob = sc.operationalBurden
            if ob.operatorActions or ob.userActions:
                lines.append("**Burden:**")
                for a in ob.operatorActions:
                    lines.append(f"- Operator: {a}")
                for a in ob.userActions:
                    lines.append(f"- User: {a}")
                if ob.monitoringHooks:
                    lines.append(f"- Monitoring: {', '.join(ob.monitoringHooks)}")
            lines.append("")
            # Tests
            if sc.recommendedTests:
                lines.append("**Recommended tests:**")
                for t in sc.recommendedTests:
                    lines.append(f"- {t}")
            lines.append("")
    else:
        lines.append("No weird-condition scenarios detected.\n")

    # ── Highest-friction recoveries
    lines.append("## Highest-Friction Recoveries\n")
    friction = [s for s in report.scenarios
                if not s.recoveryPath.permissionless
                and s.severity in ("high", "critical")]
    if friction:
        for s in friction:
            lines.append(f"- **{s.id}** ({s.severity}): {s.recoveryPath.description}")
    else:
        lines.append("All recovery paths are permissionless or low-friction.\n")
    lines.append("")

    # ── Permissionless vs privileged recovery map
    lines.append("## Permissionless vs Privileged Recovery Map\n")
    perm_scenarios = [s for s in report.scenarios if s.recoveryPath.permissionless]
    priv_scenarios = [s for s in report.scenarios if not s.recoveryPath.permissionless]
    lines.append("| Type | Count | Scenarios |")
    lines.append("|---|---|---|")
    lines.append(f"| Permissionless | {len(perm_scenarios)} | "
                 f"{', '.join(s.id for s in perm_scenarios) or 'none'} |")
    lines.append(f"| Privileged | {len(priv_scenarios)} | "
                 f"{', '.join(s.id for s in priv_scenarios) or 'none'} |")
    lines.append("")

    # ── Likely operational pain points
    lines.append("## Likely Operational Pain Points\n")
    pain = [s for s in report.scenarios
            if s.operationalBurden.requiresGovernance
            or s.impactClass == "operational-friction"]
    if pain:
        for s in pain:
            lines.append(f"- **{s.id}**: {'; '.join(s.symptoms[:2])}")
            if s.operationalBurden.requiresGovernance:
                lines.append("  - Requires governance action")
    else:
        lines.append("No significant operational pain points identified.\n")
    lines.append("")

    # ── Risk summary
    lines.append(f"**Risk summary:** {report.riskSummary}\n")

    return "\n".join(lines)


# ── Main entry ───────────────────────────────────────────────────────


def analyze_assumption_liveness(
    inp: AssumptionLivenessInput,
    *,
    output_dir: Path | None = None,
) -> AssumptionLivenessReport:
    """Run assumption liveness analysis and return the report."""
    _log("Starting assumption liveness analysis")

    errors = _validate_input(inp)

    # Import from prior-phase artifacts
    if inp.priorPhaseArtifacts:
        imported = import_assumptions_from_artifacts(inp.priorPhaseArtifacts)
        if imported:
            _log(f"Imported {len(imported)} assumptions from prior phases")
            inp.environmentAssumptions = list(inp.environmentAssumptions) + imported

    # Build ledger
    ledger = build_ledger(inp)
    _log(f"Built ledger with {len(ledger)} rows")

    # Generate scenarios
    scenarios: list[LivenessScenario] = []
    for gen in _SCENARIO_GENERATORS:
        scenarios.extend(gen(ledger, inp))
    _log(f"Generated {len(scenarios)} weird-condition scenarios")

    risk = compute_risk_summary(scenarios, ledger)

    report = AssumptionLivenessReport(
        ledger=ledger,
        scenarios=scenarios,
        validationErrors=errors,
        riskSummary=risk,
        notes=inp.notes,
    )

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = output_dir / "assumption-liveness.json"
        json_path.write_text(json.dumps(report.to_dict(), indent=2))
        md_path = output_dir / "assumption-liveness.md"
        md_path.write_text(_render_markdown(report))
        _log(f"Wrote artifacts to {output_dir}")

    return report
