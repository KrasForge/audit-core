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
from dataclasses import replace
from pathlib import Path

from audit_core.artifact_io import write_text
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
    # "dead"/"locked"/"blocks" are matched word-anchored (see _WORD_ANCHORED) so
    # they no longer greedily match "deadline"/"unlocked"/"blocks are produced"
    # the same way. (#1834, #2521, #2522)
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
# A pattern may also demand context rather than just a boundary, when the bare
# word is ambiguous across senses — see "blocks" below. (#2522)
_WORD_ANCHORED: dict[str, re.Pattern[str]] = {
    "dead": re.compile(r"\bdead(?:lock(?:ed|s|ing)?|man)?\b"),
    # Only the past participle: the old `\block(ed|s)?\b` made the `(ed|s)?`
    # group optional, so the benign verb "lock"/"locks" matched and a plain
    # vote-escrow assumption ("Users lock tokens for 4 years; the owner sets
    # the multiplier") became liveness-failure + privileged-recovery, i.e. a
    # spurious High `expensive-recovery-path`. "lockup"/"locking" stay out —
    # in DeFi they usually name a benign vesting period, so the signal cannot
    # be established soundly and is withheld. (#2521)
    "locked": re.compile(r"\blocked\b"),
    # The verb sense only ("the guard blocks all withdrawals"), never the
    # plural chain-block noun ("blocks are produced every 12 seconds") — that
    # is the same mislabel #982 removed when it dropped bare "block", and the
    # plural slipped back in as a plain substring. (#2521, #2522)
    "blocks": re.compile(
        r"\bblocks\s+(?:the|all|any|every|users?|withdraw\w*|deposit\w*"
        r"|redemption\w*|transfer\w*|claim\w*|execution|settlement)\b"
    ),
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


# ── Typed-model ledger columns (#3871) ────────────────────────────────

# Each column's closed vocabulary, exactly the values the keyword ladders
# produce, so a typed answer can only ever land on a value the scenario
# generators already read.
_WHAT_BREAKS: tuple[str, ...] = (
    "Stale or manipulated price data leads to incorrect valuations",
    "Transactions fail or become uneconomical",
    "Pending operations never executed; messages stuck",
    "Verification stalls; messages cannot be confirmed",
    "Protocol behavior changes unexpectedly",
    "Time-sensitive operations fail or produce stale results",
    "Protocol halts or becomes unusable",
    "Manual intervention required to restore service",
    "User experience degraded; delays or confusion",
    "Funds or access at risk",
    "Uncertain operational impact",
)
_LEDGER_COLUMNS: dict[str, tuple[str, tuple[str, ...]]] = {
    "dependencyType": ("What does this assumption depend on?", (
        "environment", "config", "external-actor", "timing", "fee", "manual")),
    "impactClass": ("If this assumption is false, what kind of failure follows?", (
        "exploitability", "liveness-failure", "operational-friction", "ux-degradation")),
    "detectability": ("If this assumption fails, how visible is the failure?", (
        "observable", "moderate", "hard-to-detect")),
    "recoverability": ("If this assumption fails, how can the protocol recover?", (
        "irrecoverable", "privileged-recovery", "permissionless-recovery", "uncertain")),
    "owner": ("Who is responsible for keeping this assumption true?", (
        "oracle-provider", "protocol-operator", "infrastructure-provider",
        "network-participant", "end-user", "network", "unspecified")),
    "whatBreaksIfFalse": ("What breaks if this assumption is false?", _WHAT_BREAKS),
    "whoPaysRecoveryCost": ("Who pays to recover when this assumption fails?", (
        "caller (gas costs)", "anyone (permissionless)", "protocol-operator",
        "end-user", "protocol-operator (likely)")),
}
_NAMED_FN_RE = re.compile(r"\b([A-Za-z_]\w*)\(")


def jev_classify_ledger(ledger: list[AssumptionLedgerRow], repo: Path | None,
                        output_dir: Path | None) -> None:
    """Answer the seven ledger columns per row, in place. (#3871)

    One request per assumption, a Choice per column. A Choice overrides the
    keyword ladder only when confident; the ladder value is kept beside it.
    ``permissionlessRecovery`` follows the recoverability column it is derived
    from. A no-op with the model off, so the scenario generators read exactly
    the keyword columns then.
    """
    from audit_core import jev
    from audit_core.jev import Choice
    from audit_core.jev_questions import bodies

    if not jev.enabled() or not ledger:
        return
    qs = {col: Choice.of(text, labels) for col, (text, labels) in _LEDGER_COLUMNS.items()}
    reqs = []
    for row in ledger:
        state: dict = {"assumption": row.statement, "source": row.source}
        if row.notes:
            state["notes"] = row.notes
        named = bodies(repo, _NAMED_FN_RE.findall(row.statement), limit=2)
        if named:
            state["functions"] = named
        reqs.append((state, qs,
                     f"p2_threat_modeling/assumption-liveness.json#ledger[{row.id}]"))
    for row, r in zip(ledger, jev.ask_many(reqs, output_dir=output_dir, phase="p2"), strict=True):
        if not r:
            continue
        for col, (_text, labels) in _LEDGER_COLUMNS.items():
            a = r.get(col)
            if a is None:
                continue
            old = getattr(row, col)
            row.jev[col] = a.record(heuristicValue=old)
            label = jev.choice_label(a)
            if label in labels:
                setattr(row, col, label)
        row.permissionlessRecovery = row.recoverability == "permissionless-recovery"


# ── Prior-phase artifact import ──────────────────────────────────────


# Top-level artefact keys whose value is an assumption list (or a single
# string). `environmentAssumptions` is threat-model.json's own key — the very
# artefact of this phase, holding the environment assumptions and their
# enforcement sites. Its absence meant that pointing the tool at the threat
# model produced an empty ledger and an all-clear risk summary. (#2493)
_KEYS = ("assumptions", "assumption", "environmentAssumptions",
         "environmentNotes", "configDependencies", "externalDependencies",
         "timingAssumptions", "feeAssumptions")

# Containers whose *elements* carry their own assumption lists, e.g.
# threat-model.json's trustBoundaries[].assumptions. (#2493)
_NESTED_CONTAINERS = ("trustBoundaries",)

# Assumption entries are frequently objects, not strings (threat-model.json's
# EnvironmentAssumption, oapp-integration-misuse.json's ProtocolAssumption).
# Most-specific field first; the statement is the assumption text alone.
_STATEMENT_FIELDS = ("assumption", "statement", "description", "text")

# The consequence-of-violation field is carried separately rather than folded
# into the statement: str(dict) put the whole Python repr in the ledger's
# `statement` column and let the classifiers key off unrelated fields — e.g.
# "spoofed messages" in `violationImpact` made the row `exploitability`
# regardless of what the assumption actually said. (#2520)
_IMPACT_FIELDS = ("violationImpact", "breakageConsequence", "impact")


def _record_from_entry(entry: object) -> dict[str, str] | None:
    """Normalise one assumption entry into a ``{statement, violationImpact}``.

    Returns ``None`` when the entry carries no usable statement — an object
    with no recognisable assumption text is withheld rather than rendered as a
    Python repr. (#2520)
    """
    if isinstance(entry, dict):
        stmt = ""
        for f in _STATEMENT_FIELDS:
            val = entry.get(f)
            if isinstance(val, str) and val.strip():
                stmt = val.strip()
                break
        if not stmt:
            return None
        impact = ""
        for f in _IMPACT_FIELDS:
            val = entry.get(f)
            if isinstance(val, str) and val.strip():
                impact = val.strip()
                break
        return {"statement": stmt, "violationImpact": impact}
    if isinstance(entry, str) and entry.strip():
        return {"statement": entry.strip(), "violationImpact": ""}
    # Numbers/booleans/nested lists are not assumption statements.
    return None


def _records_from_value(val: object) -> list[dict[str, str]]:
    """Extract assumption records from one artefact key's value."""
    out: list[dict[str, str]] = []
    if isinstance(val, list):
        for entry in val:
            rec = _record_from_entry(entry)
            if rec is not None:
                out.append(rec)
    else:
        rec = _record_from_entry(val)
        if rec is not None:
            out.append(rec)
    return out


def import_assumption_records_from_artifacts(
    artifact_paths: Sequence[str | Path],
) -> list[dict[str, str]]:
    """Extract assumption records from prior audit phase JSON artefacts.

    Each record is ``{"statement": ..., "violationImpact": ...}``. Reads the
    top-level `_KEYS` plus the nested `_NESTED_CONTAINERS` assumption lists,
    and handles both string and object-valued entries. (#2493, #2520)
    """
    extracted: list[dict[str, str]] = []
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
            extracted.extend(_records_from_value(data.get(key)))
        for key in _NESTED_CONTAINERS:
            # `or []` — an explicit JSON null needs more than .get()'s default.
            for element in data.get(key) or []:
                if isinstance(element, dict):
                    extracted.extend(_records_from_value(element.get("assumptions")))
    return extracted


def import_assumptions_from_artifacts(
    artifact_paths: Sequence[str | Path],
) -> list[str]:
    """Extract assumption statements from prior audit phase JSON artefacts."""
    return [r["statement"]
            for r in import_assumption_records_from_artifacts(artifact_paths)]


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
        # Reached only when `_has_timing` is true, and the filter below takes a
        # strict superset of the timing rows — so the slice always yields one
        # element. A second empty-`triggered` bail-out sat after this line and
        # could never fire; it read as a real degradation path. (#2548)
        triggered = [r.id for r in ledger if r.dependencyType in ("timing", "environment")][:1]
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
    if not scenarios and not ledger:
        # Nothing in the ledger means nothing was analysed — not a clean bill
        # of health, though it used to render as "low". Empty ≠ clean. (#2493)
        return "unknown: no assumptions in the ledger; nothing was analysed"
    if not scenarios:
        return "low: no weird-condition scenarios detected"
    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    max_sev = max(sev_order.get(s.severity, 0) for s in scenarios)

    contradicted = [r for r in ledger if r.status == "contradicted"]
    privileged_only = [s for s in scenarios
                       if not s.recoveryPath.permissionless and s.severity in ("high", "critical")]

    parts: list[str] = []
    sev_label = {4: "critical", 3: "high", 2: "medium", 1: "low"}.get(max_sev, "low")
    parts.append(f"{sev_label}: {len(scenarios)} weird-condition scenario(s)")
    if contradicted:
        parts.append(f"{len(contradicted)} contradicted assumption(s)")
    if privileged_only:
        parts.append(f"{len(privileged_only)} privileged-recovery-only scenario(s)")
    return "; ".join(parts)


# ── Validation ───────────────────────────────────────────────────────


def _validate_input(inp: AssumptionLivenessInput) -> list[str]:
    errs: list[str] = []
    all_stmts: list[str] = []
    for field_name in _SOURCE_MAP:
        # `or []` — an explicit None needs more than getattr's default.
        all_stmts.extend(getattr(inp, field_name, None) or [])
    if not all_stmts:
        # Naming prior-phase artefacts used to suppress this error outright, so
        # an import that yielded nothing (the threat-model.json case, #2493)
        # wrote an empty ledger with no complaint. Validation now runs on the
        # post-import set: artefacts that produced nothing are an error, not a
        # licence to stay silent. Empty ≠ clean.
        if inp.priorPhaseArtifacts:
            errs.append("No assumptions provided and the prior-phase artifacts "
                        "yielded none, so nothing was analysed")
        else:
            errs.append("No assumptions provided and no prior-phase artifacts specified")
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
    repo: Path | None = None,
) -> AssumptionLivenessReport:
    """Run assumption liveness analysis and return the report.

    *repo* lets the typed ledger classifier read a function an assumption
    names; it is inert with the model off. (#3871)
    """
    _log("Starting assumption liveness analysis")

    # Import from prior-phase artifacts BEFORE validating, and into a local
    # copy. The import used to run after `_validate_input` and write back onto
    # `inp.environmentAssumptions`: imported duplicates escaped the duplicate
    # check entirely, and because AssumptionLivenessInput is a plain mutable
    # dataclass a second call on the same object kept growing the ledger.
    # (#2523)
    work = inp
    impacts: dict[str, str] = {}
    dup_errors: list[str] = []
    if inp.priorPhaseArtifacts:
        records = import_assumption_records_from_artifacts(inp.priorPhaseArtifacts)
        seen: set[str] = set()
        for field_name in _SOURCE_MAP:
            seen.update(getattr(inp, field_name, None) or [])
        fresh: list[str] = []
        for rec in records:
            stmt = rec["statement"]
            if stmt in seen:
                # Report it, but do not add a second identical ledger row.
                dup_errors.append(f"Duplicate assumption (imported): {stmt!r}")
                continue
            seen.add(stmt)
            fresh.append(stmt)
            if rec["violationImpact"]:
                impacts[stmt] = rec["violationImpact"]
        if fresh:
            _log(f"Imported {len(fresh)} assumptions from prior phases")
        work = replace(inp,
                       environmentAssumptions=list(inp.environmentAssumptions) + fresh)

    errors = _validate_input(work) + dup_errors

    # Build ledger
    ledger = build_ledger(work)
    for row in ledger:
        # The imported entry's consequence-of-violation rides alongside the
        # statement instead of inside it, so the classifiers never key off
        # it. (#2520)
        if not row.notes and row.statement in impacts:
            row.notes = f"violation impact: {impacts[row.statement]}"
    _log(f"Built ledger with {len(ledger)} rows")
    jev_classify_ledger(ledger, repo, output_dir)

    # Generate scenarios
    scenarios: list[LivenessScenario] = []
    for gen in _SCENARIO_GENERATORS:
        scenarios.extend(gen(ledger, work))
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
        write_text(json_path, json.dumps(report.to_dict(), indent=2))
        md_path = output_dir / "assumption-liveness.md"
        write_text(md_path, _render_markdown(report))
        _log(f"Wrote artifacts to {output_dir}")

    return report
