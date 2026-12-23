"""Validate that init JSON templates match their dataclass models."""

from __future__ import annotations

import dataclasses
import json
import typing
from pathlib import Path

import pytest

from audit_core.init import PHASE_DIRS, _templates_root, init_output
from audit_core.models import (
    Actors,
    AdversaryHypotheses,
    AssumptionLivenessReport,
    AsyncCompositionReview,
    AttackScenarios,
    AttackSurface,
    AuthorFieldApplyResult,
    AuthorFieldTasks,
    AutofixPatch,
    BridgeInterfaceContracts,
    BusinessLogicReview,
    CompiledMonitors,
    ConcolicSeeds,
    ConfigInteractionReport,
    ConsolidatedInvariants,
    Correlation,
    CoverageDashboard,
    CrossChainCodeScanReport,
    CrossInstanceInvariants,
    DeploymentSet,
    DesignModelCheck,
    DisclosurePlan,
    DynamicAnalysisResults,
    EconomicAttackPaths,
    EconomicModelingReport,
    EconomicOptimum,
    EffortEstimate,
    EngagementTerms,
    Environment,
    ErcComplianceMatrix,
    ExpectedPolicies,
    ExploitChains,
    ExploitFrontier,
    ExploitPrep,
    ExploitValidation,
    FindingProposalApplyResult,
    FindingProposalTasks,
    Fingerprint,
    ForkTesting,
    GasDosResults,
    GraphAnalysis,
    IncentiveSimResults,
    Intake,
    InterfaceContracts,
    InvariantDerivation,
    InvariantDischarge,
    InvariantKillRate,
    Invariants,
    InvariantSuite,
    KnownExploitReport,
    LaneShardMerge,
    LifecycleReview,
    MessageCatalog,
    MessageLifecycleReport,
    MitigationCutSet,
    Monitoring,
    MonitorPatterns,
    MonitorPlacement,
    Monotonicity,
    MutationResults,
    NegativeSpaceReport,
    OAppIntegrationReport,
    OptimalExploitChains,
    PrivilegeMinimization,
    ProfitabilityLedger,
    Provenance,
    Recon,
    ReferenceDifferential,
    RefutationApplyResult,
    RefutationTasks,
    Remediation,
    RemediationReview,
    Report,
    ReportPrep,
    ReportValidation,
    ReportWriteupApplyResult,
    ReportWriteupTasks,
    ReviewAllocation,
    ReviewPrep,
    ReviewWorkspace,
    RootCauseVerdictApplyResult,
    RootCauseVerdictTasks,
    RuleEquivalence,
    Sbom,
    ScenarioHarnessReport,
    ScopeArtefact,
    ScopeConflicts,
    ScopeSignoff,
    SeverityCalibration,
    SeverityDecisionApplyResult,
    SeverityDecisionTasks,
    SeverityPrep,
    SolqlReport,
    StateMachineReport,
    StaticAnalysis,
    StorageLayoutDiffReport,
    SuitePrep,
    SuiteWorkspace,
    SurfaceSweep,
    TaintScan,
    TargetProfile,
    TargetsArtefact,
    TemporalInvariants,
    ThreatModel,
    Triage,
    TriagedFindings,
    TwoInstanceHarness,
    ValidatedFindings,
    ValueFlow,
    ValueFlowCompleteness,
    Visualizations,
    VmSemanticDiffReport,
    ZkProvenance,
)

# ── mapping: (phase_dir, template_name) → model class ─────────────────

_TEMPLATE_MODEL_MAP: dict[tuple[str, str], type] = {
    ("p0_scoping", "scope.json"): ScopeArtefact,
    ("p0_scoping", "provenance.json"): Provenance,
    ("p0_scoping", "target-profile.json"): TargetProfile,
    ("p0_scoping", "rule-equivalence.json"): RuleEquivalence,
    ("p1_fingerprinting", "environment.json"): Environment,
    ("p1_fingerprinting", "fingerprint.json"): Fingerprint,
    ("p1_fingerprinting", "actors.json"): Actors,
    ("p1_fingerprinting", "value-flow.json"): ValueFlow,
    ("p1_fingerprinting", "attack-surface.json"): AttackSurface,
    ("p1_fingerprinting", "visualizations.json"): Visualizations,
    ("p1_fingerprinting", "recon.json"): Recon,
    ("p1_fingerprinting", "zk-provenance.json"): ZkProvenance,
    ("p2_threat_modeling", "threat-model.json"): ThreatModel,
    ("p2_threat_modeling", "invariants.json"): Invariants,
    ("p2_threat_modeling", "adversary-hypotheses.json"): AdversaryHypotheses,
    ("p3_automated_triage", "static-analysis.json"): StaticAnalysis,
    ("p3_automated_triage", "triage.json"): Triage,
    ("p3_automated_triage", "monotonicity.json"): Monotonicity,
    ("p3_automated_triage", "visualizations.json"): Visualizations,
    ("p4_manual_review", "review-prep.json"): ReviewPrep,
    ("p4_manual_review", "review-workspace.json"): ReviewWorkspace,
    ("p4_manual_review", "async-composition.json"): AsyncCompositionReview,
    ("p4_manual_review", "lifecycle-review.json"): LifecycleReview,
    ("p4_manual_review", "business-logic-review.json"): BusinessLogicReview,
    ("p5_dynamic_analysis", "test-prep.json"): SuitePrep,
    ("p5_dynamic_analysis", "test-workspace.json"): SuiteWorkspace,
    ("p5_dynamic_analysis", "test-results.json"): DynamicAnalysisResults,
    ("p5_dynamic_analysis", "mutation-results.json"): MutationResults,
    ("p5_dynamic_analysis", "gas-dos.json"): GasDosResults,
    ("p5_dynamic_analysis", "incentive-simulation.json"): IncentiveSimResults,
    ("p5_dynamic_analysis", "fork-testing.json"): ForkTesting,
    ("p6_exploit_development", "exploit-prep.json"): ExploitPrep,
    ("p6_exploit_development", "exploit-validation.json"): ExploitValidation,
    ("p6_exploit_development", "validated-findings.json"): ValidatedFindings,
    ("p6_exploit_development", "exploit-chains.json"): ExploitChains,
    ("p6_exploit_development", "profitability-ledger.json"): ProfitabilityLedger,
    ("p7_severity_triage", "exploit-frontier.json"): ExploitFrontier,
    ("p7_severity_triage", "severity-prep.json"): SeverityPrep,
    ("p7_severity_triage", "severity-calibration.json"): SeverityCalibration,
    ("p7_severity_triage", "triaged-findings.json"): TriagedFindings,
    ("p8_reporting", "report-prep.json"): ReportPrep,
    ("p8_reporting", "report-validation.json"): ReportValidation,
    ("p8_reporting", "report.json"): Report,
    ("p8_reporting", "coverage.json"): CoverageDashboard,
    ("p8_reporting", "disclosure.json"): DisclosurePlan,
    ("p9_remediation", "remediation.json"): Remediation,
    ("p9_remediation", "autofix-patch.json"): AutofixPatch,
    ("p9_remediation", "remediation-review.json"): RemediationReview,
    # Posture-B artefacts. They shipped no golden template, so neither
    # `validate._check_template_shapes` nor `doctor._check_contracts` — both of
    # which walk the *template* directory — could contract-check them, and
    # `test_every_template_accounted_for` is one-directional so CI could not see
    # the absence either. `rootcause-verdicts.json` is a durable overlay that
    # accumulates across runs and is explicitly protected from clobbering
    # (#1761), so it is exactly the artefact where a shape regression should be
    # caught mechanically. (#2238)
    ("p9_remediation", "rootcause-verdict-tasks.json"): RootCauseVerdictTasks,
    ("p9_remediation", "rootcause-verdicts.json"): RootCauseVerdictApplyResult,
    ("p10_monitoring", "monitoring.json"): Monitoring,
    ("p10_monitoring", "monitor-placement.json"): MonitorPlacement,
    # The monitor-lowering track (#3367): the p2 invariants and the p6 proven
    # exploits, lowered to CEP patterns and then to backend configs.
    ("p10_monitoring", "monitor-patterns.json"): MonitorPatterns,
    ("p10_monitoring", "compiled-monitors.json"): CompiledMonitors,
    ("p0_scoping", "scope-conflicts.json"): ScopeConflicts,
    ("p0_scoping", "scope-signoff.json"): ScopeSignoff,
    ("p0_scoping", "targets.json"): TargetsArtefact,
    # Worked off the template backlog: every one of these is a declared
    # output artefact whose golden template is now generated from its
    # dataclass defaults, so `validate._check_template_shapes` and
    # `doctor._check_contracts` — both of which walk the template directory
    # — can finally contract-check them. Without a template a structurally
    # broken artefact produced a clean "no issues found" report.
    # (#2881, #2970)
    ("p0_scoping", "deployment-set.json"): DeploymentSet,
    ("p0_scoping", "effort-estimate.json"): EffortEstimate,
    ("p0_scoping", "engagement-terms.json"): EngagementTerms,
    ("p0_scoping", "intake.json"): Intake,
    ("p0_scoping", "sbom.json"): Sbom,
    ("p1_fingerprinting", "erc-compliance.json"): ErcComplianceMatrix,
    ("p1_fingerprinting", "graph-analysis.json"): GraphAnalysis,
    ("p3_automated_triage", "known-exploit-matches.json"): KnownExploitReport,
    ("p1_fingerprinting", "storage-layout-diff.json"): StorageLayoutDiffReport,
    ("p1_fingerprinting", "value-flow-completeness.json"): ValueFlowCompleteness,
    ("p2_threat_modeling", "assumption-liveness.json"): AssumptionLivenessReport,
    ("p2_threat_modeling", "attack-scenarios.json"): AttackScenarios,
    ("p2_threat_modeling", "config-interactions.json"): ConfigInteractionReport,
    ("p3_automated_triage", "correlation.json"): Correlation,
    ("p2_threat_modeling", "cross-instance-invariants.json"): CrossInstanceInvariants,
    ("p2_threat_modeling", "expected-policies.json"): ExpectedPolicies,
    ("p2_threat_modeling", "message-catalog.json"): MessageCatalog,
    ("p2_threat_modeling", "message-lifecycle.json"): MessageLifecycleReport,
    ("p2_threat_modeling", "mitigation-cutset.json"): MitigationCutSet,
    ("p2_threat_modeling", "oapp-integration-misuse.json"): OAppIntegrationReport,
    ("p2_threat_modeling", "privilege-minimization.json"): PrivilegeMinimization,
    ("p2_threat_modeling", "review-allocation.json"): ReviewAllocation,
    ("p2_threat_modeling", "scenario-harnesses.json"): ScenarioHarnessReport,
    # The producer writes StateMachineReport, not ThreatModel — the map said
    # otherwise, so the committed template documented a different model's
    # shape entirely and nothing noticed. (#3309)
    ("p2_threat_modeling", "state-machine-analysis.json"): StateMachineReport,
    ("p2_threat_modeling", "design-model-check.json"): DesignModelCheck,
    ("p2_threat_modeling", "vm-semantic-diff.json"): VmSemanticDiffReport,
    ("p3_automated_triage", "taint.json"): TaintScan,
    # The declarative detector layer, wired (#3367).
    ("p3_automated_triage", "solql.json"): SolqlReport,
    ("p3_automated_triage", "negative-space.json"): NegativeSpaceReport,
    ("p4_manual_review", "finding-proposal-tasks.json"): FindingProposalTasks,
    ("p4_manual_review", "surface-sweep.json"): SurfaceSweep,
    ("p2_threat_modeling", "cross-chain-code-scan.json"): CrossChainCodeScanReport,
    ("p4_manual_review", "finding-proposals-applied.json"): FindingProposalApplyResult,
    ("p5_dynamic_analysis", "invariant-derivation.json"): InvariantDerivation,
    ("p6_exploit_development", "author-field-proposals.json"): AuthorFieldApplyResult,
    ("p6_exploit_development", "refutations.json"): RefutationApplyResult,
    ("p7_severity_triage", "severity-decisions-applied.json"): SeverityDecisionApplyResult,
    ("p8_reporting", "report-writeups-applied.json"): ReportWriteupApplyResult,
    ("p5_dynamic_analysis", "invariants-consolidated.json"): ConsolidatedInvariants,
    ("p5_dynamic_analysis", "temporal-invariants.json"): TemporalInvariants,
    ("p5_dynamic_analysis", "invariant-suite.json"): InvariantSuite,
    ("p5_dynamic_analysis", "concolic-seeds.json"): ConcolicSeeds,
    ("p5_dynamic_analysis", "invariant-discharge.json"): InvariantDischarge,
    # The kill-rate of the *generated* invariants (#3372) and the single-writer
    # shard merge (#3330). Both ship a template so `validate._check_template_shapes`
    # and `doctor._check_contracts`, which walk the template directory, can
    # contract-check them rather than passing a structurally broken artefact.
    ("p5_dynamic_analysis", "invariant-kill-rate.json"): InvariantKillRate,
    ("p4_manual_review", "lane-shard-merge.json"): LaneShardMerge,
    ("p5_dynamic_analysis", "two-instance-harness.json"): TwoInstanceHarness,
    ("p5_dynamic_analysis", "interface-contracts.json"): InterfaceContracts,
    ("p5_dynamic_analysis", "bridge-interface-contracts.json"):
        BridgeInterfaceContracts,
    ("p5_dynamic_analysis", "reference-differential.json"): ReferenceDifferential,
    ("p6_exploit_development", "author-field-tasks.json"): AuthorFieldTasks,
    ("p2_threat_modeling", "economic-attack-paths.json"): EconomicAttackPaths,
    ("p6_exploit_development", "economic-modeling.json"): EconomicModelingReport,
    ("p7_severity_triage", "economic-optimum.json"): EconomicOptimum,
    ("p6_exploit_development", "optimal-exploit-chains.json"): OptimalExploitChains,
    ("p6_exploit_development", "refutation-tasks.json"): RefutationTasks,
    ("p7_severity_triage", "severity-decision-tasks.json"): SeverityDecisionTasks,
    ("p8_reporting", "report-writeup-tasks.json"): ReportWriteupTasks,
}

# Templates without a backing model (human-populated P4C, schemaless P3 cov)
_NO_MODEL = {
    # Artefacts whose on-disk shape is not exactly some model's `to_dict()`,
    # so there is no dataclass to contract-check them against. Two reasons:
    #
    #   * the producer returns a plain dict (the p1/p2 entries below);
    #   * the producer returns a model but *persists* it alongside extra
    #     bookkeeping the model does not carry -- the p4 recorders write the
    #     model's fields plus a monotonic id high-water mark
    #     (`nextFindingSeq` / `nextInvariantSeq`) so a hand-deleted id is
    #     retired rather than reissued (#2428).
    #
    # Their templates document the real persisted shape, which is what
    # `validate` checks. (#3313)
    # The end-of-phase-3 consolidation: `run_phase3_synthesis` assembles a
    # plain dict from ~20 cross-artefact helpers rather than returning a
    # model, so the template documents that persisted shape. (#3482)
    # The gas deliverable is a SLICE of `report.json` written out as its own
    # submittable file (`meta` + `gasOptimizations` + a note), not a model of
    # its own. Code4rena and CodeHawks award the gas pot separately, so a
    # section inside report.md is not enough. (#3674)
    ("p8_reporting", "gas-optimizations.json"),
    ("p3_automated_triage", "phase3-synthesis.json"),
    ("p6_exploit_development", "refutations-applied.json"),
    ("p9_remediation", "rootcause-verdicts-applied.json"),
    ("p1_fingerprinting", "composability.json"),
    ("p1_fingerprinting", "composability-assumptions.json"),
    ("p1_fingerprinting", "integration-hazards.json"),
    ("p1_fingerprinting", "permit2-usage.json"),
    ("p1_fingerprinting", "read-only-reentrancy.json"),
    ("p1_fingerprinting", "skeleton.json"),
    ("p1_fingerprinting", "token-compatibility.json"),
    ("p5_dynamic_analysis", "formal-verification.json"),
    ("p1_fingerprinting", "fork-delta.json"),
    ("p2_threat_modeling", "checklist.json"),
    ("p3_automated_triage", "coverage-analysis.json"),
    ("p4_manual_review", "findings.json"),
    ("p4_manual_review", "suspicious-sites.json"),
    ("p4_manual_review", "exploit-candidates.json"),
    ("p4_manual_review", "untested-invariants.json"),
}


def _model_top_keys(cls: type) -> set[str]:
    """Extract top-level field names from a dataclass."""
    if not dataclasses.is_dataclass(cls):
        return set()
    # ``jev`` is written only beside a typed-model answer and dropped when
    # empty, so a keyless artifact, and so a template, never carries it.
    # (#3711, #3742)
    return {f.name for f in dataclasses.fields(cls)} - {"jev"}


def _inner_type(tp: type) -> type | None:
    """For list[X] or X, return X if it's a dataclass, else None."""
    origin = typing.get_origin(tp)
    if origin is list:
        args = typing.get_args(tp)
        if args and dataclasses.is_dataclass(args[0]):
            return args[0]
    if dataclasses.is_dataclass(tp):
        return tp
    return None


def _model_keys_recursive(cls: type, prefix: str = "", _seen: set | None = None) -> set[str]:
    """Recursively collect dotted key paths from a dataclass type."""
    if _seen is None:
        _seen = set()
    keys: set[str] = set()
    if not dataclasses.is_dataclass(cls) or cls in _seen:
        return keys
    _seen = _seen | {cls}
    hints = typing.get_type_hints(cls)
    for f in dataclasses.fields(cls):
        if f.name == "jev":
            continue  # never in a keyless artifact; see _model_top_keys
        full = f"{prefix}.{f.name}" if prefix else f.name
        keys.add(full)
        tp = hints.get(f.name, f.type)
        inner = _inner_type(tp)
        if inner is not None:
            keys |= _model_keys_recursive(inner, full, _seen)
    return keys


def _collect_keys(d: dict, prefix: str = "") -> set[str]:
    """Recursively collect dotted key paths from a dict."""
    keys: set[str] = set()
    for k, v in d.items():
        full = f"{prefix}.{k}" if prefix else k
        keys.add(full)
        if isinstance(v, dict):
            keys |= _collect_keys(v, full)
        elif isinstance(v, list) and v and isinstance(v[0], dict):
            keys |= _collect_keys(v[0], full)
    return keys


def _example_paths(d: dict, prefix: str = "") -> set[str]:
    """Dotted paths where the template ships an *example object* to document.

    A list serialized as ``[]`` declares no element shape, so it documents no
    nested field; a dict, or a list carrying an example element, does.
    """
    paths: set[str] = set()
    for k, v in d.items():
        full = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            paths.add(full)
            paths |= _example_paths(v, full)
        elif isinstance(v, list) and v and isinstance(v[0], dict):
            paths.add(full)
            paths |= _example_paths(v[0], full)
    return paths


# Model key paths deliberately left undeclared in their template. Every entry
# needs a reason — an omission recorded here is a decision; anything else is
# drift and fails `test_template_documents_every_model_field`. (#2202, #2220)
_UNDECLARED_OK: dict[tuple[str, str], set[str]] = {
    # Typed-decision model fields (#3717). A run without TYPESAFE_API_KEY
    # never writes them: `jev` is dropped while empty by `_Artefact.to_dict`,
    # and `triageClass` / `proposedFindingId` by
    # `DynamicAnalysisResults.to_dict`. Putting them in the golden template
    # with empty values would document a key no keyless artifact carries.
    ("p5_dynamic_analysis", "test-results.json"): {
        "testRuns.jev", "testRuns.triageClass", "violations.jev",
        "violations.proposedFindingId", "violations.triageClass"},
    ("p5_dynamic_analysis", "gas-dos.json"): {"hotspots.jev"},
    ("p5_dynamic_analysis", "invariants-consolidated.json"): {"invariants.jev"},
    ("p5_dynamic_analysis", "mutation-results.json"): {"survivors.jev"},
    ("p5_dynamic_analysis", "reference-differential.json"): {"divergences.jev"},
    # The 6.5 red-team answer (#3824): `ExploitValidation.to_dict` drops the
    # three keys from a check the model did not answer.
    ("p6_exploit_development", "exploit-validation.json"): {
        "redTeamChecklists.checks.answer", "redTeamChecklists.checks.decisionId",
        "redTeamChecklists.checks.probability"},
}

# Artefact-level template keys that no model declares. Each needs a reason.
#
# Empty by design: the canonical templates are also the golden artefacts
# `tests/test_artifact_io.py` strict-loads, and `artifact_io.load_strict`
# rejects any key the model does not declare — so an undeclared key cannot go
# in a template without putting the two guards in conflict. The one candidate
# (#2202) is the per-finding `disclosure` block 8.6 overlays onto report.json
# findings (`merge_embargo_into_report`, #1207); it is documented in
# openwiki/architecture/artifacts.md instead. It is deliberately not a `ReportFinding` field
# either — the key's *absence* is the signal that no embargo matched the
# finding, which a dataclass default would erase.
_ARTEFACT_ONLY_KEYS: dict[tuple[str, str], set[str]] = {}


# ── tests ──────────────────────────────────────────────────────────────


def test_templates_root_exists() -> None:
    root = _templates_root()
    assert root.is_dir()


def test_all_phase_dirs_present() -> None:
    root = _templates_root()
    for phase in PHASE_DIRS:
        assert (root / phase).is_dir(), f"missing template dir: {phase}"


def test_every_template_has_valid_json() -> None:
    root = _templates_root()
    for phase in PHASE_DIRS:
        phase_dir = root / phase
        if not phase_dir.is_dir():
            continue
        for tmpl in phase_dir.iterdir():
            if tmpl.suffix != ".json":
                continue
            data = json.loads(tmpl.read_text())
            assert isinstance(data, dict), f"{phase}/{tmpl.name} is not a JSON object"


def test_every_template_accounted_for() -> None:
    """Every init template is either in the model map or the no-model set."""
    root = _templates_root()
    for phase in PHASE_DIRS:
        phase_dir = root / phase
        if not phase_dir.is_dir():
            continue
        for tmpl in sorted(phase_dir.iterdir()):
            if tmpl.suffix != ".json":
                continue
            key = (phase, tmpl.name)
            assert key in _TEMPLATE_MODEL_MAP or key in _NO_MODEL, (
                f"template {phase}/{tmpl.name} not in model map or no-model set"
            )


@pytest.mark.parametrize(
    "phase,name,model_cls",
    [
        pytest.param(phase, name, cls, id=f"{phase}/{name}")
        for (phase, name), cls in sorted(_TEMPLATE_MODEL_MAP.items())
    ],
)
def test_template_keys_match_model(
    phase: str, name: str, model_cls: type,
) -> None:
    """Template top-level keys must match model fields; nested keys must be subsets."""
    root = _templates_root()
    tmpl_path = root / phase / name
    tmpl_data = json.loads(tmpl_path.read_text())
    # Strip meta blocks only if they're template-only metadata (not a model field)
    model_top = _model_top_keys(model_cls)
    if "meta" not in model_top:
        tmpl_data.pop("meta", None)

    model_keys = _model_keys_recursive(model_cls)
    tmpl_keys = _collect_keys(tmpl_data)

    extra = tmpl_keys - model_keys - _ARTEFACT_ONLY_KEYS.get((phase, name), set())
    assert not extra, (
        f"{phase}/{name} has keys not in {model_cls.__name__}: {sorted(extra)}"
    )

    # Top-level keys must match exactly
    tmpl_top = set(tmpl_data.keys())
    model_top = _model_top_keys(model_cls)
    missing = model_top - tmpl_top
    assert not missing, (
        f"{phase}/{name} missing top-level keys vs {model_cls.__name__}: {sorted(missing)}"
    )


@pytest.mark.parametrize(
    "phase,name,model_cls",
    [
        pytest.param(phase, name, cls, id=f"{phase}/{name}")
        for (phase, name), cls in sorted(_TEMPLATE_MODEL_MAP.items())
    ],
)
def test_template_documents_every_model_field(
    phase: str, name: str, model_cls: type,
) -> None:
    """Regression (#2202, #2220): the symmetric counterpart of the extras check.

    ``test_template_keys_match_model`` asserts ``tmpl_keys - model_keys`` (extra
    keys) and ``model_top - tmpl_top`` (**top-level** omissions) — so a field
    added to a *nested* model reached the model without ever reaching the
    canonical template, which is how ``coverageLimitations`` (#1279),
    ``description`` (#1664), ``mergedFrom`` (#1305), ``impactFloor`` (#1964),
    ``appliedRules``, ``chainRationale`` and ``suggestedSeverity`` (#1960) all
    drifted. This asserts ``model_keys - tmpl_keys`` at *every* depth, so the
    next omission is a build failure rather than a periodic audit.

    Scope: wherever a template ships an example object, that object must
    document every field its model emits. A list serialized as ``[]`` declares
    no element shape and is exempt — requiring an example element for every
    empty list is a separate (and much larger) editorial decision.
    """
    root = _templates_root()
    tmpl_data = json.loads((root / phase / name).read_text())
    model_top = _model_top_keys(model_cls)
    if "meta" not in model_top:
        tmpl_data.pop("meta", None)

    tmpl_keys = _collect_keys(tmpl_data)
    documented = _example_paths(tmpl_data)
    missing = {
        k for k in _model_keys_recursive(model_cls) - tmpl_keys
        if "." not in k or k.rsplit(".", 1)[0] in documented
    } - _UNDECLARED_OK.get((phase, name), set())

    assert not missing, (
        f"{phase}/{name} omits fields {model_cls.__name__} emits: {sorted(missing)}. "
        f"Add them to the template with type-correct empty values, or record the "
        f"omission in _UNDECLARED_OK with a reason."
    )


# Declared output artefacts that ship no golden template yet. Both contract
# checkers walk the *template* directory — `validate._check_template_shapes`
# (validate.py) and `doctor._check_contracts` — so an artefact with no template
# is invisible to them: doctor's "a top-level key present in the run artefact
# but absent from the golden template is undeclared output" rule never runs, and
# validate's shape check never runs.
#
# This list is the enumerated backlog, not an exemption: it fails the build the
# moment a NEW artefact is added without a template, and each entry here is a
# recorded decision that can be worked off. #2238 called out the two p9
# posture-B artefacts specifically — those now ship templates and are absent
# from this list. (#2238)
_TEMPLATE_BACKLOG: set[tuple[str, str]] = {
    # Empty, and it must stay that way: `test_every_declared_artefact_has_a_template`
    # fails on a new gap, and `test_template_backlog_is_accurate` fails if an
    # entry here acquires a template. The 15 that used to sit here were
    # generated from their models (`artifact_io.blank_exemplar`) where one
    # exists, and from the producer's real top-level shape where it does not.
}


def test_every_declared_artefact_has_a_template() -> None:
    """The complementary direction of `test_every_template_accounted_for`.

    That test asserts template→model and never model→template, so an artefact
    written to disk with no golden template was not a failure. This asserts the
    other direction against the MCP artefact registry — the authoritative list
    of what the pipeline actually writes. (#2238)
    """
    from audit_core.mcp_server import _ARTIFACT_MAP

    root = _templates_root()
    missing: list[str] = []
    for name, value in sorted(_ARTIFACT_MAP.items()):
        if isinstance(value, (tuple, list)):
            phase = value[0]
            # A third element is the real filename; the key is an `audit://`
            # alias disambiguating two artefacts that share a name across
            # phases. Keying off the alias demanded a template for a file
            # nothing writes. (#3313)
            filename = value[2] if len(value) > 2 else name
        else:
            phase, filename = value, name
        if (phase, filename) in _TEMPLATE_BACKLOG:
            continue
        if not (root / phase / filename).is_file():
            missing.append(f"{phase}/{filename}")

    assert not missing, (
        f"declared artefacts with no golden template: {missing}. Add one under "
        f"src/audit_core/json/<phase>/ (and map it in _TEMPLATE_MODEL_MAP when it "
        f"has a model), or add it to _TEMPLATE_BACKLOG with the others. Without a "
        f"template neither validate nor doctor can contract-check the artefact."
    )


def test_template_backlog_is_accurate() -> None:
    """A backlog entry that now has a template must be removed from the list."""
    root = _templates_root()
    stale = [
        f"{phase}/{name}" for phase, name in sorted(_TEMPLATE_BACKLOG)
        if (root / phase / name).is_file()
    ]
    assert not stale, f"_TEMPLATE_BACKLOG lists artefacts that now have templates: {stale}"


def test_init_output_creates_all_templates(tmp_path: Path) -> None:
    """init_output() scaffolds every template into the output directory."""
    out = init_output(tmp_path / "audit-output")
    root = _templates_root()
    for phase in PHASE_DIRS:
        phase_dir = root / phase
        if not phase_dir.is_dir():
            continue
        for tmpl in phase_dir.iterdir():
            if tmpl.suffix != ".json":
                continue
            dest = out / phase / tmpl.name
            assert dest.exists(), f"init did not create {phase}/{tmpl.name}"
            assert json.loads(dest.read_text()) == json.loads(tmpl.read_text())


@pytest.mark.parametrize("block", ["confidence", "duplicateLikelihood"])
def test_severity_prep_template_documents_calibrated_blocks(block: str) -> None:
    """Regression (#1760): the severity-prep.json finding shape must document the
    full calibrated ``confidence`` (#1301) and ``duplicateLikelihood`` (#1295)
    blocks that ``SeverityPrepFinding`` emits — the generic key-match test only
    catches *extra* keys and *top-level* omissions, so nested drift slipped
    through and left the canonical template lagging the model.
    """
    tmpl_path = _templates_root() / "p7_severity_triage" / "severity-prep.json"
    tmpl_keys = _collect_keys(json.loads(tmpl_path.read_text()))

    # Every model key path under findings.<block>.* must appear in the template.
    prefix = f"findings.{block}"
    expected = {
        k for k in _model_keys_recursive(SeverityPrep)
        if k == prefix or k.startswith(prefix + ".")
    }
    assert expected, f"model exposes no {prefix} key paths"
    missing = expected - tmpl_keys
    assert not missing, (
        f"severity-prep.json omits {block} sub-fields SeverityPrepFinding emits: "
        f"{sorted(missing)}"
    )


# ── Phase-4C recorder templates ────────────────────────────────────────


def test_recorder_templates_scaffold_no_phantom_record(tmp_path: Path) -> None:
    """Regression (#2427): the three 4C recorder goldens each shipped one
    all-blank example element. Every other phase's producer *overwrites* its
    artefact so the placeholder disappears on the first run, but the 4C
    recorders load-and-append — so after ``audit-core init`` the blank row was
    permanent: ``add_finding`` left findings.json with two rows and findings.md
    rendered a phantom empty finding (``###  — ``) above the real one, a bug
    that does not exist presented to the auditor as one that does.

    An empty list is the documented, exempt template form for a record
    collection (see ``test_template_documents_every_model_field``), so the
    record shape now lives in the model / openwiki/architecture/artifacts.md rather than in a
    row the recorders can never remove.
    """
    from audit_core.phases.p4_manual_review.manual_findings import (
        add_finding,
        add_suspicious_site,
        promote_to_exploit_candidate,
    )
    from audit_core.render import render

    out = init_output(tmp_path / "audit-output") / "p4_manual_review"
    add_finding(
        out, lane="access-control", title="Missing onlyOwner on setFee",
        severity="high", file="Vault.sol", line=10, status="confirmed",
    )
    add_suspicious_site(
        out, file="Vault.sol", function="setFee", reason="unguarded setter",
        lane="access-control",
    )
    promote_to_exploit_candidate(
        out, findingId="F-001", lane="access-control",
        title="Missing onlyOwner on setFee",
    )

    findings = json.loads((out / "findings.json").read_text())
    assert [f["title"] for f in findings["findings"]] == [
        "Missing onlyOwner on setFee",
    ]
    sites = json.loads((out / "suspicious-sites.json").read_text())
    assert [s["function"] for s in sites["sites"]] == ["setFee"]
    candidates = json.loads((out / "exploit-candidates.json").read_text())
    assert [c["findingId"] for c in candidates["candidates"]] == ["F-001"]

    md = render("findings.json", findings)
    assert "###  — " not in md, f"phantom empty finding rendered:\n{md}"


def test_lifecycle_template_documents_every_hazard_the_lane_emits() -> None:
    """Regression (#2479): the golden's ``hazard`` enum listed only
    ``no-exit | unreachable-state | transition-guard``, omitting
    ``terminal-state`` — the one value that means "this end state is by design,
    not a stuck-fund bug". A reviewer reading the scaffolded template saw an
    enum the lane can step outside of.
    """
    from audit_core.phases.p4_manual_review.lifecycle_review import _DEFAULT_INVARIANT

    tmpl = json.loads(
        (_templates_root() / "p4_manual_review" / "lifecycle-review.json").read_text()
    )
    documented = {h.strip() for h in tmpl["items"][0]["hazard"].split("|")}
    missing = set(_DEFAULT_INVARIANT) - documented
    assert not missing, (
        f"lifecycle-review.json omits hazards the lane emits: {sorted(missing)}"
    )


def test_async_template_documents_upstream_lifecycle_phase() -> None:
    """Regression (#2479): the golden documented ``lifecyclePhase`` as a closed
    enum, but ``_phase_fallback`` substitutes a *named upstream lifecycle
    state* for ``unknown`` — so the lane routinely emits a value the documented
    enum never lists, and a consumer written against the template would treat a
    real phase as malformed.
    """
    from audit_core.phases.p4_manual_review.async_composition_review import (
        _phase_fallback,
    )

    emitted = _phase_fallback("claimActive withdrawal", ["ACTIVE"])
    assert emitted == "ACTIVE", "the fallback no longer borrows an upstream state"

    doc = json.loads(
        (_templates_root() / "p4_manual_review" / "async-composition.json").read_text()
    )["items"][0]["lifecyclePhase"]
    assert emitted not in {v.strip() for v in doc.split("|")}
    assert "upstream lifecycle state" in doc, (
        f"async-composition.json documents lifecyclePhase as a closed enum: {doc}"
    )


# ── Phase-1 fingerprinting templates ───────────────────────────────────


def _seeded_lists(data: object, prefix: str = "") -> list[str]:
    """Dotted paths of every *non-empty* list reachable in a decoded artefact."""
    found: list[str] = []
    if isinstance(data, dict):
        for k, v in data.items():
            found += _seeded_lists(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(data, list):
        if data:
            found.append(prefix)
        for item in data:
            found += _seeded_lists(item, prefix)
    return found


def test_p1_templates_scaffold_no_phantom_record(tmp_path: Path) -> None:
    """Regression (#2984): four p1 goldens seeded a record list with one
    all-blank example element instead of ``[]``, so a freshly scaffolded tree
    already contained records nobody produced. ``audit-output/p1_fingerprinting``
    rendered ``## Actors (1)``, ``## Previous Audits (1)``, eight ``(1)``
    visualization sections and a blank ``lifecycle`` / ``livenessDeps`` /
    ``attackSurface`` entry that the p2/p3/p4 consumers iterate — an empty
    artefact reading as a populated one, which is the inverse of "empty ≠
    clean" and costs an auditor exactly what a false alarm costs.

    Same resolution as the 4C recorders (#2427): ``[]`` is the documented,
    exempt template form for a record collection (see
    ``test_template_documents_every_model_field``), so the element shape lives
    in the model / openwiki/architecture/artifacts.md rather than in a phantom row.
    """
    out = init_output(tmp_path / "audit-output") / "p1_fingerprinting"
    seeded: list[str] = []
    for tmpl in sorted((_templates_root() / "p1_fingerprinting").glob("*.json")):
        data = json.loads((out / tmpl.name).read_text())
        seeded += [f"{tmpl.name}:{path}" for path in _seeded_lists(data)]

    assert not seeded, (
        f"p1 golden templates seed placeholder records: {seeded}. A scaffolded "
        f"list must be [] so a phase that never ran cannot read as one that did."
    )


def test_p1_scaffold_renders_no_phantom_sections(tmp_path: Path) -> None:
    """Regression (#2984): the auditor-facing half of the same bug. Rendering a
    scaffolded p1 tree produced eight phantom sections headed ``(1)`` above a
    row of empty table cells — a reviewer skimming the markdown sees actors,
    prior audits and call graphs that were never discovered.
    """
    from audit_core.render import render

    out = init_output(tmp_path / "audit-output") / "p1_fingerprinting"
    for name in ("actors.json", "recon.json", "visualizations.json",
                 "attack-surface.json"):
        md = render(name, json.loads((out / name).read_text()))
        assert "(1)" not in md, f"{name} renders a phantom record:\n{md}"
        assert "|  |  |" not in md, f"{name} renders a blank table row:\n{md}"


# ── the canonical *element* shape lives in the model (#3214, #3216) ───────────


@pytest.mark.parametrize(
    "phase,name,model_cls",
    [
        pytest.param(phase, name, cls, id=f"{phase}/{name}")
        for (phase, name), cls in sorted(_TEMPLATE_MODEL_MAP.items())
    ],
)
def test_blank_exemplar_documents_every_model_field(
    phase: str, name: str, model_cls: type,
) -> None:
    """The nested shape a template cannot carry must still be derivable.

    A golden template serialises every record collection as ``[]`` — a seeded
    example element makes a freshly scaffolded tree read as a populated one
    (#2984, #2427) — so the template genuinely is not the canonical shape below
    the top level, and `validate.py` used to claim otherwise. The answer is not
    a phantom row: it is that the element shape lives in the model and is
    obtainable mechanically. This pins that `artifact_io.blank_exemplar` really
    yields it, at every depth, for every artefact that has a model — so a field
    added to a nested dataclass cannot leave the canonical shape undocumented
    the way `lifecycle[].files` and nine `tokenSurface` fields did. (#3214, #3216)
    """
    from audit_core.artifact_io import blank_exemplar, schema_report

    exemplar = blank_exemplar(model_cls)
    report = schema_report(exemplar, model_cls)
    assert report.missing_keys == [], (
        f"blank_exemplar({model_cls.__name__}) omits {report.missing_keys}"
    )
    assert report.unknown_keys == [], (
        f"blank_exemplar({model_cls.__name__}) invents {report.unknown_keys}"
    )
    # …and it is a strict superset of what the template documents, so the two
    # can never disagree about a field's name or nesting.
    tmpl_data = json.loads((_templates_root() / phase / name).read_text())
    if "meta" not in _model_top_keys(model_cls):
        tmpl_data.pop("meta", None)
    stray = _collect_keys(tmpl_data) - _collect_keys(exemplar)
    assert not stray, f"{phase}/{name} declares keys the model does not: {sorted(stray)}"


def test_blank_exemplar_stops_at_a_self_referential_element() -> None:
    """A recursive element type must document one level, not loop forever.

    `AttackTreeNode.children` holds nodes of its own type; a naive fill would
    recurse until the stack ran out. (#3216)
    """
    from audit_core.artifact_io import blank_exemplar
    from audit_core.models import AttackTree

    tree = blank_exemplar(AttackTree)
    assert tree["root"]["goal"] == ""
    assert tree["root"]["children"] == []


def test_blank_exemplar_rejects_a_non_dataclass() -> None:
    from audit_core.artifact_io import blank_exemplar

    with pytest.raises(TypeError):
        blank_exemplar(dict)  # type: ignore[arg-type]
