"""Guard: value-object dataclasses stay frozen + slotted (#2046).

A dataclass that is constructed then only read is a value object; making it
`frozen=True, slots=True` removes an aliasing-bug surface, makes it hashable for
set-based dedup, and cuts memory. This test is the lightweight guard the issue
asks for: it pins the migrated value objects so a later edit cannot silently
drop `frozen`/`slots`, and it is where a contributor registers a newly-frozen
value object. Genuinely-mutable builders are intentionally excluded.
"""

from __future__ import annotations

import dataclasses

import pytest

from audit_core.deploy_audit import DeployAuditRequest
from audit_core.filelock import StoreLocking
from audit_core.logic.absint.houdini import Effect
from audit_core.logic.absint.ice import Example, IceResult, IceRun
from audit_core.logic.absint.invariant_synth import (
    AffineForm,
    CallTransition,
    DerivationSpec,
    Invariant,
    MinedInvariants,
    ScopeMining,
)
from audit_core.logic.absint.octagon import (
    Octagon,
    SumBound,
    SumBoundRun,
    VariablePack,
)
from audit_core.logic.assume_guarantee import (
    BridgeAGPair,
    CalleeGuarantee,
    Discharge,
    Guarantee,
    InterfaceContract,
    ResidualTrustAssumption,
)
from audit_core.modelcheck.ctl import EscapeVerdict, Fsm, ReachabilityReport
from audit_core.outcome import Failed, Produced, Skipped
from audit_core.phases.p2_threat_modeling.design_model_check import ModelSources
from audit_core.phases.p2_threat_modeling.joint_lifecycle import (
    LifecycleFunction,
    LifecycleSlot,
    LifecycleVariable,
)
from audit_core.phases.p3_automated_triage.backward_slice import (
    BackwardSlice,
    ConeVariable,
)
from audit_core.phases.p3_automated_triage.blob_scan import BlobIssue
from audit_core.phases.p3_automated_triage.correlation_rules import (
    CorrelationDecision,
    CorrelationResult,
)
from audit_core.phases.p3_automated_triage.detector_benchmark import (
    BenchmarkResult,
    ShapeMetric,
)
from audit_core.phases.p3_automated_triage.erc777_scan import Erc777Issue
from audit_core.phases.p3_automated_triage.reentrancy_pass import ReentrancyFinding
from audit_core.phases.p3_automated_triage.rounding_scan import RoundingIssue, RoundingSite
from audit_core.phases.p3_automated_triage.taint_constraints import (
    Comparison,
    ConstraintMining,
    Precondition,
    Site,
)
from audit_core.phases.p3_automated_triage.taint_datalog import TaintFlow
from audit_core.phases.p4_manual_review.finding_shards import LaneShard, ShardRecord
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    DischargeDecision,
    DischargeGate,
)
from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import HarnessProperty
from audit_core.phases.p5_dynamic_analysis.invariant_samples import (
    SampleProvenance,
    SampleSet,
)
from audit_core.phases.p5_dynamic_analysis.metamorphic import (
    MetamorphicRelation,
    OrderCandidate,
    Rejection,
    ReplayCandidate,
    SplitCandidate,
)
from audit_core.phases.p5_dynamic_analysis.reference_differential import Observation
from audit_core.phases.p5_dynamic_analysis.scenario_seeds import (
    SeedSequence,
    SeedStep,
    UnloweredScenario,
)
from audit_core.phases.p5_dynamic_analysis.temporal_invariants import Accessors
from audit_core.toolchain_arch import InstallOutcome

# The registry of migrated value objects. Grow this list as more dataclasses are
# audited and frozen (per #2046); do not remove an entry.
VALUE_OBJECTS = [
    LifecycleFunction,
    LifecycleSlot,
    LifecycleVariable,
    Produced,
    Skipped,
    Failed,
    RoundingSite,
    RoundingIssue,
    ReentrancyFinding,
    CorrelationDecision,
    CorrelationResult,
    BenchmarkResult,
    ShapeMetric,
    TaintFlow,
    # The octagon domain's value objects (#3351). An abstract value that could
    # be mutated in place would be aliased across the fixpoint's in/out states,
    # which is the one aliasing bug a lattice cannot survive.
    Octagon,
    VariablePack,
    SumBound,
    SumBoundRun,
    # The dynamic miner's records (#3384-#3389). A mined candidate is passed
    # between the templates, the redundancy pass and the seed renderer; one that
    # could be mutated in place would let a suppression decision rewrite the
    # predicate another scope already emitted.
    AffineForm,
    Invariant,
    ScopeMining,
    DerivationSpec,
    CallTransition,
    MinedInvariants,
    # The relational-Houdini / ICE / backward-slice value objects (#3356, #3357,
    # #3360). An Effect is read by four domains in the same run and an Example is
    # deduplicated by hashing, so both have to be immutable for the reasons this
    # guard exists rather than incidentally.
    Effect,
    Example,
    IceResult,
    IceRun,
    ConeVariable,
    BackwardSlice,
    # The p5 discharge gate (#3369). A decision that could be edited after the
    # fact is a filter nobody can audit: the artefact's `dischargeGate` is the
    # record of why a candidate did or did not reach the fuzzer.
    DischargeDecision,
    DischargeGate,
    # The sample suppliers (#3353, #3354). A SampleSet carries both the observed
    # states and the reason a supplier produced none, and the two must travel
    # together or "empty" and "never ran" merge again.
    SampleSet,
    SampleProvenance,
    # Taint-guided constraint mining (#3361).
    Precondition,
    ConstraintMining,
    Comparison,
    Site,
    # The reference differential's captured observation (#3371).
    Observation,
    # The two Phase-3 EVM-semantics / ERC-777 detector records (#3373, #3374).
    BlobIssue,
    Erc777Issue,
    # The design-level model-checking track's value objects (#3362, #3363). An
    # FSM or a reachability verdict that could be mutated in place would be
    # aliased across the AG(EF exit) quantification, which reads the same
    # adjacency for every source state.
    Fsm,
    EscapeVerdict,
    ReachabilityReport,
    ModelSources,
    Accessors,
    # The p5 metamorphic families' candidates and refusals (#3303, #3358,
    # #3359). Each is derived once from the source and then only read, and a
    # mutated candidate would let one relation's suite be generated against
    # another's precondition.
    SplitCandidate,
    OrderCandidate,
    ReplayCandidate,
    Rejection,
    MetamorphicRelation,
    # The lowered scenario sequences (#3320). They travel from scenario_seeds
    # into the differential harness, which is exactly the aliasing surface
    # frozen removes.
    SeedStep,
    SeedSequence,
    UnloweredScenario,
    # The assume-guarantee representation (#3364/#3365/#3366). A contract that
    # could be mutated after a checker decided it would let a `residual`
    # discharge be rewritten to `discharged` in place, which is the exact
    # confusion the representation exists to prevent.
    Guarantee,
    InterfaceContract,
    Discharge,
    ResidualTrustAssumption,
    CalleeGuarantee,
    BridgeAGPair,
    # Environment/observation records read by the Phase-0 pre-flight (#3328).
    # An install verdict that could be edited after the probe observed it would
    # let a reason string drift from the thing that established it.
    StoreLocking,
    InstallOutcome,
    # One validated deployment request crosses from argparse into the Claude
    # process launcher and must not be rewritten after its URLs pass the
    # credential-leak guard.
    DeployAuditRequest,
    # The p4 shard records (#3330). A shard is the unit two writers must never
    # share; mutating one in place after it is read is the aliasing shape the
    # whole design exists to remove.
    ShardRecord,
    LaneShard,
    # One compiled invariant under mutation scoring (#3372).
    HarnessProperty,
]


@pytest.mark.parametrize("cls", VALUE_OBJECTS, ids=lambda c: c.__name__)
def test_value_object_is_frozen(cls):
    params = getattr(cls, "__dataclass_params__", None)
    assert params is not None, f"{cls.__name__} is not a dataclass"
    assert params.frozen, f"{cls.__name__} must be frozen (value object)"


@pytest.mark.parametrize("cls", VALUE_OBJECTS, ids=lambda c: c.__name__)
def test_value_object_has_slots(cls):
    assert "__slots__" in vars(cls), f"{cls.__name__} must use slots=True"


def test_frozen_rejects_mutation():
    site = RoundingSite.__mro__  # sanity: class import worked
    assert site
    finding = ReentrancyFinding(
        kind="read-only", file="F.sol", line=1, function="g",
        state_var="x", sibling="p", detail="…",
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        finding.file = "other.sol"  # type: ignore[misc]
