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

from audit_core.logic.absint.octagon import (
    Octagon,
    SumBound,
    SumBoundRun,
    VariablePack,
)
from audit_core.modelcheck.ctl import EscapeVerdict, Fsm, ReachabilityReport
from audit_core.outcome import Failed, Produced, Skipped
from audit_core.phases.p2_threat_modeling.design_model_check import ModelSources
from audit_core.phases.p3_automated_triage.correlation_rules import (
    CorrelationDecision,
    CorrelationResult,
)
from audit_core.phases.p3_automated_triage.detector_benchmark import (
    BenchmarkResult,
    ShapeMetric,
)
from audit_core.phases.p3_automated_triage.reentrancy_pass import ReentrancyFinding
from audit_core.phases.p3_automated_triage.rounding_scan import RoundingIssue, RoundingSite
from audit_core.phases.p3_automated_triage.taint_datalog import TaintFlow
from audit_core.phases.p5_dynamic_analysis.temporal_invariants import Accessors

# The registry of migrated value objects. Grow this list as more dataclasses are
# audited and frozen (per #2046); do not remove an entry.
VALUE_OBJECTS = [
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
    # The design-level model-checking track's value objects (#3362, #3363). An
    # FSM or a reachability verdict that could be mutated in place would be
    # aliased across the AG(EF exit) quantification, which reads the same
    # adjacency for every source state.
    Fsm,
    EscapeVerdict,
    ReachabilityReport,
    ModelSources,
    Accessors,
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
