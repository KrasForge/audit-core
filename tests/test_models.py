"""Guards for the ``_Artefact`` to_dict mixin refactor (#1684)."""

from __future__ import annotations

import dataclasses
import inspect

import audit_core.models as models
from audit_core.models import LineageEvent, RunProvenance, ToolRun, _Artefact


def _artefact_dataclasses() -> list[type]:
    return [
        cls
        for _, cls in inspect.getmembers(models, inspect.isclass)
        if cls is not _Artefact
        and issubclass(cls, _Artefact)
        and dataclasses.is_dataclass(cls)
    ]


def test_mixin_is_not_a_dataclass() -> None:
    # The mixin must stay field-free so subclassing it never injects fields.
    assert not dataclasses.is_dataclass(_Artefact)


def test_every_artefact_to_dict_matches_asdict() -> None:
    subclasses = _artefact_dataclasses()
    # Locks the count collapsed in #1684 (+1: TokenSinkSourceReport, #6D.8;
    # +3: RefutationTask/RefutationTasks/RefutationApplyResult, #1976;
    # +1: ExpectedPolicies, #1979; +1: ValueFlowCompleteness, #1980;
    # +3: MessageCatalog/CrossInstanceInvariants/TwoInstanceHarness, #1977;
    # +1: SurfaceSweep, #1968; +1: InvariantDerivation, #1986;
    # +2: Correlation/TaintScan, #2018; +1: OptimalExploitChains, #2011;
    # +1: EconomicOptimum, #2012; +1: AttackScenarios, #2013;
    # +1: InvariantDischarge, #2014).
    assert len(subclasses) == 113
    for cls in subclasses:
        inst = cls()
        assert inst.to_dict() == dataclasses.asdict(inst)


def test_mixin_recurses_over_nested_dataclasses() -> None:
    prov = RunProvenance(toolsRun=[ToolRun(name="slither", ok=True)])
    assert prov.to_dict() == {
        "toolsRun": [{"name": "slither", "version": "", "ok": True}],
        "toolsSkipped": [],
        "degraded": False,
        "completeness": 1.0,
        "generatedAt": "",
    }


def test_lineage_event_keeps_custom_to_dict() -> None:
    # The one hand-written override must not be replaced by the mixin.
    assert not issubclass(LineageEvent, _Artefact)
    out = LineageEvent(phase="p3", event="dropped", fromState="high", toState="low").to_dict()
    assert out["from"] == "high"
    assert out["to"] == "low"
    assert "fromState" not in out
