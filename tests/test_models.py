"""Guards for the ``_Artefact`` to_dict mixin refactor (#1684)."""

from __future__ import annotations

import dataclasses
import inspect
import json
from pathlib import Path

import audit_core.models as models
from audit_core.models import (
    LineageEvent,
    Provenance,
    RunProvenance,
    ScopeArtefact,
    ToolRun,
    _Artefact,
)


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
    # +1: InvariantDischarge, #2014; +1: ReferenceDifferential, #3371;
    # +2: DesignModelCheck/TemporalInvariants, #3362 + #3355;
    # +2 from the p2 optimizer and p5 sample-supplier clusters;
    # +2: InterfaceContracts/BridgeInterfaceContracts, #3364 + #3366;
    # +2: MonitorPatterns/CompiledMonitors, the monitor-lowering track and
    # +3: SolqlReport/NegativeSpaceReport/RuleEquivalence, the declarative
    # detector layer, both wired in #3367).
    # +1: LaneShardMerge, #3330; +1: InvariantKillRate, #3372;
    # +1: JevDecisions, #3855).
    assert len(subclasses) == 139
    for cls in subclasses:
        inst = cls()
        # to_dict is asdict minus an empty `jev` object, which is only ever
        # written beside a typed-model answer. (#3711)
        assert inst.to_dict() == models._strip_empty_jev(dataclasses.asdict(inst))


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


# ── scope.json degradation provenance (#2985) ──────────────────────────────


def _scope_template() -> dict:
    root = Path(models.__file__).resolve().parent / "json" / "p0_scoping"
    return json.loads((root / "scope.json").read_text())


def test_scope_artefact_carries_degradation_triple() -> None:
    # scope.json had no way to say "git never ran". A recon on a tarball
    # checkout (no `.git`), or with `skip_tools=True`, emitted an artefact
    # byte-identical to one where git ran and the client had pinned no commit —
    # so the readiness gate, the sign-off record and the report header all read
    # UNKNOWN as "nothing to pin". The artefact must be able to say it is
    # degraded, mirroring what Provenance already does. (#2985)
    d = ScopeArtefact().to_dict()
    assert d["degraded"] is False
    assert d["completeness"] == 1.0
    assert d["notes"] == ""

    degraded = ScopeArtefact(
        degraded=True,
        completeness=0.5,
        notes="no .git directory — git metadata not collected",
    ).to_dict()
    assert degraded["degraded"] is True
    assert degraded["completeness"] == 0.5
    assert "no .git" in degraded["notes"]


def test_scope_degradation_defaults_match_provenance() -> None:
    # The triple is the cross-phase "empty ≠ clean" idiom; a scope artefact that
    # defaulted to `degraded=True` or `completeness=0.0` would make every clean
    # recon read as unusable, so the defaults must be the same safe pair
    # Provenance ships. (#2985)
    scope = ScopeArtefact().to_dict()
    prov = Provenance().to_dict()
    for key in ("degraded", "completeness", "notes"):
        assert scope[key] == prov[key], key


def test_scope_template_declares_the_degradation_triple() -> None:
    # The shipped scope.json template is what `validate`/`doctor` contract-check
    # and what a hand-written scope.json is copied from; if it omits the triple
    # the field exists in the dataclass but never reaches an auditor. (#2985)
    tmpl = _scope_template()
    assert tmpl["degraded"] is False
    assert tmpl["completeness"] == 1.0
    assert tmpl["notes"] == ""
