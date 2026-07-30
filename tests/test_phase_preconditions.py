"""Phase/artifact precondition gate (issue #3301).

Declaring a phase's inputs stopped short of declaring what to do when one was
*absent*: ``load_phase_artifacts`` handed the reader a non-existent path, got an
empty dict back, and the phase ran on nothing. A phase-N+1 producer would
therefore consume a phase N that had never finished, silently.

Two observed instances on one real run:

* ``review_workspace`` recorded ``upstream artifact absent: phase3_synthesis``
  in its own ``notes`` and carried on — the detectors had run but the triage
  step never had, so phase 3 had no synthesis at all.
* ``review_planning`` ingested an ``environment.json`` generated from a
  *different* repository, putting 21 dependency files into a 76-entry review
  queue. ``surface_sweep``, which filters on ``scope.json``, was unaffected.

These tests pin the two gate modes and the incompleteness stamp that make both
loud.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.phase_inputs import (
    GATE_DEGRADE,
    GATE_MODES,
    GATE_REFUSE,
    INCOMPLETE_KEY,
    PHASE_INPUTS,
    Artifact,
    PhaseInputSpec,
    Precondition,
    PreconditionReport,
    UnmetPreconditions,
    artifact_incompleteness,
    check_preconditions,
    enforce_preconditions,
    load_phase_artifacts,
    load_phase_artifacts_gated,
)

ALL_KEYS = sorted(PHASE_INPUTS)


def _reader(path: Path) -> dict:
    """A minimal stand-in for an entrypoint's JSON loader."""
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def _write(root: Path, spec: PhaseInputSpec, *, skip: set[str] = frozenset(),
           stamp: set[str] = frozenset()) -> None:
    """Materialise *spec*'s declared inputs, optionally omitting/stamping some."""
    for art in spec.artifacts:
        if art.param in skip:
            continue
        p = root / art.phase_dir / art.filename
        p.parent.mkdir(parents=True, exist_ok=True)
        body: dict = {"ok": True}
        if art.param in stamp:
            body[INCOMPLETE_KEY] = {"missingUpstream": ["p0_scoping/scope.json"]}
        p.write_text(json.dumps(body))


# ── spec hygiene ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("key", ALL_KEYS)
def test_gate_is_a_known_mode(key: str) -> None:
    assert PHASE_INPUTS[key].gate in GATE_MODES


@pytest.mark.parametrize("key", ALL_KEYS)
def test_required_artifacts_name_their_producer(key: str) -> None:
    """A required input must say what produces it, or the error is not actionable.

    This is the whole difference between ``bug_reports``' diagnostic (which named
    ``prepare_report_writeups`` and was followed) and ``review_workspace``'s bare
    ``upstream artifact absent`` (which was not).
    """
    for art in PHASE_INPUTS[key].required_artifacts():
        assert art.produced_by, (
            f"{key}: required input {art.filename} declares no produced_by"
        )


@pytest.mark.parametrize("key", ALL_KEYS)
def test_required_artifacts_are_a_subset_of_declared(key: str) -> None:
    spec = PHASE_INPUTS[key]
    assert set(spec.required_artifacts()) <= set(spec.artifacts)


def test_artifact_defaults_keep_existing_specs_optional() -> None:
    """Adding the fields must not silently make old declarations load-bearing."""
    a = Artifact("x", "p0_scoping", "scope.json")
    assert a.required is False
    assert a.produced_by == ""


def test_spec_defaults_to_degrade() -> None:
    """The safe default: an unreviewed spec keeps today's behaviour."""
    spec = PhaseInputSpec(
        key="k", output_phase="p0_scoping", output_file="o.json",
        cli_handler="_cmd_k", mcp_tool="k", artifacts=(),
    )
    assert spec.gate == GATE_DEGRADE


# ── check_preconditions ─────────────────────────────────────────────────────


def test_met_preconditions_report_ok(tmp_path: Path) -> None:
    spec = PHASE_INPUTS["review_workspace"]
    _write(tmp_path, spec)
    report = check_preconditions("review_workspace", tmp_path, reader=_reader)
    assert report.ok()
    assert report.stamp() == {}, "a clean run must carry no stamp at all"


def test_missing_required_input_is_reported_with_its_producer(tmp_path: Path) -> None:
    spec = PHASE_INPUTS["review_workspace"]
    _write(tmp_path, spec, skip={"phase3_synthesis", "triage"})
    report = check_preconditions("review_workspace", tmp_path, reader=_reader)

    assert not report.ok()
    paths = {p.path() for p in report.missing()}
    assert paths == {
        "p3_automated_triage/phase3-synthesis.json",
        "p3_automated_triage/triage.json",
    }
    assert all(p.produced_by == "triage-output" for p in report.missing())
    assert "audit-core triage-output" in report.message()


def test_missing_optional_input_does_not_trip_the_gate(tmp_path: Path) -> None:
    """Only ``required`` inputs gate; optional ones stay best-effort."""
    spec = PHASE_INPUTS["review_workspace"]
    optional = {a.param for a in spec.artifacts if not a.required}
    assert optional, "fixture assumes review_workspace has optional inputs"
    _write(tmp_path, spec, skip=optional)
    assert check_preconditions("review_workspace", tmp_path, reader=_reader).ok()


def test_incompleteness_propagates_from_an_upstream_stamp(tmp_path: Path) -> None:
    """A map built on a partial phase is itself partial — and must say so."""
    spec = PHASE_INPUTS["review_workspace"]
    _write(tmp_path, spec, stamp={"triage"})
    report = check_preconditions("review_workspace", tmp_path, reader=_reader)

    assert not report.ok()
    assert [p.path() for p in report.inherited()] == ["p3_automated_triage/triage.json"]
    assert not report.missing()
    assert report.stamp()[INCOMPLETE_KEY]["inheritedFrom"] == [
        "p3_automated_triage/triage.json"
    ]


def test_unreadable_input_counts_as_missing(tmp_path: Path) -> None:
    spec = PHASE_INPUTS["review_workspace"]
    _write(tmp_path, spec)
    bad = tmp_path / "p3_automated_triage" / "triage.json"
    bad.write_text("{ not json")

    def strict_reader(path: Path) -> dict:
        return json.loads(path.read_text())  # raises on the corrupt file

    report = check_preconditions(
        "review_workspace", tmp_path, reader=strict_reader,
    )
    assert "p3_automated_triage/triage.json" in {p.path() for p in report.missing()}


def test_existence_only_check_needs_no_reader(tmp_path: Path) -> None:
    """A cheap pre-flight should not have to parse every upstream artifact."""
    spec = PHASE_INPUTS["review_workspace"]
    _write(tmp_path, spec, skip={"scope"})
    report = check_preconditions("review_workspace", tmp_path)
    assert [p.path() for p in report.missing()] == ["p0_scoping/scope.json"]


def test_overrides_are_honoured(tmp_path: Path) -> None:
    """An explicit --flag path must satisfy the precondition, not be ignored."""
    spec = PHASE_INPUTS["review_workspace"]
    _write(tmp_path, spec, skip={"scope"})
    elsewhere = tmp_path / "custom" / "scope.json"
    elsewhere.parent.mkdir(parents=True)
    elsewhere.write_text(json.dumps({"ok": True}))

    report = check_preconditions(
        "review_workspace", tmp_path, reader=_reader,
        overrides={"scope": elsewhere},
    )
    assert report.ok()


# ── the two gate modes ──────────────────────────────────────────────────────


def test_refuse_gate_raises_before_reading_anything() -> None:
    report = PreconditionReport(
        key="severity_triage", gate=GATE_REFUSE,
        unmet=(Precondition("v", "p6_exploit_development",
                            "validated-findings.json", "validated-findings",
                            "missing"),),
    )
    with pytest.raises(UnmetPreconditions) as exc:
        enforce_preconditions(report)
    assert exc.value.report is report
    assert "refusing to run" in str(exc.value)
    assert "audit-core validated-findings" in str(exc.value)


def test_degrade_gate_does_not_raise() -> None:
    report = PreconditionReport(
        key="review_workspace", gate=GATE_DEGRADE,
        unmet=(Precondition("t", "p3_automated_triage", "triage.json",
                            "triage-output", "missing"),),
    )
    assert enforce_preconditions(report) is report


def test_degrade_message_does_not_claim_a_refusal() -> None:
    """Wording follows the gate; a degrading producer refused nothing."""
    report = PreconditionReport(
        key="review_workspace", gate=GATE_DEGRADE,
        unmet=(Precondition("t", "p3_automated_triage", "triage.json",
                            "triage-output", "missing"),),
    )
    msg = report.message()
    assert "refusing" not in msg
    assert "stamped its artifact incomplete" in msg


def test_load_phase_artifacts_enforces_by_default(tmp_path: Path) -> None:
    spec = PHASE_INPUTS["review_workspace"]
    _write(tmp_path, spec, skip={"triage"})
    # review_workspace degrades, so it must still load.
    loaded = load_phase_artifacts(
        "review_workspace", tmp_path, reader=_reader,
    )
    assert set(loaded) == set(spec.params())


def test_enforce_false_bypasses_the_gate(tmp_path: Path) -> None:
    """The escape hatch returns inputs without the gate, and stamps nothing."""
    spec = PHASE_INPUTS["review_workspace"]
    _write(tmp_path, spec, skip={"triage"})
    loaded = load_phase_artifacts(
        "review_workspace", tmp_path, reader=_reader, enforce=False,
    )
    assert set(loaded) == set(spec.params())


def test_gated_loader_returns_inputs_and_report(tmp_path: Path) -> None:
    spec = PHASE_INPUTS["review_workspace"]
    _write(tmp_path, spec, skip={"phase3_synthesis"})
    artifacts, report = load_phase_artifacts_gated(
        "review_workspace", tmp_path, reader=_reader,
    )
    assert set(artifacts) == set(spec.params())
    assert not report.ok()
    stamp = report.stamp()[INCOMPLETE_KEY]
    assert stamp["missingUpstream"] == ["p3_automated_triage/phase3-synthesis.json"]
    assert stamp["phase"] == "review_workspace"
    assert "UNKNOWN, not clean" in stamp["notes"]


# ── the stamp itself ────────────────────────────────────────────────────────


def test_artifact_incompleteness_detects_a_stamp() -> None:
    assert artifact_incompleteness({INCOMPLETE_KEY: {"missingUpstream": ["x"]}})
    assert not artifact_incompleteness({INCOMPLETE_KEY: {}})
    assert not artifact_incompleteness({"findings": []})
    assert not artifact_incompleteness(None)
    assert not artifact_incompleteness("not a mapping")


def test_stamp_is_json_serialisable(tmp_path: Path) -> None:
    """It is embedded in an artifact, so it has to round-trip through JSON."""
    spec = PHASE_INPUTS["review_workspace"]
    _write(tmp_path, spec, skip={"triage"}, stamp={"scope"})
    report = check_preconditions("review_workspace", tmp_path, reader=_reader)
    round_tripped = json.loads(json.dumps(report.stamp()))
    assert round_tripped == report.stamp()
    inc = round_tripped[INCOMPLETE_KEY]
    assert inc["missingUpstream"] == ["p3_automated_triage/triage.json"]
    assert inc["inheritedFrom"] == ["p0_scoping/scope.json"]
