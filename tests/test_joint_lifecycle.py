"""Cross-contract counterexamples, safe controls, and atomic transaction semantics."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from audit_core.phases.p2_threat_modeling.joint_lifecycle import analyze_joint_lifecycle
from audit_core.phases.p2_threat_modeling.state_machine_analysis import run_state_machine_analysis

FIXTURE = Path(__file__).parent / "fixtures/joint_lifecycle/Lifecycle.sol"
BAD = FIXTURE.read_text()
GOOD = BAD.replace("// FIX: escrow.cancel(id);", "escrow.cancel(id);")
SPEC = {
    "instances": {
        "requests": {"file": "Lifecycle.sol", "contract": "Requests", "links": {"escrow": "escrow"}},
        "escrow": {"file": "Lifecycle.sol", "contract": "Escrow", "links": {"requests": "requests"}},
    },
    "entities": [0, 1],
    "maxDepth": 4,
    "invariants": [{
        "id": "cancelled-request-cannot-settle",
        "forbidden": [
            {"instance": "requests", "field": "cancelled", "value": True},
            {"instance": "escrow", "field": "settled", "value": True},
        ],
    }],
}


def analyze(source=BAD, spec=None):
    return analyze_joint_lifecycle([("Lifecycle.sol", source)], SPEC if spec is None else spec)


def test_missing_cancellation_sync_has_source_backed_trace():
    result = analyze()
    assert result["status"] == "counterexample"
    witness = result["counterexamples"][0]
    assert witness["evidence"] == "model-counterexample"
    assert [(s["instance"], s["function"]) for s in witness["trace"]] == [
        ("requests", "open"), ("requests", "cancel"), ("escrow", "settle")]
    assert all(s["file"] == "Lifecycle.sol" and s["line"] > 0 for s in witness["trace"])
    assert witness["trace"][0]["writes"][-1]["function"] == "escrow.fund"
    assert result["coverageLimitations"] == []


def test_fixed_sync_prevents_later_settlement():
    # Cancellation after a completed settlement is also forbidden by the spec.
    # The callee's active guard rejects this attempt and rolls back cancelled.
    result = analyze(GOOD)
    assert result["status"] == "no-counterexample-within-bounds"
    assert result["counterexamples"] == []
    assert result["coverageLimitations"] == []


def test_mapping_keys_are_not_merged():
    result = analyze(GOOD.replace("escrow.cancel(id);", "escrow.cancel(0);"))
    assert result["counterexamples"]
    assert {w["entity"] for w in result["counterexamples"]} == {1}
    trace = result["counterexamples"][0]["trace"]
    assert {tuple(s["arguments"]) for s in trace} == {(0,), (1,)}


def test_nested_revert_rolls_back_callers_earlier_writes():
    source = GOOD.replace("require(active[id]);\n        active[id] = false;\n    }", "require(active[id]); require(!active[id]);\n        active[id] = false;\n    }")
    result = analyze(source)
    assert result["counterexamples"] == []
    assert result["status"] == "no-counterexample-within-bounds"


def test_uncaught_unknown_call_never_commits_partial_state():
    source = GOOD.replace("escrow.cancel(id);", "unknown.cancel(id);")
    result = analyze(source)
    assert result["status"] == "incomplete"
    assert result["counterexamples"] == []
    assert any("unresolved" in g for g in result["coverageLimitations"])


@pytest.mark.parametrize("statement", [
    "try escrow.cancel(id) {} catch {}",
    "if (opened[id]) { escrow.cancel(id); }",
    "assembly { stop() }",
    "escrow.cancel(id + 1);",
])
def test_unsupported_semantics_are_coverage_gaps(statement):
    result = analyze(BAD.replace("// FIX: escrow.cancel(id);", statement))
    assert result["status"] == "incomplete"
    assert result["counterexamples"] == []
    assert result["coverageLimitations"]


def test_contract_instance_identity_is_separate_from_contract_type():
    spec = copy.deepcopy(SPEC)
    spec["instances"]["other"] = copy.deepcopy(spec["instances"]["escrow"])
    spec["instances"]["requests"]["links"]["escrow"] = "other"
    result = analyze(BAD, spec)
    # fund() on the first Escrow instance is inaccessible to the external actor.
    assert result["counterexamples"] == []


def test_bounds_and_no_spec():
    spec = copy.deepcopy(SPEC)
    spec["maxDepth"] = 2
    result = analyze(BAD, spec)
    assert result["counterexamples"] == []
    assert result["bounds"]["limitReached"]
    spec["maxStates"] = 1
    result = analyze(BAD, spec)
    assert result["statesExplored"] == 1
    assert result["bounds"]["limitReached"]
    assert analyze_joint_lifecycle([], None)["status"] == "not-requested"


@pytest.mark.parametrize("spec", [{}, [], {"entities": [True]}, {**SPEC, "maxDepth": 1000}, {**SPEC, "invariants": []}])
def test_invalid_spec_is_incomplete(spec):
    assert analyze_joint_lifecycle([("Lifecycle.sol", BAD)], spec)["status"] == "incomplete"


def test_invalid_invariant_never_becomes_vacuous_success():
    spec = copy.deepcopy(SPEC)
    spec["invariants"][0]["forbidden"][0]["field"] = "missing"
    assert analyze(BAD, spec)["status"] == "incomplete"


def test_enum_mapping_and_scalar_declaration_initializers():
    source = BAD.replace("mapping(uint256 => bool) public cancelled;", "enum Status { Open, Cancelled }\n    mapping(uint256 => Status) public status;")
    source = source.replace("require(!cancelled[id]);", "require(status[id] == Status.Open);").replace("cancelled[id] = true;", "status[id] = Status.Cancelled;")
    spec = copy.deepcopy(SPEC)
    spec["invariants"][0]["forbidden"][0].update(field="status", value="Status.Cancelled")
    assert analyze(source, spec)["status"] == "counterexample"


def test_existing_orchestrator_and_markdown_include_counterexamples(tmp_path):
    from audit_core.render import render

    (tmp_path / "Lifecycle.sol").write_text(BAD)
    report = run_state_machine_analysis(tmp_path, coupling_spec=SPEC)
    assert report.jointLifecycle["counterexamples"]
    data = report.to_dict()
    json.dumps(data)
    rendered = render("state-machine-analysis.json", data)
    assert "Joint Lifecycle Analysis" in rendered
    assert "cancelled-request-cannot-settle" in rendered
