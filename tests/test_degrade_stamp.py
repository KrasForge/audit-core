"""Every ``GATE_DEGRADE`` producer stamps its artifact when it runs short. (#3301)

The degrade half of the phase-precondition gate was declared and never wired.
``phase_inputs`` computed a perfectly good ``incomplete`` block, ``validate``
had a backstop that errors on one, and no producer in ``src/`` ever wrote the
key — so the two ends were connected by a docstring. A ``GATE_DEGRADE`` producer
run against a wholly absent upstream wrote its artifact, recorded
"upstream artifact absent: …" in free-text ``notes``, and validated clean.

Two layers, because either alone leaves the hole open:

* the parity test below holds *every* declared ``GATE_DEGRADE`` spec to having
  the stamp wired on *both* entrypoints, so a new degrading producer cannot
  repeat the omission;
* the behavioural tests prove the wiring actually produces the stamp, that a
  clean run carries none, and that ``validate`` fails on a surviving one.
"""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

from audit_core import cli as cli_mod
from audit_core import mcp_server
from audit_core.phase_inputs import (
    GATE_DEGRADE,
    INCOMPLETE_KEY,
    PHASE_INPUTS,
    degrade_stamp,
)

_DEGRADE_KEYS = sorted(
    k for k, s in PHASE_INPUTS.items() if s.gate == GATE_DEGRADE
)


def _source(obj: object) -> str:
    fn = inspect.unwrap(obj)  # type: ignore[arg-type]
    return inspect.getsource(fn)


@pytest.mark.parametrize("key", _DEGRADE_KEYS)
def test_cli_producer_wires_the_stamp(key: str) -> None:
    spec = PHASE_INPUTS[key]
    src = _source(getattr(cli_mod, spec.cli_handler))
    assert f'_stamped("{key}"' in src, (
        f"{spec.cli_handler} writes {spec.output_file} without the degrade "
        f"stamp; a run on a missing upstream would validate clean"
    )


@pytest.mark.parametrize("key", _DEGRADE_KEYS)
def test_mcp_producer_wires_the_stamp(key: str) -> None:
    spec = PHASE_INPUTS[key]
    src = _source(getattr(mcp_server, spec.mcp_tool))
    assert f'_stamped("{key}"' in src, (
        f"MCP tool {spec.mcp_tool} writes {spec.output_file} without the "
        f"degrade stamp — the CLI and MCP paths must degrade identically"
    )


@pytest.mark.parametrize("key", _DEGRADE_KEYS)
def test_every_degrade_spec_can_actually_trip(key: str) -> None:
    """A spec with no required input can never stamp — the stamp would be dead code."""
    assert PHASE_INPUTS[key].required_artifacts(), (
        f"{key} is GATE_DEGRADE with no required inputs, so its gate can never "
        f"fire and its degrade stamp is unreachable"
    )


def test_stamp_names_every_missing_input_and_its_producer(tmp_path: Path) -> None:
    stamp = degrade_stamp("review_workspace", tmp_path)[INCOMPLETE_KEY]
    assert "p3_automated_triage/triage.json" in stamp["missingUpstream"]
    assert stamp["producedBy"]["p3_automated_triage/triage.json"] == "triage-output"
    assert "UNKNOWN" in stamp["notes"]


def test_a_met_upstream_carries_no_stamp(tmp_path: Path) -> None:
    for art in PHASE_INPUTS["review_workspace"].required_artifacts():
        p = tmp_path / art.phase_dir / art.filename
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{}")
    assert degrade_stamp("review_workspace", tmp_path) == {}


def test_incompleteness_is_inherited_not_reset(tmp_path: Path) -> None:
    """A producer reading a stamped artifact is itself stamped."""
    for art in PHASE_INPUTS["review_workspace"].required_artifacts():
        p = tmp_path / art.phase_dir / art.filename
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{}")
    stamped = tmp_path / "p0_scoping" / "scope.json"
    stamped.write_text(json.dumps({INCOMPLETE_KEY: {"missingUpstream": ["x"]}}))

    stamp = degrade_stamp(
        "review_workspace", tmp_path, reader=lambda p: json.loads(p.read_text()),
    )[INCOMPLETE_KEY]
    assert stamp["inheritedFrom"] == ["p0_scoping/scope.json"]


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "C.sol").write_text(
        "pragma solidity ^0.8.20;\ncontract C { uint256 public x; }\n")
    return repo


def test_cli_review_workspace_stamps_and_validate_rejects_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end: the run that used to validate clean now cannot."""
    import sys

    from audit_core.cli import main
    from audit_core.validate import validate_audit_output

    repo, out = _repo(tmp_path), tmp_path / "out"
    monkeypatch.setattr(sys, "argv", [
        "audit-core", "review-workspace", str(repo),
        "--output-dir", str(out), "--skip-tools",
    ])
    main()

    artifact = json.loads((out / "p4_manual_review" / "review-workspace.json").read_text())
    stamp = artifact[INCOMPLETE_KEY]
    assert stamp["phase"] == "review_workspace"
    assert "p0_scoping/scope.json" in stamp["missingUpstream"]

    report = validate_audit_output(out)
    incomplete = [i for i in report["issues"] if i.get("path") == INCOMPLETE_KEY]
    assert incomplete and incomplete[0]["severity"] == "error"
    assert report["errorCount"] >= 1
