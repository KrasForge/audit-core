"""Tests for the one-command pipeline runner (`run`)."""

from __future__ import annotations

import json
import subprocess

from audit_core.output_location import default_output_dir
from audit_core.run_pipeline import (
    PIPELINE,
    format_summary,
    run_pipeline,
    select_steps,
)


class TestSelectSteps:
    def test_default_full_sweep(self):
        steps = select_steps()
        assert steps == PIPELINE
        assert {p for p, _ in steps} == {0, 1, 2, 3}

    def test_from_to(self):
        steps = select_steps(frm=1, to=2)
        assert {p for p, _ in steps} == {1, 2}
        assert ("scope-recon" not in [c for _, c in steps])

    def test_to_only(self):
        steps = select_steps(to=1)
        assert {p for p, _ in steps} == {0, 1}

    def test_only_overrides(self):
        steps = select_steps(frm=0, to=3, only=3)
        assert {p for p, _ in steps} == {3}
        assert ("scan-all" in [c for _, c in steps])

    def test_order_preserved(self):
        steps = select_steps()
        assert steps[0] == (0, "scope-recon")


class TestFormatSummary:
    def test_marks_and_status(self):
        summary = {
            "repo": "/r", "outputDir": "/o",
            "steps": [
                {"phase": 0, "command": "scope-recon", "ok": True, "error": ""},
                {"phase": 1, "command": "surface-scan", "ok": False,
                 "error": "boom"},
            ],
            "validations": [{"afterPhase": 0, "errorCount": 0, "warningCount": 1}],
            "phasesRun": [0, 1], "ok": 1, "failed": 1, "aborted": False,
        }
        text = format_summary(summary)
        assert "✓ [p0] scope-recon" in text
        assert "✗ [p1] surface-scan" in text
        assert "validate after phase 0: 0 errors, 1 warnings" in text
        assert "1 ok, 1 failed" in text


def _make_repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    (tmp_path / "src" / "T.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract T { uint x; "
        "function set(uint v) external { x = v; } }\n"
    )
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "add", "-A"], cwd=tmp_path, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "init"], cwd=tmp_path, check=True)
    return tmp_path


class TestRunPipelineFunctional:
    def test_phase0_produces_artifacts(self, tmp_path):
        repo = _make_repo(tmp_path)
        out = repo / "audit-output"
        summary = run_pipeline(repo, out, only=0, skip_tools=True, keep_going=True)
        assert (out / "p0_scoping" / "scope.json").exists()
        assert summary["phasesRun"] == [0]
        assert all(s["phase"] == 0 for s in summary["steps"])
        # every phase-0 step should succeed on a clean minimal repo
        assert summary["failed"] == 0, summary["steps"]

    def test_cross_phase_validates_between(self, tmp_path):
        repo = _make_repo(tmp_path)
        out = repo / "audit-output"
        summary = run_pipeline(repo, out, to=1, skip_tools=True, keep_going=True)
        assert (out / "p1_fingerprinting" / "fingerprint.json").exists()
        assert summary["phasesRun"] == [0, 1]
        # a validation runs at the 0→1 boundary and again at the end
        assert len(summary["validations"]) >= 2
        assert {v["afterPhase"] for v in summary["validations"]} >= {0, 1}

    def test_cli_writes_run_summary(self, tmp_path):
        repo = _make_repo(tmp_path)
        proc = subprocess.run(
            ["python3", "-m", "audit_core.cli", "run", str(repo),
             "--only", "0", "--skip-tools", "--keep-going"],
            capture_output=True, text=True,
        )
        assert proc.returncode == 0, proc.stderr
        summary_path = default_output_dir(repo) / "run-summary.json"
        assert summary_path.exists()
        data = json.loads(summary_path.read_text())
        assert data["phasesRun"] == [0]


class TestPhase0Completeness:
    def test_offline_p0_producers_are_swept(self):
        # The sweep claims to run "the fully-automated phases (0 → 3)" but its
        # phase-0 leg only ran scope-recon/provenance-check/target-profile/
        # scope-conflicts. sbom, effort-estimate and deployment-set are offline
        # and need no operator input, so leaving them out is an omission, not a
        # gating decision. (#2988)
        p0 = [c for p, c in PIPELINE if p == 0]
        assert {"sbom", "effort-estimate", "deployment-set"} <= set(p0)
        # they must land after the scope/provenance artefacts they read
        for cmd in ("sbom", "effort-estimate", "deployment-set"):
            assert p0.index(cmd) > p0.index("provenance-check")

    def test_phase0_sweep_writes_sbom_and_deployment_set(self, tmp_path):
        # `audit-output/p0_scoping/` after a full sweep lacked sbom.json and
        # deployment-set.json, so the p2/p5 handlers that read the deployment
        # set silently degraded to `None` on a pipeline run. (#2988)
        repo = _make_repo(tmp_path)
        out = repo / "audit-output"
        summary = run_pipeline(repo, out, only=0, skip_tools=True, keep_going=True)
        p0 = out / "p0_scoping"
        assert (p0 / "sbom.json").exists()
        assert (p0 / "effort-estimate.json").exists()
        assert (p0 / "deployment-set.json").exists()
        assert summary["failed"] == 0, summary["steps"]


class TestRequiredProducersAreSwept:
    def test_every_required_input_is_produced_earlier_in_the_sweep(self):
        # `triage-output` requires `correlation.json` (from `correlate`) and
        # `known-exploit-matches.json` (from `known-exploits`), but neither
        # producer was in PIPELINE. Every `audit-core run` therefore stamped
        # `triage.json` and `phase3-synthesis.json` incomplete and `validate`
        # reported two errors on any target. Hold each swept step's required
        # inputs to producers that run before it.
        import argparse

        from audit_core.cli import build_parser
        from audit_core.phase_inputs import PHASE_INPUTS

        sub = next(
            a for a in build_parser()._actions
            if isinstance(a, argparse._SubParsersAction)
        )
        handler = {
            name: sp.get_default("func").__name__
            for name, sp in sub.choices.items()
            if sp.get_default("func") is not None
        }
        specs_by_handler: dict[str, list] = {}
        for spec in PHASE_INPUTS.values():
            specs_by_handler.setdefault(spec.cli_handler, []).append(spec)

        missing = []
        swept: set[str] = set()
        for _, cmd in PIPELINE:
            for spec in specs_by_handler.get(handler.get(cmd, ""), []):
                for art in spec.required_artifacts():
                    if art.group or not art.produced_by:
                        continue
                    if art.produced_by not in swept:
                        missing.append((cmd, art.filename, art.produced_by))
            swept.add(cmd)
        assert missing == []
