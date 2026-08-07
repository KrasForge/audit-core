"""Tests for the reproducible-run manifest (`run-manifest.json`)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from audit_core import __version__
from audit_core.init import init_output
from audit_core.manifest import (
    MANIFEST_NAME,
    SCHEMA_VERSION,
    STATUS_DEGRADED,
    STATUS_PRESENT,
    ToolRecord,
    build_manifest,
    collect_phase_artefacts,
    format_manifest,
    git_head,
    probe_tool_records,
    write_manifest,
)
from audit_core.output_location import default_output_dir
from audit_core.tools_report import TOOLS, ToolSpec


def _git_repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "T.sol").write_text("contract T {}\n")
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "init"]):
        subprocess.run(
            ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
            cwd=tmp_path, check=True,
        )
    return tmp_path


# ── tool probing ─────────────────────────────────────────────────────────


class TestProbeToolRecords:
    def test_covers_full_registry(self):
        records = probe_tool_records()
        assert len(records) == len(TOOLS)

    def test_missing_tool_is_degraded_not_clean(self):
        fake = [ToolSpec("Nope", "definitely-not-a-real-binary-xyz", "Static", ("p3",))]
        records = probe_tool_records(fake)
        assert len(records) == 1
        rec = records[0]
        assert rec.available is False
        assert rec.status == STATUS_DEGRADED
        assert rec.status != "clean"

    def test_present_tool_marked_present(self):
        # `git` is always on PATH in CI.
        fake = [ToolSpec("Git", "git", "Toolchain", ("p0",))]
        records = probe_tool_records(fake)
        assert records[0].available is True
        assert records[0].status == STATUS_PRESENT


# ── artefact collection ──────────────────────────────────────────────────


class TestCollectPhaseArtefacts:
    def test_empty_output_dir_has_no_present(self, tmp_path):
        phases = collect_phase_artefacts(tmp_path)
        assert phases  # every phase dir enumerated
        assert all(p.present == 0 for p in phases)
        assert all(p.expected > 0 for p in phases)

    def test_scaffolded_output_dir_is_all_present(self, tmp_path):
        out = init_output(tmp_path / "audit-output")
        phases = collect_phase_artefacts(out)
        for p in phases:
            assert p.present == p.expected
            assert all(a.present for a in p.artefacts)

    def test_partial_presence(self, tmp_path):
        out = tmp_path / "audit-output"
        (out / "p0_scoping").mkdir(parents=True)
        (out / "p0_scoping" / "scope.json").write_text("{}")
        phases = {p.phase: p for p in collect_phase_artefacts(out)}
        p0 = phases["p0_scoping"]
        assert p0.present >= 1
        scope = next(a for a in p0.artefacts if a.name == "scope.json")
        assert scope.present is True
        assert scope.path == "p0_scoping/scope.json"


# ── build_manifest ───────────────────────────────────────────────────────


class TestBuildManifest:
    def test_core_fields(self, tmp_path):
        out = init_output(tmp_path / "audit-output")
        m = build_manifest(out)
        assert m.schemaVersion == SCHEMA_VERSION
        assert m.auditCoreVersion == __version__
        assert m.generatedAt  # non-empty ISO timestamp
        assert m.summary.artefactsExpected > 0
        assert m.summary.artefactsPresent == m.summary.artefactsExpected

    def test_target_commit_captured_for_git_repo(self, tmp_path):
        repo = _git_repo(tmp_path)
        out = init_output(repo / "audit-output")
        m = build_manifest(out, repo)
        assert m.target.repo == str(repo.resolve())
        assert m.target.commit == git_head(repo)
        assert m.target.commit and len(m.target.commit) == 40

    def test_no_commit_for_non_git_dir(self, tmp_path):
        out = init_output(tmp_path / "audit-output")
        m = build_manifest(out, tmp_path / "not-a-git-repo")
        assert m.target.commit is None

    def test_degraded_tools_recorded(self, tmp_path):
        out = tmp_path / "o"
        out.mkdir()
        fake = [
            ToolSpec("Git", "git", "Toolchain", ("p0",)),
            ToolSpec("Ghost", "definitely-not-real-binary-xyz", "Static", ("p3",)),
        ]
        m = build_manifest(out, tools=fake)
        assert m.summary.toolsTotal == 2
        assert m.summary.toolsPresent == 1
        assert m.summary.toolsDegraded == 1
        statuses = {t.binary: t.status for t in m.tools}
        assert statuses["git"] == STATUS_PRESENT
        assert statuses["definitely-not-real-binary-xyz"] == STATUS_DEGRADED

    def test_run_summary_threads_through(self, tmp_path):
        out = tmp_path / "o"
        out.mkdir()
        summary = {
            "repo": str(tmp_path),
            "phasesRun": [0, 1, 2, 3],
            "aborted": True,
            "toolsSkipped": True,
        }
        m = build_manifest(out, run_summary=summary)
        assert m.run.phasesRun == [0, 1, 2, 3]
        assert m.run.aborted is True
        assert m.run.skipTools is True
        # repo falls back to the run summary when not passed explicitly
        assert m.target.repo == str(tmp_path)

    def test_duration_computed(self, tmp_path):
        out = tmp_path / "o"
        out.mkdir()
        m = build_manifest(
            out,
            started_at="2026-07-11T10:00:00+00:00",
            finished_at="2026-07-11T10:00:42+00:00",
        )
        assert m.run.durationSeconds == 42.0

    def test_seeds_default_empty(self, tmp_path):
        out = tmp_path / "o"
        out.mkdir()
        m = build_manifest(out)
        assert m.seeds == {}


# ── serialization / round-trip ───────────────────────────────────────────


class TestSerialization:
    def test_to_dict_is_json_serializable(self, tmp_path):
        out = init_output(tmp_path / "audit-output")
        m = build_manifest(out)
        d = m.to_dict()
        text = json.dumps(d)
        assert json.loads(text) == d

    def test_round_trip_preserves_fields(self, tmp_path):
        out = init_output(tmp_path / "audit-output")
        m = build_manifest(out)
        d = m.to_dict()
        assert d["schemaVersion"] == SCHEMA_VERSION
        assert d["auditCoreVersion"] == __version__
        assert d["summary"]["artefactsPresent"] == m.summary.artefactsPresent
        assert isinstance(d["tools"], list)
        assert isinstance(d["artefacts"], list)

    def test_write_manifest_creates_top_level_file(self, tmp_path):
        out = init_output(tmp_path / "audit-output")
        m = build_manifest(out)
        path = write_manifest(out, m)
        assert path == out / MANIFEST_NAME
        assert path.is_file()
        loaded = json.loads(path.read_text())
        assert loaded["auditCoreVersion"] == __version__

    def test_no_model_identifier_in_manifest(self, tmp_path):
        # The manifest records tool availability and provenance, never an LLM
        # model identifier. (STRIDE-GPT is a legit *tool* name in the registry,
        # so we assert against concrete model ids rather than loose substrings.)
        out = init_output(tmp_path / "audit-output")
        m = build_manifest(out)
        blob = json.dumps(m.to_dict()).lower()
        for banned in ("claude", "opus-4", "sonnet", "haiku", "claude-3", "gpt-4"):
            assert banned not in blob


class TestFormat:
    def test_format_manifest_mentions_version_and_counts(self, tmp_path):
        out = init_output(tmp_path / "audit-output")
        m = build_manifest(out)
        text = format_manifest(m)
        assert __version__ in text
        assert "Tools:" in text
        assert "Artefacts:" in text


# ── CLI wiring ───────────────────────────────────────────────────────────


class TestCli:
    def test_manifest_subcommand_regenerates(self, tmp_path):
        out = init_output(tmp_path / "audit-output")
        proc = subprocess.run(
            ["python3", "-m", "audit_core.cli", "manifest", str(out)],
            capture_output=True, text=True,
        )
        assert proc.returncode == 0, proc.stderr
        manifest_path = out / MANIFEST_NAME
        assert manifest_path.is_file()
        data = json.loads(manifest_path.read_text())
        assert data["schemaVersion"] == SCHEMA_VERSION

    def test_run_writes_manifest(self, tmp_path):
        repo = _git_repo(tmp_path)
        proc = subprocess.run(
            ["python3", "-m", "audit_core.cli", "run", str(repo),
             "--only", "0", "--skip-tools", "--keep-going"],
            capture_output=True, text=True,
        )
        assert proc.returncode == 0, proc.stderr
        manifest_path = default_output_dir(repo) / MANIFEST_NAME
        assert manifest_path.is_file()
        data = json.loads(manifest_path.read_text())
        assert data["target"]["commit"]  # captured the repo HEAD
        assert data["run"]["phasesRun"] == [0]


def test_toolrecord_dataclass_shape():
    rec = ToolRecord(
        name="X", binary="x", category="c", phases=["p3"],
        available=False, status=STATUS_DEGRADED,
    )
    assert rec.phases == ["p3"]
