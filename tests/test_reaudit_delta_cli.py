"""Tests for the reaudit-delta CLI command and the --with-dependents scope (#1300)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.gitdiff import apply_diff_scope
from audit_core.models import ScopeArtefact


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    )


def _rev(repo: Path) -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True
    ).stdout.strip()


def _repo_with_import_graph(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.sol").write_text('import "./B.sol";\ncontract A {}')
    (repo / "src" / "B.sol").write_text("contract B {}")
    (repo / "src" / "C.sol").write_text("contract C {}")  # unrelated
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    base = _rev(repo)
    # change only B — A imports B, so dependents pull A in.
    (repo / "src" / "B.sol").write_text("contract B { uint x; }")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "head")
    return repo, base


class TestWithDependents:
    def test_closure_widens_scope(self, tmp_path):
        repo, base = _repo_with_import_graph(tmp_path)
        scope = ScopeArtefact(inScope=["src/A.sol", "src/B.sol", "src/C.sol"])
        apply_diff_scope(scope, repo, base, include_dependents=True)
        # B changed; A imports B → both re-audited, C untouched.
        assert set(scope.inScope) == {"src/A.sol", "src/B.sol"}
        assert scope.diffScope["dependents"] == ["src/A.sol"]
        assert scope.diffScope["changedFiles"] == ["src/B.sol"]

    def test_without_flag_only_changed(self, tmp_path):
        repo, base = _repo_with_import_graph(tmp_path)
        scope = ScopeArtefact(inScope=["src/A.sol", "src/B.sol", "src/C.sol"])
        apply_diff_scope(scope, repo, base)
        assert set(scope.inScope) == {"src/B.sol"}
        assert scope.diffScope["dependents"] == []


class TestReauditDeltaCli:
    def test_cli_writes_delta(self, tmp_path, monkeypatch):
        repo, base = _repo_with_import_graph(tmp_path)
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({"findings": [
            {"id": "H-01", "status": "open", "severity": "high"},
            {"id": "M-01", "status": "open", "severity": "medium"},
        ]}))
        current = tmp_path / "current.json"
        current.write_text(json.dumps({"findings": [
            {"id": "H-01", "status": "fixed", "severity": "high"},
            {"id": "M-01", "status": "open", "severity": "medium"},
            {"id": "L-01", "status": "open", "severity": "low"},
        ]}))
        out = tmp_path / "out"
        monkeypatch.setattr(sys, "argv", [
            "audit-core", "reaudit-delta", str(repo),
            "--baseline", str(baseline), "--current", str(current),
            "--since", base, "--output-dir", str(out), "--markdown",
        ])
        main()
        path = out / "p10_monitoring" / "reaudit-delta.json"
        assert path.is_file()
        data = json.loads(path.read_text())
        assert data["new"] == ["L-01"]
        assert data["newlyFixed"] == ["H-01"]
        assert data["stillOpen"] == ["M-01"]
        assert data["scope"]["changedFiles"] == ["src/B.sol"]
        assert "src/A.sol" in data["scope"]["reAuditScope"]
        assert (out / "p10_monitoring" / "reaudit-delta.md").is_file()

    def test_cli_alias_and_dir_baseline(self, tmp_path, monkeypatch):
        repo, _ = _repo_with_import_graph(tmp_path)
        base_dir = tmp_path / "prev" / "p4_manual_review"
        base_dir.mkdir(parents=True)
        (base_dir / "findings.json").write_text(json.dumps({"findings": [
            {"id": "H-01", "status": "open", "severity": "high"},
        ]}))
        out = tmp_path / "out"
        cur = tmp_path / "cur.json"
        cur.write_text(json.dumps({"findings": []}))
        monkeypatch.setattr(sys, "argv", [
            "audit-core", "rd", str(repo),
            "--baseline", str(tmp_path / "prev"), "--current", str(cur),
            "--output-dir", str(out),
        ])
        main()
        data = json.loads(
            (out / "p10_monitoring" / "reaudit-delta.json").read_text()
        )
        assert data["newlyFixed"] == ["H-01"]
