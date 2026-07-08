"""Tests for diff-aware scoping (--since / --until)."""

from __future__ import annotations

import subprocess

from audit_core.gitdiff import apply_diff_scope, changed_files
from audit_core.models import ScopeArtefact


def _git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    )


def _rev(repo, ref="HEAD"):
    return subprocess.run(
        ["git", "rev-parse", ref], cwd=repo, capture_output=True, text=True
    ).stdout.strip()


def _make_repo(tmp_path):
    repo = tmp_path
    _git(repo, "init", "-q")
    (repo / "src").mkdir()
    (repo / "src" / "A.sol").write_text("contract A {}")
    (repo / "src" / "B.sol").write_text("contract B {}")
    (repo / "README.md").write_text("x")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    base = _rev(repo)
    # change A, add C, touch README — leave B untouched
    (repo / "src" / "A.sol").write_text("contract A { uint x; }")
    (repo / "src" / "C.sol").write_text("contract C {}")
    (repo / "README.md").write_text("y")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "head")
    return repo, base


class TestChangedFiles:
    def test_lists_changed(self, tmp_path):
        repo, base = _make_repo(tmp_path)
        changed = changed_files(repo, base)
        assert "src/A.sol" in changed
        assert "src/C.sol" in changed
        assert "README.md" in changed
        assert "src/B.sol" not in changed

    def test_until_range(self, tmp_path):
        repo, base = _make_repo(tmp_path)
        changed = changed_files(repo, base, "HEAD")
        assert set(changed) == {"src/A.sol", "src/C.sol", "README.md"}

    def test_bad_ref_degrades(self, tmp_path):
        repo, _ = _make_repo(tmp_path)
        assert changed_files(repo, "no-such-ref") == []


class TestApplyDiffScope:
    def test_narrows_to_changed_solidity(self, tmp_path):
        repo, base = _make_repo(tmp_path)
        scope = ScopeArtefact(inScope=["src/A.sol", "src/B.sol", "src/C.sol"])
        apply_diff_scope(scope, repo, base)
        assert set(scope.inScope) == {"src/A.sol", "src/C.sol"}  # B unchanged
        assert scope.diffScope["since"] == base
        assert scope.diffScope["narrowedFrom"] == 3
        assert scope.diffScope["narrowedTo"] == 2

    def test_changed_files_excludes_non_solidity(self, tmp_path):
        repo, base = _make_repo(tmp_path)
        scope = ScopeArtefact(inScope=["src/A.sol"])
        apply_diff_scope(scope, repo, base, "HEAD")
        assert "README.md" not in scope.diffScope["changedFiles"]
        assert set(scope.diffScope["changedFiles"]) == {"src/A.sol", "src/C.sol"}
        assert scope.diffScope["until"] == "HEAD"

    def test_empty_when_nothing_in_scope_changed(self, tmp_path):
        repo, base = _make_repo(tmp_path)
        scope = ScopeArtefact(inScope=["src/B.sol"])  # B never changed
        apply_diff_scope(scope, repo, base)
        assert scope.inScope == []
        assert scope.diffScope["narrowedTo"] == 0
