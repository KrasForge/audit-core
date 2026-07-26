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

    def test_bad_ref_raises_rather_than_reading_as_no_changes(self, tmp_path):
        # Collapsing "that ref does not exist" to `[]` made
        # `scope-recon --since <typo>` narrow the in-scope set to nothing and
        # exit 0 — a valid-looking scope.json with `inScope: []`, i.e. an empty
        # audit that reads as a clean one. The two facts are different. (#2904)
        import pytest

        from audit_core.gitdiff import UnresolvableRef

        repo, _ = _make_repo(tmp_path)
        with pytest.raises(UnresolvableRef) as exc:
            changed_files(repo, "no-such-ref")
        assert exc.value.ref == "no-such-ref"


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


class TestApplyDiffScopeDependents:
    """`include_dependents` widens the changed set to its in-scope callers."""

    def _make_caller_repo(self, tmp_path):
        # src/A.sol (in scope) imports src/lib/B.sol (out of scope). Only B
        # changes between base and head.
        repo = tmp_path
        _git(repo, "init", "-q")
        (repo / "src" / "lib").mkdir(parents=True)
        (repo / "src" / "A.sol").write_text(
            'import "./lib/B.sol";\ncontract A is B {}'
        )
        (repo / "src" / "lib" / "B.sol").write_text("contract B { uint x; }")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "base")
        base = _rev(repo)
        (repo / "src" / "lib" / "B.sol").write_text(
            "contract B { uint x; uint y; }"
        )
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "head")
        return repo, base

    def test_keeps_in_scope_caller_of_out_of_scope_change(self, tmp_path):
        # Regression for #1718: the import graph must span the whole repo. When
        # a changed file (B) is out of scope, an in-scope caller (A) can only be
        # linked to it through a complete graph; a graph built from the in-scope
        # files alone drops the A->B edge and scopes the re-audit to nothing.
        repo, base = self._make_caller_repo(tmp_path)
        scope = ScopeArtefact(inScope=["src/A.sol"])  # B is out of scope
        apply_diff_scope(scope, repo, base, include_dependents=True)
        assert scope.inScope == ["src/A.sol"]
        assert "src/A.sol" in scope.diffScope["dependents"]
        assert scope.diffScope["changedFiles"] == ["src/lib/B.sol"]

    def test_without_dependents_drops_the_caller(self, tmp_path):
        # The default (literal-diff) behaviour is unchanged: A is not re-audited
        # because A itself did not move.
        repo, base = self._make_caller_repo(tmp_path)
        scope = ScopeArtefact(inScope=["src/A.sol"])
        apply_diff_scope(scope, repo, base)  # include_dependents=False
        assert scope.inScope == []
