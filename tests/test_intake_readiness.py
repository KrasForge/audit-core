"""Focused regression tests for Phase 0.9 intake / documentation-readiness.

Covers issue #1755: the ``tests/*.ts|js`` runnable-tests blind spot, crashes on
null/mistyped scope & terms, the ``docs/*.md`` spec false-positive, tag/sha256
locked-commit false-negatives, and untrusted-repo containment/DoS hardening.

The happy-path / integration coverage lives in ``tests/test_phase0_expansion.py``.
"""

from __future__ import annotations

import os
from pathlib import Path

from audit_core.models import DocumentationReadiness
from audit_core.phases.p0_scoping.intake_readiness import (
    _has_runnable_tests,
    _has_spec,
    _locked_commit,
    _natspec_coverage,
    _read_text_safe,
    _safe_repo_path,
    _walk_suffix,
    build_questionnaire,
    compute_readiness,
    run_intake,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── Medium: tests/*.ts|js runnable-tests blind spot ─────────────────────────


def test_has_runnable_tests_hardhat_ts_in_plural_tests_dir(tmp_path: Path) -> None:
    # #1755: a Hardhat/TS suite under the plural ``tests/`` dir with ``*.ts``
    # was only ever checked for ``*.sol`` → spurious blocking FAIL.
    _write(tmp_path / "hardhat.config.ts", "export default {};")
    _write(tmp_path / "tests" / "Vault.test.ts", "describe('v', () => {});")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_hardhat_js_in_plural_tests_dir(tmp_path: Path) -> None:
    _write(tmp_path / "hardhat.config.js", "module.exports = {};")
    _write(tmp_path / "tests" / "vault.test.js", "describe('v', () => {});")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_foundry_sol_in_singular_test_dir(tmp_path: Path) -> None:
    # The pre-existing Foundry layout must keep working.
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    _write(tmp_path / "test" / "A.t.sol", "contract T {}")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_config_without_tests_is_false(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    assert _has_runnable_tests(tmp_path) is False


# ── Medium: crash on null / mistyped scope & terms ──────────────────────────


def test_locked_commit_null_commit_does_not_crash() -> None:
    # #1755: commit=null is the natural encoding of "not locked yet" — the very
    # case this gate flags — and must return False, not raise AttributeError.
    assert _locked_commit({"target": {"commit": None}}) is False


def test_locked_commit_null_target_does_not_crash() -> None:
    assert _locked_commit({"target": None}) is False


def test_locked_commit_non_dict_scope_does_not_crash() -> None:
    assert _locked_commit([]) is False
    assert _locked_commit(None) is False  # type: ignore[arg-type]


def test_build_questionnaire_null_and_mistyped_values() -> None:
    # #1755: null trustLevel (None.lower()), bare-string chains (str.get), a
    # null target, and non-list collections must all degrade, not crash.
    scope = {
        "target": None,
        "inScope": None,
        "chains": ["ethereum", {"name": "base"}],
        "actors": [{"name": "admin", "trustLevel": None},
                   {"name": "op", "trustLevel": "trusted"}],
        "previousAudits": [None, {"url": "u"}],
        "dependencies": "not-a-list",
        "engagement": None,
    }
    q = build_questionnaire(scope)
    assert q["commit"] == ""
    assert q["inScope"] == []
    assert q["deploymentTargets"] == ["base"]  # bare-string chain dropped
    assert q["trustedActors"] == ["op"]        # null trustLevel dropped
    assert q["previousAudits"] == ["u"]
    assert q["externalIntegrations"] == []
    assert q["client"] == ""


def test_build_questionnaire_non_dict_scope() -> None:
    assert build_questionnaire([]) is not None  # type: ignore[arg-type]
    assert build_questionnaire(None)["commit"] == ""  # type: ignore[arg-type]


def test_compute_readiness_null_scope_and_mistyped_terms(tmp_path: Path) -> None:
    # scope=null and a truthy non-dict terms ("yes") must not raise.
    dr = compute_readiness(tmp_path, None, terms="yes")  # type: ignore[arg-type]
    assert isinstance(dr, DocumentationReadiness)
    assert dr.gate == "fail"  # nothing signed / locked → blocks


def test_run_intake_survives_malformed_scope(tmp_path: Path) -> None:
    intake = run_intake(tmp_path, {"target": None, "actors": [{"trustLevel": None}]})
    assert intake.documentationReadiness.gate == "fail"


# ── Low: locked-commit tag / sha256 false-negatives ─────────────────────────


def test_locked_commit_tag_in_commit_field() -> None:
    # #1755: a version tag placed in the commit field pins an exact revision.
    assert _locked_commit({"target": {"commit": "v2.0.0"}}) is True


def test_locked_commit_non_v_tag() -> None:
    assert _locked_commit({"target": {"commit": "release-1.0"}}) is True


def test_locked_commit_sha256() -> None:
    # #1755: git's sha256 object format is 64 hex — the old {7,40} cap missed it.
    assert _locked_commit({"target": {"commit": "a" * 64}}) is True


def test_locked_commit_short_and_full_sha1() -> None:
    assert _locked_commit({"target": {"commit": "abc1234"}}) is True
    assert _locked_commit({"target": {"commit": "b" * 40}}) is True


def test_locked_commit_moving_refs_still_false() -> None:
    for ref in ("latest", "main", "master", "HEAD", "", "develop"):
        assert _locked_commit({"target": {"commit": ref}}) is False


def test_locked_commit_tag_in_branch_field() -> None:
    assert _locked_commit(
        {"target": {"commit": "develop", "branch": "v1.2.3"}}) is True


# ── Low: docs/*.md spec false-positive ──────────────────────────────────────


def test_has_spec_ignores_generic_docs(tmp_path: Path) -> None:
    # #1755: a repo whose only docs are CONTRIBUTING.md/CHANGELOG.md must NOT
    # satisfy the spec check.
    _write(tmp_path / "docs" / "CONTRIBUTING.md", "# How to contribute")
    _write(tmp_path / "docs" / "CHANGELOG.md", "# Changes")
    assert _has_spec(tmp_path) is False


def test_has_spec_accepts_spec_like_docs(tmp_path: Path) -> None:
    _write(tmp_path / "docs" / "design.md", "# Design")
    assert _has_spec(tmp_path) is True


def test_has_spec_accepts_named_spec_file(tmp_path: Path) -> None:
    _write(tmp_path / "docs" / "spec.md", "# Spec")
    assert _has_spec(tmp_path) is True


# ── Low: untrusted-repo containment / DoS hardening ─────────────────────────


def test_safe_repo_path_rejects_escape(tmp_path: Path) -> None:
    assert _safe_repo_path(tmp_path, "../evil.sol") is None
    assert _safe_repo_path(tmp_path, "/etc/passwd") is None
    assert _safe_repo_path(tmp_path, "a/../../b.sol") is None
    assert _safe_repo_path(tmp_path, None) is None
    assert _safe_repo_path(tmp_path, "src/A.sol") == tmp_path / "src" / "A.sol"


def test_natspec_coverage_ignores_out_of_repo_inscope(tmp_path: Path) -> None:
    # #1755: an in-scope entry that escapes the repo must not be scanned — the
    # documented out-of-tree file must not inflate coverage.
    repo = tmp_path / "repo"
    repo.mkdir()
    _write(tmp_path / "outside.sol", "/// @notice documented\ncontract O {}")
    assert _natspec_coverage(repo, {"inScope": ["../outside.sol"]}) == ""


def test_read_text_safe_skips_symlink_and_special(tmp_path: Path) -> None:
    # A symlink (attack vector for FIFO/device targets) is never opened.
    target = tmp_path / "real.md"
    target.write_text("hello")
    link = tmp_path / "link.md"
    link.symlink_to(target)
    assert _read_text_safe(link) == ""
    assert _read_text_safe(target) == "hello"
    assert _read_text_safe(tmp_path / "missing.md") == ""
    # A FIFO named like a doc must not hang the read.
    fifo = tmp_path / "pipe.md"
    os.mkfifo(fifo)
    assert _read_text_safe(fifo) == ""


def test_walk_suffix_does_not_follow_symlinked_dir(tmp_path: Path) -> None:
    # A symlinked-directory cycle must not loop; the target is walked once.
    (tmp_path / "real").mkdir()
    _write(tmp_path / "real" / "a.md", "x")
    (tmp_path / "loop").symlink_to(tmp_path)  # cycle back to root
    found = list(_walk_suffix(tmp_path, ".md"))
    assert [p.name for p in found] == ["a.md"]


# ── Low: run_intake output_dir signature parity (writes nothing) ────────────


def test_run_intake_does_not_write_artifact(tmp_path: Path) -> None:
    # The caller persists intake.json; run_intake only computes the model.
    out = tmp_path / "out"
    out.mkdir()
    run_intake(tmp_path, {"inScope": ["src/A.sol"]}, output_dir=out)
    assert list(out.iterdir()) == []


# ── regression: locked-via-branch when commit empty/moving (phase-0 review) ──


def test_locked_commit_tag_in_branch_when_commit_empty() -> None:
    # The commit field is often left empty while the branch pins a release tag.
    assert _locked_commit({"target": {"commit": "", "branch": "v1.2.3"}}) is True


def test_locked_commit_tag_in_branch_when_commit_is_moving_ref() -> None:
    assert _locked_commit({"target": {"commit": "main", "branch": "v1.2.3"}}) is True


def test_locked_commit_moving_branch_still_false() -> None:
    assert _locked_commit({"target": {"commit": "", "branch": "main"}}) is False


def test_has_spec_accepts_top_level_named_doc(tmp_path: Path) -> None:
    # A root-level Architecture.md reads like a spec — the case-sensitive globs
    # only caught spec*/SPEC*/whitepaper*, so apply the semantic name match here.
    _write(tmp_path / "Architecture.md", "# Architecture")
    assert _has_spec(tmp_path) is True


def test_has_spec_ignores_top_level_readme(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "# Readme")
    _write(tmp_path / "CHANGELOG.md", "# Changes")
    assert _has_spec(tmp_path) is False
