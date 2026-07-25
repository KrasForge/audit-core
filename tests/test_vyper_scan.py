"""Golden fixtures and wiring tests for the Vyper version-advisory vyper-scan pass."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.vyper_scan import (
    find_vyper_issues,
    scan_findings,
)

# Pinned to a version in the @nonreentrant advisory range (0.2.15-0.3.0).
BAD_VERSION = """# @version 0.3.0

@external
@nonreentrant("lock")
def withdraw():
    pass
"""

BAD_VERSION_PRAGMA = "# pragma version 0.2.16\n"

# Same known-bad pin, but the contract applies NO @nonreentrant guard, so the
# load-bearing @nonreentrant miscompilation cannot apply to it.
BAD_VERSION_NO_LOCK = """# @version 0.3.0

@external
def withdraw():
    pass
"""

# A @nonreentrant mention that only lives in a `#` comment is not a real guard.
BAD_VERSION_LOCK_IN_COMMENT = """# @version 0.3.0
# TODO: add @nonreentrant("lock") before mainnet

@external
def withdraw():
    pass
"""

# Floating / unpinned version pragmas.
FLOATING_CARET = "# @version ^0.3.0\n"
FLOATING_TILDE = "# pragma version ~=0.3.7\n"

# Good: an exact, advisory-clean pin.
GOOD_PINNED = """# @version 0.3.10

@external
def foo():
    pass
"""
GOOD_PINNED_NEW = "# pragma version 0.4.0\n"


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_vyper_issues([("C.vy", src)])}


def test_known_bad_version_flagged():
    assert "vyper-known-bad-version" in _shapes(BAD_VERSION)


def test_known_bad_pragma_version_flagged():
    assert "vyper-known-bad-version" in _shapes(BAD_VERSION_PRAGMA)


def test_floating_caret_flagged():
    assert "vyper-floating-version" in _shapes(FLOATING_CARET)


def test_floating_tilde_flagged():
    assert "vyper-floating-version" in _shapes(FLOATING_TILDE)


def test_pinned_clean_quiet():
    assert _shapes(GOOD_PINNED) == set()
    assert _shapes(GOOD_PINNED_NEW) == set()


def _known_bad(src: str):
    return next(
        i for i in find_vyper_issues([("C.vy", src)])
        if i.shape == "vyper-known-bad-version")


def test_known_bad_with_lock_keeps_high_confidence_and_specific_rationale():
    # BAD_VERSION applies a real @nonreentrant("lock") guard.
    issue = _known_bad(BAD_VERSION)
    assert issue.confidence == "high"
    assert "@nonreentrant" in issue.rationale
    # It attributes the exposure to *this* contract's guard.
    assert "may not hold" in issue.rationale


def test_known_bad_without_lock_lowers_confidence():
    # Regression for #1879: a bad-version pin with no @nonreentrant guard used
    # to fire at "high" confidence blaming the reentrancy-lock miscompilation.
    issue = _known_bad(BAD_VERSION_NO_LOCK)
    assert issue.confidence == "medium"


def test_known_bad_without_lock_does_not_overclaim_guard():
    issue = _known_bad(BAD_VERSION_NO_LOCK)
    # Must not claim this contract's guard fails when it has no guard.
    assert "may not hold" not in issue.rationale
    assert "no @nonreentrant guard" in issue.rationale


def test_nonreentrant_only_in_comment_is_not_a_lock():
    # A @nonreentrant appearing only inside a `#` comment must not upgrade the
    # advisory to the high-confidence guard-specific rationale.
    issue = _known_bad(BAD_VERSION_LOCK_IN_COMMENT)
    assert issue.confidence == "medium"
    assert "no @nonreentrant guard" in issue.rationale


def test_scan_findings_confidence_tracks_lock_presence():
    with_lock = scan_findings([("A.vy", BAD_VERSION)])
    without_lock = scan_findings([("B.vy", BAD_VERSION_NO_LOCK)])
    wl = next(f for f in with_lock if f.detector == "vyper-known-bad-version")
    wol = next(f for f in without_lock if f.detector == "vyper-known-bad-version")
    assert wl.confidence == "high"
    assert wol.confidence == "medium"
    # Severity is unchanged by the lock gating.
    assert wl.severity == wol.severity == "medium"


def test_floating_confidence_unchanged():
    findings = scan_findings([("C.vy", FLOATING_CARET)])
    f = next(x for x in findings if x.detector == "vyper-floating-version")
    assert f.confidence == "high"


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "contracts").mkdir(parents=True)
    (repo / "contracts" / "Pool.vy").write_text(BAD_VERSION)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "vyper-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "vyper-scan")
    assert any(f["detector"] == "vyper-known-bad-version" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import vyper_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(vyper_scan(str(repo), str(out)))
    assert any(r["tool"] == "vyper-scan" for r in payload["runs"])


def test_gather_skips_only_repo_relative_dirs(tmp_path):
    # _gather_vyper_sources intersected _SKIP_DIRS with the ABSOLUTE p.parts, so a
    # checkout living under any parent dir named lib/test/out/vendor/... dropped
    # every .vy source and the pass read as a clean repo. (#2572)
    from audit_core.phases.p3_automated_triage.vyper_scan import scan_repo

    for parent in ("lib", "tests", "node_modules", "clean"):
        repo = tmp_path / parent / "myrepo"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "Pool.vy").write_text(BAD_VERSION)
        findings = scan_repo(repo)
        assert [f.detector for f in findings] == ["vyper-known-bad-version"], parent
        assert findings[0].file == str(Path("contracts") / "Pool.vy")


def test_gather_still_prunes_vendored_dirs_inside_the_repo(tmp_path):
    # The repo-relative fix must not weaken pruning: a lib/ INSIDE the repo is
    # still vendored code and stays out of scope. (#2572)
    from audit_core.phases.p3_automated_triage.vyper_scan import scan_repo

    repo = tmp_path / "lib" / "myrepo"
    (repo / "lib" / "vendored").mkdir(parents=True)
    (repo / "lib" / "vendored" / "Dep.vy").write_text(BAD_VERSION)
    (repo / "contracts").mkdir(parents=True)
    (repo / "contracts" / "Pool.vy").write_text(BAD_VERSION)
    files = {f.file for f in scan_repo(repo)}
    assert files == {str(Path("contracts") / "Pool.vy")}
