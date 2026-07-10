"""Golden fixtures and wiring tests for the Vyper version-advisory vyper-scan pass."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.vyper_scan import find_vyper_issues

# Pinned to a version in the @nonreentrant advisory range (0.2.15-0.3.0).
BAD_VERSION = """# @version 0.3.0

@external
@nonreentrant("lock")
def withdraw():
    pass
"""

BAD_VERSION_PRAGMA = "# pragma version 0.2.16\n"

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
