"""The functional-core / imperative-shell boundary, with rounding_scan as the
reference exemplar (#2050).

The pure core must perform *no* I/O — no file reads, no subprocess, no network.
These tests operationalize that boundary: they patch the effectful primitives to
raise, then call each pure core function and assert it still produces its result.
The shell (`scan_repo`) is where the single file-I/O call lives.
"""

from __future__ import annotations

import builtins
import subprocess

import pytest

from audit_core.phases.p3_automated_triage import rounding_scan

_BAD = """
pragma solidity ^0.8.0;
contract C {
    function withdrawFee(uint256 a) public returns (uint256) {
        return a / 2;            // protocol-owed value floored -> caller underpays
    }
}
"""


@pytest.fixture
def no_io(monkeypatch):
    """Make any file/subprocess call explode, so a pure function that secretly
    does I/O fails loudly."""
    def _boom_open(*a, **k):
        raise AssertionError("pure core must not open files")

    def _boom_run(*a, **k):
        raise AssertionError("pure core must not spawn subprocesses")

    monkeypatch.setattr(builtins, "open", _boom_open)
    monkeypatch.setattr(subprocess, "run", _boom_run)
    monkeypatch.setattr(subprocess, "Popen", _boom_run)


class TestPureCoreDoesNoIO:
    def test_find_rounding_sites_is_pure(self, no_io):
        assert rounding_scan.find_rounding_sites(_BAD, "C.sol")

    def test_classify_rounding_is_pure(self, no_io):
        assert rounding_scan.classify_rounding(_BAD, "C.sol")

    def test_scan_findings_is_pure(self, no_io):
        findings = rounding_scan.scan_findings([("C.sol", _BAD)])
        assert findings and all(f.detector for f in findings)

    def test_build_run_is_pure(self, no_io):
        run = rounding_scan.build_run(rounding_scan.scan_findings([("C.sol", _BAD)]))
        assert run.tool == "rounding-scan"

    def test_fold_into_static_analysis_is_pure(self, no_io):
        findings = rounding_scan.scan_findings([("C.sol", _BAD)])
        folded = rounding_scan.fold_into_static_analysis(None, findings)
        assert "runs" in folded


class TestShellOwnsIO:
    def test_scan_repo_reads_from_disk(self, tmp_path):
        # The shell reads real files; the pure core it delegates to does not.
        src = tmp_path / "C.sol"
        src.write_text(_BAD)
        findings = rounding_scan.scan_repo(tmp_path)
        assert isinstance(findings, list)
