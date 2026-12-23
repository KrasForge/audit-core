"""Tests for Phase 9 remediation expansion — #708 PoC re-run + #709 diff re-scan."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from audit_core.models import StaticAnalysisFinding
from audit_core.phases.p9_remediation.automated_remediation import (
    reexecute_poc,
    run_automated_remediation,
    verify_fixes,
)
from audit_core.phases.p9_remediation.semi_automated_remediation import (
    diff_scoped_rescan,
    run_semi_automated_remediation,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def _result(returncode: int, stdout: str = "", stderr: str = "") -> object:
    return type("R", (), {"returncode": returncode, "stdout": stdout,
                          "stderr": stderr})()


# ── #708 reexecute_poc ───────────────────────────────────────────────────


def test_reexecute_poc_exploit_still_works() -> None:
    poc = {"command": "forge test --match-test testExploit"}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=_result(0),
    ):
        assert reexecute_poc(Path("/tmp"), poc) == "exploit-still-works"


def test_reexecute_poc_exploit_neutralised() -> None:
    poc = {"command": "forge test --match-test testExploit"}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=_result(1),
    ):
        assert reexecute_poc(Path("/tmp"), poc) == "exploit-neutralised"


def test_reexecute_poc_compile_error_is_not_runnable() -> None:
    # A non-zero exit from a post-fix compile break must NOT read as neutralised.
    poc = {"command": "forge test --match-test testExploit"}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=_result(1, stderr="Error: Compiler error: expected ';'"),
    ):
        assert reexecute_poc(Path("/tmp"), poc) == "not-runnable"


def test_reexecute_poc_missing_test_is_not_runnable() -> None:
    poc = {"command": "forge test --match-test testExploit"}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=_result(1, stdout="No tests match the provided pattern"),
    ):
        assert reexecute_poc(Path("/tmp"), poc) == "not-runnable"


def test_reexecute_poc_evm_panic_revert_is_neutralised() -> None:
    # #3905: Foundry prints a Solidity Panic(uint256) revert on the failing
    # test line. That is the exploit reverting on checked arithmetic after the
    # fix, not a tooling failure.
    poc = {"command": "forge test --match-test testExploit"}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=_result(1, stdout=(
            "[FAIL: panic: arithmetic underflow or overflow (0x11)] "
            "testExploit() (gas: 41234)")),
    ):
        assert reexecute_poc(Path("/tmp"), poc) == "exploit-neutralised"


def test_reexecute_poc_rust_tool_panic_is_not_runnable() -> None:
    # #3905: a panic in the tool itself, with no test result line, is tooling.
    poc = {"command": "forge test --match-test testExploit"}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=_result(101, stderr=(
            "thread 'main' panicked at crates/forge/src/lib.rs:12:5:\n"
            "called `Option::unwrap()` on a `None` value")),
    ):
        assert reexecute_poc(Path("/tmp"), poc) == "not-runnable"


def test_reexecute_poc_timeout_is_not_runnable() -> None:
    # #1654: runner.run returns rc 124 on timeout — a PoC that hangs against the
    # patched code never finished, so it must NOT be read as a neutralised
    # exploit (that would be a false "fixed" verdict). Both the rc and the
    # timeout note in stderr should route it to not-runnable.
    poc = {"command": "forge test --match-test testExploit"}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=_result(124, stderr="[runner] `forge` timed out after 180s"),
    ):
        assert reexecute_poc(Path("/tmp"), poc) == "not-runnable"


def test_reexecute_poc_genuine_revert_still_neutralised() -> None:
    # A real assertion/revert (test ran, failed) is still neutralised.
    poc = {"command": "forge test --match-test testExploit"}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=_result(1, stdout="[FAIL: revert: reentrancy guard] testExploit"),
    ):
        assert reexecute_poc(Path("/tmp"), poc) == "exploit-neutralised"


def test_reexecute_poc_empty_command() -> None:
    assert reexecute_poc(Path("/tmp"), {"command": ""}) == "not-runnable"
    assert reexecute_poc(Path("/tmp"), {}) == "not-runnable"


def test_reexecute_poc_skip_tools() -> None:
    poc = {"command": "forge test"}
    assert reexecute_poc(Path("/tmp"), poc, skip_tools=True) == "not-runnable"


def test_reexecute_poc_tool_unavailable() -> None:
    poc = {"command": "forge test"}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=False,
    ):
        assert reexecute_poc(Path("/tmp"), poc) == "not-runnable"


def test_reexecute_poc_run_raises() -> None:
    poc = {"command": "forge test"}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        side_effect=RuntimeError("boom"),
    ):
        assert reexecute_poc(Path("/tmp"), poc) == "not-runnable"


# ── verify_fixes wiring ──────────────────────────────────────────────────


def test_verify_fixes_no_validated_findings_regression(tmp_path: Path) -> None:
    findings = {"findings": [{"id": "H-01", "title": "bug"}]}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[{"hash": "abc", "message": "fix H-01"}],
    ):
        fixes = verify_fixes(tmp_path, findings, skip_tools=True)
    assert len(fixes) == 1
    # A commit message that merely references the id, with no verifiable
    # code change at the locus, is "fix-referenced" not "fix-identified" (#1221).
    assert fixes[0].status == "fix-referenced"
    assert fixes[0].pocResult == ""


def test_verify_fixes_populates_poc_result(tmp_path: Path) -> None:
    findings = {"findings": [{"id": "H-01", "title": "bug", "file": "src/V.sol"}]}
    validated = {
        "findings": [
            {"id": "H-01", "poc": {"command": "forge test --match-test testExploit"}},
        ],
    }
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[{"hash": "abc", "message": "fix H-01"}],
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=_result(1),
    ):
        fixes = verify_fixes(
            tmp_path, findings, validated_findings=validated, skip_tools=False,
        )
    assert fixes[0].pocResult == "exploit-neutralised"


def test_verify_fixes_no_poc_for_finding(tmp_path: Path) -> None:
    findings = {"findings": [{"id": "H-01", "title": "bug"}]}
    validated = {"findings": [{"id": "M-99", "poc": {"command": "forge test"}}]}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[{"hash": "abc", "message": "fix H-01"}],
    ):
        fixes = verify_fixes(
            tmp_path, findings, validated_findings=validated, skip_tools=True,
        )
    assert fixes[0].pocResult == ""


def test_run_remediation_wires_validated_findings(tmp_path: Path) -> None:
    findings = {"findings": [{"id": "H-01", "title": "bug"}]}
    validated = {
        "findings": [{"id": "H-01", "poc": {"command": "forge test"}}],
    }
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[{"hash": "abc", "message": "fix H-01"}],
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.which",
        return_value=True,
    ), patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=_result(0),
    ):
        result = run_automated_remediation(
            tmp_path, findings, validated_findings=validated, skip_tools=False,
        )
    assert result.fixes[0].pocResult == "exploit-still-works"


# ── #709 diff_scoped_rescan ──────────────────────────────────────────────


_VAULT_DIFF = """\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -8,3 +8,5 @@
 contract Vault {
     function pull(address t) external {
+        (bool ok, ) = t.call{value: 1}("");
+        require(ok);
     }
"""


def test_diff_scoped_rescan_added_line(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", """\
contract Vault {
    function pull(address t) external {
        (bool ok, ) = t.call{value: 1}("");
        require(ok);
    }
}
""")
    finding = StaticAnalysisFinding(
        detector="lowlevel-call",
        file="src/Vault.sol",
        line=10,
        description="unchecked low-level call",
    )
    with patch(
        "audit_core.phases.p3_automated_triage.scan_all.run_findings",
        return_value=[("scan", [finding])],
    ):
        hits, note = diff_scoped_rescan(tmp_path, _VAULT_DIFF)
    assert len(hits) == 1
    assert "lowlevel-call src/Vault.sol:10 unchecked low-level call" == hits[0]
    assert note == ""


def test_diff_scoped_rescan_filters_non_added_line(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}\n")
    finding = StaticAnalysisFinding(
        detector="lowlevel-call",
        file="src/Vault.sol",
        line=999,
        description="not on an added line",
    )
    with patch(
        "audit_core.phases.p3_automated_triage.scan_all.run_findings",
        return_value=[("scan", [finding])],
    ):
        hits, note = diff_scoped_rescan(tmp_path, _VAULT_DIFF)
    assert hits == []
    assert note == ""


def test_diff_scoped_rescan_no_solidity(tmp_path: Path) -> None:
    diff = (
        "diff --git a/README.md b/README.md\n"
        "--- a/README.md\n"
        "+++ b/README.md\n"
        "@@ -1,1 +1,2 @@\n"
        " hello\n"
        "+world\n"
    )
    hits, note = diff_scoped_rescan(tmp_path, diff)
    assert hits == []
    assert note == ""


def test_diff_scoped_rescan_missing_file(tmp_path: Path) -> None:
    # File referenced by the diff does not exist → no sources → [].
    hits, note = diff_scoped_rescan(tmp_path, _VAULT_DIFF)
    assert hits == []
    assert note == ""


def test_diff_scoped_rescan_degrades_on_error(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}\n")
    with patch(
        "audit_core.phases.p3_automated_triage.scan_all.run_findings",
        side_effect=RuntimeError("detector blew up"),
    ):
        hits, note = diff_scoped_rescan(tmp_path, _VAULT_DIFF)
    # A crashing detector must be distinguishable from a clean scan: no hits,
    # but a non-empty degradation note.
    assert hits == []
    assert "detector error" in note
    assert "detector blew up" in note


def test_diff_scoped_rescan_truncates(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}\n")
    finding = StaticAnalysisFinding(
        detector="lowlevel-call",
        file="src/Vault.sol",
        line=10,
        description="x" * 500,
    )
    with patch(
        "audit_core.phases.p3_automated_triage.scan_all.run_findings",
        return_value=[("scan", [finding])],
    ):
        hits, _note = diff_scoped_rescan(tmp_path, _VAULT_DIFF)
    assert len(hits[0]) == 200


# ── integration through the 9B orchestrator ──────────────────────────────


def test_run_semi_automated_flows_diff_scoped(tmp_path: Path, monkeypatch) -> None:
    _write(tmp_path / "src" / "Vault.sol", """\
contract Vault {
    function pull(address t) external {
        (bool ok, ) = t.call{value: 1}("");
        require(ok);
    }
}
""")
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": "abc"}]}
    monkeypatch.setattr(
        "audit_core.phases.p9_remediation.semi_automated_remediation._fix_diff",
        lambda repo, commit, *, skip_tools=False: _VAULT_DIFF,
    )
    finding = StaticAnalysisFinding(
        detector="lowlevel-call",
        file="src/Vault.sol",
        line=10,
        description="unchecked low-level call",
    )
    monkeypatch.setattr(
        "audit_core.phases.p3_automated_triage.scan_all.run_findings",
        lambda sources, **_: [("scan", [finding])],
    )
    rv = run_semi_automated_remediation(tmp_path, remediation)
    assert len(rv.reviews) == 1
    assert rv.reviews[0].diffScopedFindings
    assert "src/Vault.sol:10" in rv.reviews[0].diffScopedFindings[0]
    assert any("fix-diff detector hit" in n for n in rv.regressionRiskNotes)
