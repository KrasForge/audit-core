"""Tests for Phase 9B — Semi-Automated Remediation Review (#539)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import FixDiffReview, RemediationReview
from audit_core.phases.p9_remediation.semi_automated_remediation import (
    classify_fix,
    classify_fix_vs_mitigation,
    detect_incomplete_fix,
    detect_suspicious,
    run_semi_automated_remediation,
    scan_fix_induced,
    scan_regression,
)

_ACCESS_DIFF = """\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@
-    function setFee(uint f) external {
+    function setFee(uint f) external onlyOwner {
         fee = f;
     }
"""

_GUARD_DIFF = """\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@
     function withdraw(uint a) external {
+        require(a <= balance[msg.sender], "insufficient");
         balance[msg.sender] -= a;
     }
"""

_REMOVAL_DIFF = """\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@
-    function dangerous() external {
-        selfdestruct(payable(msg.sender));
-    }
-
"""


def test_classify_access_tightened() -> None:
    assert classify_fix(_ACCESS_DIFF) == "access-tightened"


def test_classify_guard_added() -> None:
    assert classify_fix(_GUARD_DIFF) == "guard-added"


def test_classify_removal() -> None:
    assert classify_fix(_REMOVAL_DIFF) == "removal"


def test_classify_empty() -> None:
    assert classify_fix("") == "unknown"


def test_scan_regression_external_call() -> None:
    diff = (
        "+++ b/src/V.sol\n"
        "+        (bool ok, ) = target.call{value: amt}(\"\");\n"
        "+        uint256 newVar;\n"
    )
    ext, storage, priv = scan_regression(diff)
    assert any("call{" in c for c in ext)


def test_scan_regression_storage_var() -> None:
    diff = "+++ b/src/V.sol\n+    uint256 public newTotal;\n"
    _ext, storage, _priv = scan_regression(diff)
    assert storage


def test_scan_regression_privileged_path() -> None:
    diff = "+++ b/src/V.sol\n+        require(msg.sender == owner);\n"
    _ext, _storage, priv = scan_regression(diff)
    assert priv


def test_detect_suspicious_deleted_test() -> None:
    diff = (
        "+++ b/test/Vault.t.sol\n"
        "diff --git a/test/Vault.t.sol b/test/Vault.t.sol\n"
        "-    function testGuard() public {}\n"
    )
    suspicious, reasons = detect_suspicious(
        diff, ["test/Vault.t.sol"], {"file": "src/Vault.sol"},
    )
    assert suspicious
    assert reasons


def test_detect_suspicious_added_test_file_not_flagged() -> None:
    # A fix that deletes a line in src/ but only ADDS a new test file must not
    # trip the deleted-tests guard (#1225).
    diff = (
        "diff --git a/src/Vault.sol b/src/Vault.sol\n"
        "--- a/src/Vault.sol\n"
        "+++ b/src/Vault.sol\n"
        "@@ -1,2 +1,1 @@\n"
        "-    uint256 dead;\n"
        "diff --git a/test/Fix.t.sol b/test/Fix.t.sol\n"
        "--- /dev/null\n"
        "+++ b/test/Fix.t.sol\n"
        "@@ -0,0 +1,1 @@\n"
        "+    function testFix() public {}\n"
    )
    _suspicious, reasons = detect_suspicious(
        diff, ["src/Vault.sol", "test/Fix.t.sol"], {"file": "src/Vault.sol"},
    )
    assert not any("deletes lines in test file" in r for r in reasons)


def test_detect_incomplete_fix_cross_ref() -> None:
    finding = {"classification": "reentrancy", "file": "src/A.sol"}
    triage = {"findings": [
        {"classification": "reentrancy", "file": "src/B.sol"},
    ]}
    locs = detect_incomplete_fix(finding, triage, ["src/A.sol"])
    assert "src/B.sol" in locs


def test_detect_incomplete_fix_p4_finding_recovers_category() -> None:
    # #1218: the p4 Finding has no category; recover it from the matching
    # triaged finding (by id), then cross-ref the same impactCategory.
    finding = {"id": "F-001", "file": "src/A.sol"}  # p4 shape, no category
    triage = {"findings": [
        {"id": "F-001", "impactCategory": "reentrancy",
         "poc": {"file": "src/A.sol"}},
        {"id": "F-002", "impactCategory": "reentrancy",
         "poc": {"file": "src/B.sol"}},
    ]}
    locs = detect_incomplete_fix(finding, triage, ["src/A.sol"])
    assert "src/B.sol" in locs
    assert "src/A.sol" not in locs  # the fixed file is excluded


def test_detect_incomplete_fix_p3_triage_buckets() -> None:
    # #1218: p3 triage.json uses confirmedLeads/suspicious with category+file.
    finding = {"impactCategory": "reentrancy", "file": "src/A.sol"}
    triage = {
        "confirmedLeads": [{"category": "reentrancy", "file": "src/C.sol"}],
        "suspicious": [{"category": "reentrancy", "file": "src/D.sol"}],
    }
    locs = detect_incomplete_fix(finding, triage, ["src/A.sol"])
    assert "src/C.sol" in locs
    assert "src/D.sol" in locs


def test_scan_fix_induced_delegatecall() -> None:
    diff = "+++ b/src/V.sol\n+        addr.delegatecall(data);\n"
    assert "delegatecall-introduced" in scan_fix_induced(diff)


def test_classify_fix_vs_mitigation() -> None:
    assert classify_fix_vs_mitigation("removal", "") == "fix"
    diff = "+++ b/src/V.sol\n+        whenNotPaused\n"
    assert classify_fix_vs_mitigation("guard-added", diff) == "mitigation"


def test_run_empty() -> None:
    rv = run_semi_automated_remediation(Path("/tmp"), {})
    assert isinstance(rv, RemediationReview)
    assert rv.reviews == []


def test_run_with_fix_no_commit(tmp_path: Path) -> None:
    remediation = {"fixes": [
        {"findingId": "H-01", "commitHash": "", "status": "no-fix-found"},
    ]}
    rv = run_semi_automated_remediation(tmp_path, remediation)
    assert len(rv.reviews) == 1
    assert rv.reviews[0].findingId == "H-01"
    assert isinstance(rv.reviews[0], FixDiffReview)


def test_run_storage_layout_flag_for_proxy(tmp_path, monkeypatch) -> None:
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": "abc"}]}
    scope = {"upgradeModel": "UUPS"}
    monkeypatch.setattr(
        "audit_core.phases.p9_remediation.semi_automated_remediation._fix_diff",
        lambda repo, commit, *, skip_tools=False:
            "+++ b/src/V.sol\n+    uint256 public added;\n",
    )
    rv = run_semi_automated_remediation(tmp_path, remediation, scope=scope)
    assert rv.reviews[0].storageLayoutSafe is False
    assert any("storage" in n for n in rv.regressionRiskNotes)


def _storage_add_diff(repo, commit, *, skip_tools=False):
    return "+++ b/src/V.sol\n+    uint256 public added;\n"


def test_run_storage_layout_flag_from_fingerprint(tmp_path, monkeypatch) -> None:
    # #1226: with scope silent on upgradeModel, the fingerprint's detected value
    # drives the proxy storage-layout check.
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": "abc"}]}
    monkeypatch.setattr(
        "audit_core.phases.p9_remediation.semi_automated_remediation._fix_diff",
        _storage_add_diff,
    )
    rv = run_semi_automated_remediation(
        tmp_path, remediation, scope={}, fingerprint={"upgradeModel": "transparent"},
    )
    assert rv.reviews[0].storageLayoutSafe is False


def test_non_upgradeable_fingerprint_none_skips_storage_flag(tmp_path, monkeypatch) -> None:
    # upgradeModel "none" means not upgradeable → the storage flag is not raised.
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": "abc"}]}
    monkeypatch.setattr(
        "audit_core.phases.p9_remediation.semi_automated_remediation._fix_diff",
        _storage_add_diff,
    )
    rv = run_semi_automated_remediation(
        tmp_path, remediation, scope={}, fingerprint={"upgradeModel": "none"},
    )
    assert rv.reviews[0].storageLayoutSafe is True


def test_skip_tools_suppresses_git_show(tmp_path, monkeypatch) -> None:
    # #1275: --skip-tools must suppress git show + detector subprocesses in 9B.
    (tmp_path / ".git").mkdir()
    calls: list = []

    def fake_run(cmd, *a, **k):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()

    monkeypatch.setattr(
        "audit_core.phases.p9_remediation.semi_automated_remediation.run", fake_run)
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": "abc123"}]}
    rv = run_semi_automated_remediation(tmp_path, remediation, skip_tools=True)
    assert rv.reviews[0].filesTouched == []
    assert not any("git" in str(c) for c in calls)


def test_run_serialisable(tmp_path: Path) -> None:
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": ""}]}
    rv = run_semi_automated_remediation(tmp_path, remediation)
    text = json.dumps(rv.to_dict(), indent=2)
    assert "reviews" in json.loads(text)


# ── #1279 degradation provenance (p9B) ─────────────────────────────────────


def test_degraded_when_remediation_missing_or_empty() -> None:
    # Missing/empty remediation.json → no fixes to review → degraded (unknown),
    # not a "clean review".
    rv = run_semi_automated_remediation(Path("/tmp"), {})
    assert rv.reviews == []
    assert rv.degraded is True
    rv2 = run_semi_automated_remediation(Path("/tmp"), {"fixes": []})
    assert rv2.degraded is True


def test_not_degraded_when_fixes_present(tmp_path: Path) -> None:
    # A remediation with fixes produces a real review → NOT degraded, reads as
    # before.
    remediation = {"fixes": [
        {"findingId": "H-01", "commitHash": "", "status": "no-fix-found"},
    ]}
    rv = run_semi_automated_remediation(tmp_path, remediation)
    assert len(rv.reviews) == 1
    assert rv.degraded is False
    assert rv.to_dict()["degraded"] is False
