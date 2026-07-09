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


def test_detect_incomplete_fix_cross_ref() -> None:
    finding = {"classification": "reentrancy", "file": "src/A.sol"}
    triage = {"findings": [
        {"classification": "reentrancy", "file": "src/B.sol"},
    ]}
    locs = detect_incomplete_fix(finding, triage, ["src/A.sol"])
    assert "src/B.sol" in locs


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
        lambda repo, commit: "+++ b/src/V.sol\n+    uint256 public added;\n",
    )
    rv = run_semi_automated_remediation(tmp_path, remediation, scope=scope)
    assert rv.reviews[0].storageLayoutSafe is False
    assert any("storage" in n for n in rv.regressionRiskNotes)


def test_run_serialisable(tmp_path: Path) -> None:
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": ""}]}
    rv = run_semi_automated_remediation(tmp_path, remediation)
    text = json.dumps(rv.to_dict(), indent=2)
    assert "reviews" in json.loads(text)
