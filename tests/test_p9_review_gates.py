"""Phase-9 verification gates: the checks that decide accept/reject.

Each test below reproduces a defect where a p9 gate reached the *wrong verdict*
— accepting a live exploit, rejecting a correct fix, or staying silent on a bad
one — rather than merely mis-reporting.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import FixDiffReview, RemediationReview
from audit_core.phases.p9_remediation.fix_verdict_proposals import (
    prepare_rootcause_verdict_tasks,
)
from audit_core.phases.p9_remediation.manual_remediation import derive_statuses
from audit_core.phases.p9_remediation.semi_automated_remediation import (
    _added_line_numbers,
    _removed_line_counts,
    _touched_files,
    classify_fix_vs_mitigation,
    detect_suspicious,
    scan_regression,
)

_LIVE_EXPLOIT = {"fixes": [{
    "findingId": "F-1", "status": "fix-identified",
    "pocResult": "exploit-still-works", "regressionResult": "fail",
}]}


def _review(classification: str) -> RemediationReview:
    return RemediationReview(
        reviews=[FixDiffReview(findingId="F-1", classification=classification)],
    )


# ── #2227 — a mitigation that does not stop the exploit is not a mitigation ──


def test_mitigation_with_live_poc_is_not_accepted() -> None:
    """The ladder tested `classification == "mitigation"` *before* the
    PoC/regression gate, so a mitigation-classified fix was stamped
    `mitigated`/`accept` with an empty note even though the re-run PoC still
    reproduced the exploit. `classify_fix_vs_mitigation` assigns `mitigation` to
    any guard-added diff carrying a pause/cap/timelock marker — a routine shape
    — so a Medium/Low finding with a live exploit was signed off and reported to
    the client as mitigated."""
    status = derive_statuses(_LIVE_EXPLOIT, _review("mitigation"))[0]
    assert status.status == "partial"
    assert status.verdict == "reject"
    assert "exploit-still-works" in status.note


def test_plain_fix_with_live_poc_still_rejected() -> None:
    status = derive_statuses(_LIVE_EXPLOIT, _review("fix"))[0]
    assert (status.status, status.verdict) == ("partial", "reject")


def test_genuine_mitigation_is_still_accepted() -> None:
    clean = {"fixes": [{
        "findingId": "F-1", "status": "fix-identified",
        "pocResult": "exploit-neutralised", "regressionResult": "pass",
    }]}
    status = derive_statuses(clean, _review("mitigation"))[0]
    assert (status.status, status.verdict) == ("mitigated", "accept")


# ── #2228 — a deleted test file must be visible to the guard ────────────


_DELETED_TEST_DIFF = """diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -1,2 +1,3 @@
 contract Vault {
+    modifier guard() { _; }
diff --git a/test/VaultInvariant.t.sol b/test/VaultInvariant.t.sol
deleted file mode 100644
--- a/test/VaultInvariant.t.sol
+++ /dev/null
@@ -1,3 +0,0 @@
-contract VaultInvariant {
-    function invariant_solvency() public {}
-}
"""


def test_deleted_test_file_is_seen_and_flagged() -> None:
    """`+++ /dev/null` — what git emits for a deleted file — matched neither
    walker's `^\\+\\+\\+ b/` regex, so the deleted test was invisible and its
    removals landed on the previously-seen file. Deleting outright the test that
    caught the bug is the canonical bad fix, and it was exactly the case that
    escaped."""
    assert "test/VaultInvariant.t.sol" in _touched_files(_DELETED_TEST_DIFF)
    assert _removed_line_counts(_DELETED_TEST_DIFF).get("test/VaultInvariant.t.sol") == 3
    assert "src/Vault.sol" not in _removed_line_counts(_DELETED_TEST_DIFF)

    suspicious, reasons = detect_suspicious(
        _DELETED_TEST_DIFF, _touched_files(_DELETED_TEST_DIFF), {"file": "src/Vault.sol"},
    )
    assert suspicious, reasons
    assert any("test" in r for r in reasons)


def test_added_test_lines_are_not_blamed_for_a_deleted_source_file() -> None:
    """The mirror image: removals fell through to the previous file, so a commit
    that adds to a test file and deletes a source file was flagged as deleting
    test lines."""
    diff = """diff --git a/test/Helper.t.sol b/test/Helper.t.sol
--- a/test/Helper.t.sol
+++ b/test/Helper.t.sol
@@ -1,1 +1,4 @@
 contract Helper {
+    function a() public {}
diff --git a/src/Legacy.sol b/src/Legacy.sol
deleted file mode 100644
--- a/src/Legacy.sol
+++ /dev/null
@@ -1,3 +0,0 @@
-contract Legacy {
-    uint256 x;
-}
"""
    counts = _removed_line_counts(diff)
    assert counts.get("test/Helper.t.sol", 0) == 0
    assert counts.get("src/Legacy.sol") == 3


# ── #2233 — the no-newline marker is not a context line ─────────────────


def test_no_newline_marker_does_not_shift_added_line_numbers() -> None:
    """`\\ No newline at end of file` fell through to the context-line branch and
    incremented the counter, so every added line after it was mapped one line
    too high — `diff_scoped_rescan` then kept or dropped the wrong detector
    hits, in both directions, silently. 9A's parser already skipped it."""
    diff = (
        "--- a/src/A.sol\n"
        "+++ b/src/A.sol\n"
        "@@ -1,3 +1,4 @@\n"
        " line1\n"
        "-old\n"
        "\\ No newline at end of file\n"
        "+new1\n"
        "+new2\n"
    )
    assert _added_line_numbers(diff) == {"src/A.sol": {2, 3}}


# ── #2229 — a function-local is not a new storage slot ──────────────────


def test_function_local_is_not_a_new_storage_var() -> None:
    """Unscoped, `_STORAGE_SIMPLE_RE` reported every function-local declaration
    as a new storage variable. On an upgradeable target that flipped
    `storageLayoutSafe` to False → `reject` → blocked sign-off, so a correct fix
    that happened to declare a local was auto-rejected."""
    diff = """diff --git a/src/V.sol b/src/V.sol
--- a/src/V.sol
+++ b/src/V.sol
@@ -10,3 +10,6 @@ function withdraw(uint256 a) external {
     require(a > 0);
+    uint256 total;
+    address recipient;
+    total = 1;
 }
"""
    assert scan_regression(diff)[1] == []


def test_contract_level_declaration_is_still_flagged() -> None:
    diff = """diff --git a/src/V.sol b/src/V.sol
--- a/src/V.sol
+++ b/src/V.sol
@@ -3,2 +3,4 @@ contract V {
 uint256 existing;
+uint256 newTotal;
+uint256 public newFee;
"""
    assert scan_regression(diff)[1] == ["uint256 newTotal;", "uint256 public newFee;"]


# ── #2234 — MockVault.sol is not Vault.sol ──────────────────────────────


def test_touching_only_a_mock_is_flagged_as_unrelated() -> None:
    """`base not in f and f not in base` treated a finding's filename as related
    to any same-named neighbour, so a fix that changes a mock instead of the
    vulnerable contract passed review unflagged — the path-substring weakness
    #1221 fixed in the sibling 9A helper, never carried across."""
    suspicious, reasons = detect_suspicious("", ["src/MockVault.sol"], {"file": "Vault.sol"})
    assert suspicious, reasons


def test_touching_the_real_file_is_not_flagged() -> None:
    assert detect_suspicious("", ["src/Vault.sol"], {"file": "Vault.sol"}) == (False, [])


# ── #2237 — legacy fix-status spellings must still get review tasks ─────


def test_legacy_fix_statuses_produce_review_tasks(tmp_path: Path) -> None:
    """#1230 established that a remediation.json hand-edited against the older
    documented vocabulary must still be honoured. The prepare step filtered on
    the code spellings only, so the fixes marked most confidently complete got
    no independent root-cause review — the inverse of the intent."""
    for status in ("verified", "incomplete", "new-issue-introduced"):
        result = prepare_rootcause_verdict_tasks(
            {"fixes": [{"findingId": "F-1", "status": status, "commitHash": "abc"}]},
            {"findings": []}, repo=tmp_path, skip_tools=True,
        )
        assert result["taskCount"] == 1, f"{status} produced no review task"


def test_not_fixed_still_produces_no_task(tmp_path: Path) -> None:
    result = prepare_rootcause_verdict_tasks(
        {"fixes": [{"findingId": "F-1", "status": "not-fixed", "commitHash": "abc"}]},
        {"findings": []}, repo=tmp_path, skip_tools=True,
    )
    assert result["taskCount"] == 0


# ── #2239 — only guard-added can be a mitigation ────────────────────────


def test_only_guard_added_yields_mitigation() -> None:
    paused = "+ whenNotPaused"
    assert classify_fix_vs_mitigation("guard-added", paused) == "mitigation"
    for category in ("logic-rewrite", "removal", "access-tightened", "other"):
        assert classify_fix_vs_mitigation(category, paused) == "fix"
