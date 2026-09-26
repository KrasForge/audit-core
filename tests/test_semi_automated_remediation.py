"""Tests for Phase 9B — Semi-Automated Remediation Review (#539)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    FixDiffReview,
    RemediationReview,
    StaticAnalysisFinding,
)
from audit_core.phases.p9_remediation.semi_automated_remediation import (
    _production_diff,
    classify_fix,
    classify_fix_vs_mitigation,
    detect_incomplete_fix,
    detect_suspicious,
    diff_scoped_rescan,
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


def test_detect_incomplete_fix_from_confirmed_leads_bucket() -> None:
    # #1218: p3 triage.json uses confirmedLeads/suspicious with category+file.
    finding = {"impactCategory": "reentrancy", "file": "src/A.sol"}
    triage = {
        "confirmedLeads": [{"category": "reentrancy", "file": "src/C.sol"}],
    }
    locs = detect_incomplete_fix(finding, triage, ["src/A.sol"])
    assert "src/C.sol" in locs


def test_detect_incomplete_fix_from_suspicious_bucket() -> None:
    finding = {"impactCategory": "reentrancy", "file": "src/A.sol"}
    triage = {
        "suspicious": [{"category": "reentrancy", "file": "src/D.sol"}],
    }
    locs = detect_incomplete_fix(finding, triage, ["src/A.sol"])
    assert "src/D.sol" in locs


def test_scan_fix_induced_delegatecall() -> None:
    diff = "+++ b/src/V.sol\n+        addr.delegatecall(data);\n"
    assert "delegatecall-introduced" in scan_fix_induced(diff)


def test_classify_removal_is_root_cause_fix() -> None:
    assert classify_fix_vs_mitigation("removal", "") == "fix"


def test_classify_guard_with_pause_marker_is_mitigation() -> None:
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


def test_degraded_when_remediation_missing() -> None:
    # Missing remediation.json → no fixes to review → degraded (unknown), not a
    # "clean review".
    rv = run_semi_automated_remediation(Path("/tmp"), {})
    assert rv.reviews == []
    assert rv.degraded is True


def test_degraded_when_fixes_list_empty() -> None:
    # An explicit empty fixes list is equally "nothing reviewed".
    rv = run_semi_automated_remediation(Path("/tmp"), {"fixes": []})
    assert rv.degraded is True


def test_rows_without_assessment_are_still_degraded(tmp_path: Path) -> None:
    """#3542 — `degraded = not fixes` measured the wrong thing.

    This fixture is the reported shape: a fix row exists, and there is no
    commit and no diff behind it, so nothing about it was assessed. A run with
    37 of these came back `degraded: false` while every one of its 37 notes said
    "nothing about this fix was assessed". A tool that assessed nothing is
    degraded by definition, and the count of rows is not the measure of that.
    """
    remediation = {"fixes": [
        {"findingId": "H-01", "commitHash": "", "status": "no-fix-found"},
    ]}
    rv = run_semi_automated_remediation(tmp_path, remediation)
    assert len(rv.reviews) == 1
    assert rv.degraded is True
    assert rv.to_dict()["degraded"] is True
    assert "NONE was assessed" in rv.notes


# ── #1770 production-file scoping of the 9B classifiers ────────────────────

_MODULE = "audit_core.phases.p9_remediation.semi_automated_remediation"
_RUN_FINDINGS = "audit_core.phases.p3_automated_triage.scan_all.run_findings"

# A single fix commit that bundles the one-line source fix WITH its test; the
# test adds an external `.call()` that must not read as a fix-induced regression.
_MIXED_FIX_AND_TEST_DIFF = """\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -10,3 +10,4 @@
     function withdraw(uint a) external {
+        require(a <= bal, "insufficient");
         bal -= a;
     }
diff --git a/test/Vault.t.sol b/test/Vault.t.sol
--- a/test/Vault.t.sol
+++ b/test/Vault.t.sol
@@ -1,2 +1,3 @@
 contract VaultTest {
+        (bool ok, ) = target.call{value: 1}("");
     }
"""

# A change that lives ENTIRELY in a test file (additions only).
_TEST_ONLY_ADD_DIFF = """\
diff --git a/test/Vault.t.sol b/test/Vault.t.sol
--- a/test/Vault.t.sol
+++ b/test/Vault.t.sol
@@ -1,2 +1,4 @@
 contract VaultTest {
     function testPull() public {
+        (bool ok, ) = target.call{value: 1}("");
+        require(ok);
     }
"""


def test_production_diff_keeps_source_hunk() -> None:
    prod = _production_diff(_MIXED_FIX_AND_TEST_DIFF)
    assert "require(a <= bal" in prod


def test_production_diff_strips_test_hunk() -> None:
    prod = _production_diff(_MIXED_FIX_AND_TEST_DIFF)
    assert "target.call{value: 1}" not in prod


# A production contract whose name merely STARTS WITH "test" must not be
# mistaken for a test file and stripped (#1770 regression: the old
# `(test|tests|t/)` regex matched "test"/"tests" as a bare prefix).
_PROD_NAMED_LIKE_TEST_DIFF = """\
diff --git a/src/TestnetGateway.sol b/src/TestnetGateway.sol
--- a/src/TestnetGateway.sol
+++ b/src/TestnetGateway.sol
@@
-    function setFee(uint f) external {
+    function setFee(uint f) external onlyOwner {
         fee = f;
     }
"""

# A Foundry test file (Foo.t.sol) NOT under a test/ directory — the old regex
# missed the `.t.sol` suffix, so its lines leaked into the production diff.
_FOUNDRY_SUFFIX_TEST_DIFF = """\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -10,3 +10,4 @@
     function withdraw(uint a) external {
+        require(a <= bal, "insufficient");
         bal -= a;
     }
diff --git a/src/Vault.t.sol b/src/Vault.t.sol
--- a/src/Vault.t.sol
+++ b/src/Vault.t.sol
@@ -1,2 +1,3 @@
 contract VaultTest {
+        (bool ok, ) = target.call{value: 1}("");
     }
"""


def test_production_diff_keeps_file_named_like_test() -> None:
    # src/TestnetGateway.sol is production — its hunk must survive.
    prod = _production_diff(_PROD_NAMED_LIKE_TEST_DIFF)
    assert "external onlyOwner" in prod


def test_file_named_like_test_still_classified() -> None:
    # The classifier must still see the production change (not "unknown").
    prod = _production_diff(_PROD_NAMED_LIKE_TEST_DIFF)
    assert classify_fix(prod) == "access-tightened"


def test_production_diff_strips_foundry_suffix_test() -> None:
    # A Foo.t.sol test hunk must be stripped even without a test/ directory.
    prod = _production_diff(_FOUNDRY_SUFFIX_TEST_DIFF)
    assert "target.call{value: 1}" not in prod


def test_production_diff_keeps_source_beside_foundry_suffix_test() -> None:
    # ...while the sibling production hunk survives.
    prod = _production_diff(_FOUNDRY_SUFFIX_TEST_DIFF)
    assert "require(a <= bal" in prod


def test_mixed_commit_test_call_not_reported_as_new_external_call(
    tmp_path: Path, monkeypatch,
) -> None:
    # #1770: the `.call()` added in the bundled test must not surface as a
    # fix-induced external call.
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": "abc"}]}
    monkeypatch.setattr(
        f"{_MODULE}._fix_diff",
        lambda repo, commit, *, skip_tools=False: _MIXED_FIX_AND_TEST_DIFF,
    )
    rv = run_semi_automated_remediation(tmp_path, remediation)
    assert rv.reviews[0].newExternalCalls == []


def test_mixed_commit_classified_by_production_change(
    tmp_path: Path, monkeypatch,
) -> None:
    # #1770: the added/removed ratio must reflect the production change only, so
    # a one-line guard + a large test hunk still classifies as guard-added.
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": "abc"}]}
    monkeypatch.setattr(
        f"{_MODULE}._fix_diff",
        lambda repo, commit, *, skip_tools=False: _MIXED_FIX_AND_TEST_DIFF,
    )
    rv = run_semi_automated_remediation(tmp_path, remediation)
    assert rv.reviews[0].fixCategory == "guard-added"


def test_test_only_change_not_flagged_as_new_external_call(
    tmp_path: Path, monkeypatch,
) -> None:
    # #1770: a fix confined to a test file yields no regression notes.
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": "abc"}]}
    monkeypatch.setattr(
        f"{_MODULE}._fix_diff",
        lambda repo, commit, *, skip_tools=False: _TEST_ONLY_ADD_DIFF,
    )
    rv = run_semi_automated_remediation(tmp_path, remediation)
    assert rv.reviews[0].newExternalCalls == []
    assert rv.regressionRiskNotes == []


def test_test_only_change_not_classified_as_code_fix(
    tmp_path: Path, monkeypatch,
) -> None:
    # #1770: with no production hunk, there is nothing to categorise.
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": "abc"}]}
    monkeypatch.setattr(
        f"{_MODULE}._fix_diff",
        lambda repo, commit, *, skip_tools=False: _TEST_ONLY_ADD_DIFF,
    )
    rv = run_semi_automated_remediation(tmp_path, remediation)
    assert rv.reviews[0].fixCategory == "unknown"


# ── #1765 diff_scoped_rescan added-line contract ──────────────────────────

# A hunk that ADDS one line; its new-file line 10 is the only added line.
_RESCAN_ADD_DIFF = """\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -8,3 +8,4 @@
 contract Vault {
     function pull(address t) external {
+        (bool ok, ) = t.call{value: 1}("");
     }
"""

# A hunk that only REMOVES lines from a touched .sol — no added lines at all.
_RESCAN_REMOVAL_ONLY_DIFF = """\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -8,4 +8,2 @@
 contract Vault {
     function pull(address t) external {
-        (bool ok, ) = t.call{value: 1}("");
-        require(ok);
     }
"""


def _write_vault(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "Vault.sol").write_text(
        'contract Vault {\n'
        '    function pull(address t) external {\n'
        '        (bool ok, ) = t.call{value: 1}("");\n'
        '    }\n'
        '}\n'
    )


def test_diff_scoped_rescan_keeps_finding_on_added_line(
    tmp_path: Path, monkeypatch,
) -> None:
    _write_vault(tmp_path)
    finding = StaticAnalysisFinding(
        detector="lowlevel-call", file="src/Vault.sol", line=10,
        description="unchecked low-level call",
    )
    monkeypatch.setattr(_RUN_FINDINGS, lambda sources: [("scan", [finding])])
    hits, _note = diff_scoped_rescan(tmp_path, _RESCAN_ADD_DIFF)
    assert len(hits) == 1


def test_diff_scoped_rescan_drops_finding_on_context_line(
    tmp_path: Path, monkeypatch,
) -> None:
    _write_vault(tmp_path)
    finding = StaticAnalysisFinding(
        detector="lowlevel-call", file="src/Vault.sol", line=9,
        description="sits on a context line, not an added one",
    )
    monkeypatch.setattr(_RUN_FINDINGS, lambda sources: [("scan", [finding])])
    hits, _note = diff_scoped_rescan(tmp_path, _RESCAN_ADD_DIFF)
    assert hits == []


def test_diff_scoped_rescan_drops_finding_in_removal_only_file(
    tmp_path: Path, monkeypatch,
) -> None:
    # #1765: a touched .sol with only removed lines is absent from the added-line
    # map; its pre-existing findings must NOT surface as diff-scoped hits.
    _write_vault(tmp_path)
    finding = StaticAnalysisFinding(
        detector="lowlevel-call", file="src/Vault.sol", line=3,
        description="pre-existing, unrelated to the removal",
    )
    monkeypatch.setattr(_RUN_FINDINGS, lambda sources: [("scan", [finding])])
    hits, _note = diff_scoped_rescan(tmp_path, _RESCAN_REMOVAL_ONLY_DIFF)
    assert hits == []


# ── #3906 fix-induced hits reach the fix status ───────────────────────────

# Adds one line (new-file line 10) that no 9B.4 pattern matches, so only the
# diff-scoped rescan can report anything.
_PLAIN_ADD_DIFF = """\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -8,3 +8,4 @@
 contract Vault {
     function pull(address t) external {
+        owed[t] = 0;
     }
"""


def _review_and_status(tmp_path: Path, monkeypatch, rescan_hits: list):
    from audit_core.phases.p9_remediation.manual_remediation import (
        derive_statuses,
    )

    _write_vault(tmp_path)
    monkeypatch.setattr(
        f"{_MODULE}._fix_diff",
        lambda repo, commit, *, skip_tools=False: _PLAIN_ADD_DIFF,
    )
    monkeypatch.setattr(_RUN_FINDINGS, lambda sources: [("scan", rescan_hits)])
    remediation = {"fixes": [{
        "findingId": "H-01", "commitHash": "abc",
        "status": "fix-identified", "rootCauseAddressed": True,
    }]}
    review = run_semi_automated_remediation(tmp_path, remediation)
    return review, derive_statuses(remediation, review)[0]


def test_diff_rescan_hit_blocks_fixed_and_is_structured(
    tmp_path: Path, monkeypatch,
) -> None:
    """9B's rescan hits reached only `regressionRiskNotes` as prose, so a fix
    that introduced a detector hit was still `fixed` / `accept`. (#3906)"""
    hit = StaticAnalysisFinding(
        detector="reentrancy-eth", file="src/Vault.sol", line=10,
        description="state write after external call",
    )
    review, status = _review_and_status(tmp_path, monkeypatch, [hit])
    assert status.status != "fixed"
    assert status.verdict == "reject"
    assert "reentrancy-eth src/Vault.sol:10" in status.note
    found = review.to_dict()["reviews"][0]["fixInducedFindings"]
    assert [(f["detector"], f["file"], f["line"]) for f in found] == [
        ("reentrancy-eth", "src/Vault.sol", 10)]
    assert any("reentrancy-eth" in n for n in review.regressionRiskNotes)


def test_empty_rescan_leaves_the_status_fixed(
    tmp_path: Path, monkeypatch,
) -> None:
    review, status = _review_and_status(tmp_path, monkeypatch, [])
    assert review.reviews[0].fixInducedFindings == []
    assert status.status == "fixed"
    assert status.verdict == "accept"


def test_pattern_hit_is_located_on_its_added_line() -> None:
    from audit_core.phases.p9_remediation.semi_automated_remediation import (
        locate_fix_induced,
    )

    [f] = locate_fix_induced(_RESCAN_ADD_DIFF)
    assert (f.detector, f.file, f.line, f.source) == (
        "unchecked-external-call", "src/Vault.sol", 10, "pattern")


def test_structured_hits_survive_a_json_round_trip() -> None:
    """9C re-reads the review from JSON; the rows must still block `fixed`."""
    from audit_core.models import FixDiffReview, FixInducedFinding, RemediationReview
    from audit_core.phases.p9_remediation.manual_remediation import (
        _review_from_dict,
        derive_statuses,
    )

    review = RemediationReview(reviews=[FixDiffReview(
        findingId="H-01", classification="fix",
        fixInducedFindings=[FixInducedFinding(
            detector="tx-origin-introduced", file="src/V.sol", line=4,
            source="pattern")],
    )])
    back = _review_from_dict(json.loads(json.dumps(review.to_dict())))
    remediation = {"fixes": [{
        "findingId": "H-01", "status": "fix-identified",
        "rootCauseAddressed": True,
    }]}
    assert derive_statuses(remediation, back)[0].status == "partial"
