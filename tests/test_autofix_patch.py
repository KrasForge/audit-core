"""Mechanical remediations as patches (#3367 / #2098).

`autofix.py` implemented the structural applier and was imported by nothing, so
the mechanical subset of every recommendation stayed prose a human retypes.

Two properties carry this module, and both are about restraint. A rule fires
only where a reported finding for that file names its class, so a clean file is
never rewritten for merely containing a matching string. And nothing is applied:
the artefact is a diff for review, because a text pattern cannot tell a real
`tx.origin` check from one inside a comment, and a fix the audit applied is a
fix the audit cannot then verify.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p9_remediation.autofix_patch import (
    build_autofix_patch,
    findings_by_file,
    rules_for,
    run_autofix_patch,
)

VAULT = ("src/Vault.sol", """contract Vault {
    function admin() external { require(tx.origin == owner); }
    function pay() external { payable(msg.sender).send(1 ether); }
}
""")
# Contains tx.origin, but no finding reports it.
OTHER = ("src/Other.sol", """contract Other {
    function admin() external { require(tx.origin == owner); }
}
""")
REPORT = {"findings": [
    {"file": "src/Vault.sol", "title": "Phishable tx.origin authorization",
     "description": "authorization uses tx.origin"},
    {"file": "src/Vault.sol", "title": "Unchecked send return value",
     "description": "the low-level send return is dropped"},
]}


class TestGating:
    def test_a_rule_fires_only_on_a_file_a_finding_names(self) -> None:
        r = build_autofix_patch(REPORT, [VAULT, OTHER])
        assert [p.file for p in r.patches] == ["src/Vault.sol"]

    def test_an_unreported_file_is_not_rewritten_for_matching_a_pattern(self) -> None:
        # Other.sol has the identical tx.origin shape. Rewriting it would be a
        # change nobody asked for, in a file the audit did not report.
        r = build_autofix_patch(REPORT, [OTHER])
        assert r.patches == []

    def test_findings_are_keyed_by_file_name_not_full_path(self) -> None:
        by_file = findings_by_file(
            {"findings": [{"file": "contracts/a/Vault.sol:42", "title": "tx.origin"}]})
        assert "Vault.sol" in by_file

    def test_rules_are_selected_by_what_the_finding_says(self) -> None:
        ids = [r.id for r in rules_for("Vault.sol", findings_by_file(REPORT))]
        assert "tx-origin-to-msg-sender" in ids


class TestPatch:
    def test_the_diff_is_unified_and_shows_the_rewrite(self) -> None:
        r = build_autofix_patch(REPORT, [VAULT])
        diff = r.patches[0].diff
        assert diff.startswith("--- a/src/Vault.sol")
        assert "-    function admin() external { require(tx.origin == owner); }" in diff
        assert "+    function admin() external { require(msg.sender == owner); }" in diff

    def test_several_rules_compose_into_one_file_patch(self) -> None:
        r = build_autofix_patch(REPORT, [VAULT])
        assert set(r.patches[0].rulesApplied) == {
            "tx-origin-to-msg-sender", "wrap-unchecked-send"}

    def test_nothing_is_written_to_the_source_tree(self, tmp_path: Path) -> None:
        sol = tmp_path / "Vault.sol"
        sol.write_text(VAULT[1])
        build_autofix_patch(REPORT, [(str(sol), VAULT[1])])
        assert sol.read_text() == VAULT[1]

    def test_the_artifact_says_it_did_not_apply(self) -> None:
        r = build_autofix_patch(REPORT, [VAULT])
        assert "NOT applied" in r.notes


class TestHonestAbsence:
    def test_a_rule_that_did_not_fire_says_which_reason(self) -> None:
        r = build_autofix_patch(REPORT, [VAULT])
        by_id = {u.id: u.reason for u in r.unmatchedRules}
        # Justified by the "return value" finding, but no `.transfer(` present.
        assert "did not have the shape" in by_id["unsafe-to-safe-transfer"]

    def test_a_rule_no_finding_names_says_the_gate_held(self) -> None:
        only_tx = {"findings": [
            {"file": "src/Vault.sol", "title": "tx.origin authorization"}]}
        r = build_autofix_patch(only_tx, [VAULT])
        by_id = {u.id: u.reason for u in r.unmatchedRules}
        assert "the gate working" in by_id["wrap-unchecked-send"]

    def test_the_absent_structural_engine_is_recorded_not_hidden(self) -> None:
        r = build_autofix_patch(REPORT, [VAULT], skip_tools=True)
        assert r.engine == "pure-python"
        assert r.engineAvailable is False
        assert "AST-precise" in r.skippedReason

    def test_no_report_skips_with_the_command_to_run(self) -> None:
        r = build_autofix_patch(None, [VAULT])
        assert r.status == "skipped"
        assert "Run report-write" in r.skippedReason

    def test_a_report_with_no_located_finding_is_unknown_not_clean(self) -> None:
        r = build_autofix_patch({"findings": [{"title": "no file"}]}, [VAULT])
        assert r.status == "skipped"
        assert "UNKNOWN" in r.skippedReason

    def test_a_p8_report_locates_its_findings_in_affectedCode(self) -> None:
        # #3460: `file`/`location`/`locus` are p4 field names. The DELIVERED
        # report -- the input this tool documents -- carries the locus in
        # `affectedCode` and nothing else, so on its own default path the tool
        # could never fire a single rule, and blamed the report for it.
        p8_shaped = {"findings": [
            {"affectedCode": "src/Vault.sol:12",
             "title": "Phishable tx.origin authorization",
             "description": "authorization uses tx.origin"}]}
        r = build_autofix_patch(p8_shaped, [VAULT])
        assert r.status == "run"
        assert [p.file for p in r.patches] == ["src/Vault.sol"]
        assert r.rulesFired

    def test_the_skip_reason_distinguishes_empty_from_unlocatable(self) -> None:
        no_findings = build_autofix_patch({"findings": []}, [VAULT])
        unlocatable = build_autofix_patch(
            {"findings": [{"title": "no file"}]}, [VAULT])
        assert no_findings.skippedReason != unlocatable.skippedReason
        # The reason names the fields it looked for, so the operator is not sent
        # to fix a report that is correct.
        assert "affectedCode" in unlocatable.skippedReason


class TestShell:
    def test_it_writes_the_artifact(self, tmp_path: Path) -> None:
        run_autofix_patch(REPORT, [VAULT], output_dir=tmp_path)
        assert (tmp_path / "autofix-patch.json").is_file()

    def test_malformed_input_does_not_crash(self) -> None:
        for bad in (None, {}, {"findings": "nope"}, {"findings": [None, 3]}):
            assert build_autofix_patch(bad, [VAULT]).status == "skipped"
        assert build_autofix_patch(REPORT, None).status == "run"
        assert build_autofix_patch(REPORT, [("x.sol", None)]).status == "run"


BRIDGE = ("contracts/Bridge.sol", """import {SafeERC20Upgradeable} from "oz/SafeERC20Upgradeable.sol";
contract Bridge {
    function _executeTokenTransfer(bool useTransfer, address to, uint256 amount) private {
        if (useTransfer) {
            IERC20Upgradeable(token).transfer({ to: to, amount: amount });
        } else {
            IERC20Upgradeable(token).safeTransfer({ to: to, value: amount });
        }
    }
}
""")
BRIDGE_REPORT = {"findings": [
    {"file": "contracts/Bridge.sol", "title": "Unchecked ERC-20 return value",
     "description": "the transfer return value is dropped; use SafeERC20"},
]}


class TestUnbuildablePatch:
    """A patch that cannot compile is worse than no patch. (#3907)

    The applier renamed the callee and left the named argument alone, emitting
    `safeTransfer({ to: to, amount: amount })` where `safeTransfer` declares
    that parameter `value`. `filesPatched: 2` read as a successful run.
    """

    def test_a_named_argument_call_site_yields_no_patch(self) -> None:
        r = build_autofix_patch(BRIDGE_REPORT, [BRIDGE])
        assert r.patches == []
        assert r.filesPatched == 0
        assert "safeTransfer({ to: to, amount: amount })" not in str(r.to_dict())

    def test_the_declined_site_is_named_not_called_shapeless(self) -> None:
        r = build_autofix_patch(BRIDGE_REPORT, [BRIDGE])
        reason = next(u.reason for u in r.unmatchedRules
                      if u.id == "unsafe-to-safe-transfer")
        assert "did not have the shape" not in reason
        assert "declined" in reason
        assert "by hand" in reason

    def test_the_notes_carry_the_declined_count(self) -> None:
        r = build_autofix_patch(BRIDGE_REPORT, [BRIDGE])
        assert "DECLINED: 1 structural match(es)" in r.notes
