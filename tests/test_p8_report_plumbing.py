"""Regression tests for the p8 report-plumbing defects (#3274)."""

from audit_core.models import FindingIdMapping
from audit_core.phases.p8_reporting.automated_report_prep import (
    _is_identity,
    _poc_texts,
    _poc_to_text,
    prefill_finding_templates,
)
from audit_core.phases.p8_reporting.report_proposals import _FINDING_FIELDS
from audit_core.phases.p8_reporting.semi_automated_report_validation import (
    _findings_to_validate,
)
from audit_core.redact import redact


class TestPocReachesTheReportFromP6:
    """Phase 6 builds PoCs; 8A read only p7's scaffold reservation.

    A completed PoC recorded in validated-findings.json never reached the
    report, and the scaffold path that did reach it contains "poc-scaffolds",
    which the Immunefi reporter rejects as not-runnable — so every finding was
    excluded for having no PoC while the pipeline reported success.
    """

    def _prefill(self, triaged, validated):
        mappings = [FindingIdMapping(
            findingId=triaged[0]["id"], assignedId="M-01",
            severity="Medium", title=triaged[0].get("title", ""))]
        return prefill_finding_templates(
            triaged, mappings, None, None, _poc_texts(validated))

    def test_a_completed_p6_poc_wins_over_the_p7_scaffold(self):
        triaged = [{"id": "CAND-005", "title": "t", "severity": "Medium",
                    "poc": {"file": "audit-output/p6/poc-scaffolds/Exploit_CAND_005.t.sol",
                            "command": "forge test", "expectedOutput": ""}}]
        validated = {"findings": [{
            "id": "CAND-005",
            "poc": "Reproduced. Run `forge test --match-path test/audit-core/"
                   "PoC_M_CAND_005.t.sol -vv` -> 5 passed; 0 failed.",
        }]}
        out = self._prefill(triaged, validated)
        assert "PoC_M_CAND_005.t.sol" in out[0].poc
        assert "scaffold" not in out[0].poc

    def test_without_a_p6_poc_the_p7_record_is_kept_whole_not_just_its_path(self):
        triaged = [{"id": "CAND-009", "title": "t", "severity": "Medium",
                    "poc": {"file": "test/E.t.sol", "command": "forge test -m E",
                            "expectedOutput": "1 passed"}}]
        out = self._prefill(triaged, {"findings": []})
        # The command was previously dropped; every renderer looks for it.
        assert "test/E.t.sol" in out[0].poc
        assert "forge test -m E" in out[0].poc

    def test_poc_to_text_handles_both_shapes_and_neither(self):
        assert _poc_to_text("already text") == "already text"
        assert _poc_to_text({"file": "a.sol", "command": "c"}) == "a.sol c"
        assert _poc_to_text(None) == ""
        assert _poc_to_text({}) == ""


class TestSourceIdIsAnIdentityNotAPath:
    """26 findings from one contract shared that contract's path as sourceId.

    Any lookup keyed on it collapsed them onto one entry, so rejoins silently
    resolved the wrong record — which is how two findings with verified PoCs
    stayed excluded from the report.
    """

    def test_a_path_is_refused_as_a_join_key(self):
        assert not _is_identity("Caliber_impl/src/caliber/Caliber.sol")
        assert not _is_identity("Caliber.sol")
        assert not _is_identity("")
        assert _is_identity("CAND-084")
        assert _is_identity("F-002")

    def test_a_path_shaped_sourceid_cannot_hijack_another_findings_poc(self):
        """Legacy artefacts still carry them, so the lookup must refuse them."""
        validated = {"findings": [
            {"id": "CAND-060", "sourceId": "src/caliber/Caliber.sol", "poc": "poc for 60"},
            {"id": "CAND-084", "sourceId": "src/caliber/Caliber.sol", "poc": "poc for 84"},
        ]}
        texts = _poc_texts(validated)
        assert texts["CAND-060"] == "poc for 60"
        assert texts["CAND-084"] == "poc for 84"
        assert "src/caliber/Caliber.sol" not in texts, (
            "the shared path became a key, so one finding's PoC would be served "
            "for the other")


class TestValidationChecksTheAuthoredReport:
    """8B validated report-prep.json, whose prose is blank by construction.

    Run after 8C it reported every finding as missing Root cause / Attack
    scenario / Impact / Recommendation no matter how complete the report was:
    an alarm that always fires, and so one that can never flag a real gap.
    """

    def test_the_authored_report_is_preferred_over_the_blank_skeleton(self):
        prep = {"preFilled": [{"assignedId": "M-01", "title": "t", "rootCause": ""}]}
        authored = {"findings": [{"id": "M-01", "title": "t",
                                  "rootCause": "the real root cause"}]}
        got = _findings_to_validate(prep, authored)
        assert got[0]["rootCause"] == "the real root cause"
        assert got[0]["assignedId"] == "M-01", "checks read assignedId, not id"

    def test_it_falls_back_to_the_skeleton_before_8c_has_run(self):
        prep = {"preFilled": [{"assignedId": "M-01", "rootCause": ""}]}
        assert _findings_to_validate(prep, None)[0]["assignedId"] == "M-01"
        assert _findings_to_validate(prep, {"findings": []})[0]["assignedId"] == "M-01"


class TestPocIsFillableByTheWriteupsTool:
    def test_poc_is_a_fillable_finding_field(self):
        """A PoC authored after 8A had no supported route into the report."""
        assert "poc" in _FINDING_FIELDS


class TestRedactionDoesNotCorruptSolidity:
    """The guard runs over reports that inline exploit source."""

    def test_a_solidity_token_variable_is_not_a_credential(self):
        code = "        address token = abi.decode(state[0], (address));"
        assert redact(code) == code

    def test_other_solidity_declarations_named_token_survive(self):
        for line in (
            "    IERC20 token = IERC20(_asset);",
            "    address memory token = positionTokens[0];",
        ):
            assert redact(line) == line, line

    def test_a_real_token_credential_is_still_masked(self):
        leaked = 'token="ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"'
        assert "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789" not in redact(leaked)

    def test_a_bare_token_assignment_in_config_is_still_masked(self):
        assert "s3cr3t-value-here" not in redact("token: s3cr3t-value-here")

    def test_an_identifier_merely_ENDING_in_token_is_not_a_credential(self):
        """The alternative had no leading boundary, so it matched the tail of
        any identifier: inputToken / outputToken / POS_TOKEN / isInputBaseToken
        were all read as credential assignments in inlined Solidity. (#3274)"""
        for line in (
            "            inputToken: address(reward),",
            "            outputToken: address(usdc), // base token",
            "    address constant POS_TOKEN = address(0xB0BA);",
            "    bool isInputBaseToken = $._baseTokens.contains(order.inputToken);",
        ):
            assert redact(line) == line, line

    def test_the_suffix_guard_still_holds(self):
        for line in ("tokenId = 1234567890abcdef", "tokenURI = https://example/1"):
            assert redact(line) == line, line
