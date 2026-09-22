"""Tests for Phase 7B — Semi-Automated Calibration."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    ConditionAnnotation,
    DesignVsImpl,
    SeverityCalibration,
    SeverityCalibrationFinding,
)
from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
    _clamp_severity,
    _extract_code_tokens,
    _finding_funds_at_risk_usd,
    _parse_usd,
    _read_poc_sources,
    _scope_tvl_usd,
    annotate_conditions,
    annotate_immunefi_payout,
    check_calibration_mistakes,
    compute_chain_severity,
    compute_immunefi_payout_band,
    detect_chains,
    extract_poc_assumptions,
    flag_design_vs_impl,
    run_semi_automated_calibration,
    suggest_severity,
)

# ── Sample data ──────────────────────────────────────────────────────────

SAMPLE_PREP_FINDINGS = [
    {
        "findingId": "H-01",
        "title": "Attacker can drain vault via share inflation",
        "impactCategory": "User fund theft (permissionless)",
        "typicalSeverity": "Critical",
        "accessLevel": "permissionless",
        "scope": "protocol-wide",
        "triagePreFill": {
            "permissionless": True, "realistic": True, "protocolWide": True,
            "permanent": False, "directTheft": True, "violatesAssumptions": False,
            "chainable": True,
        },
        "confidenceScore": {
            "hasPoc": True, "rootCauseVerified": True,
            "impactQuantified": True, "autoConfidence": "high",
        },
        "platformRubric": {
            "platform": "code4rena",
            "suggestedSeverity": "Critical",
            "rubricNotes": "Code4rena: ...",
        },
    },
    {
        "findingId": "H-02",
        "title": "Admin can freeze all user funds permanently",
        "impactCategory": "Permanent fund freeze",
        "typicalSeverity": "High",
        "accessLevel": "privileged",
        "scope": "protocol-wide",
        "triagePreFill": {
            "permissionless": False, "realistic": False, "protocolWide": True,
            "permanent": True, "directTheft": False, "violatesAssumptions": False,
            "chainable": False,
        },
        "confidenceScore": {
            "hasPoc": False, "rootCauseVerified": True,
            "impactQuantified": False, "autoConfidence": "low",
        },
        "platformRubric": {
            "platform": "code4rena",
            "suggestedSeverity": "Medium",
            "rubricNotes": "Code4rena: ...",
        },
    },
    {
        "findingId": "M-01",
        "title": "Oracle price can be stale for 24h",
        "impactCategory": "Oracle abuse",
        "typicalSeverity": "Medium",
        "accessLevel": "permissionless",
        "scope": "multi-user",
        "triagePreFill": {
            "permissionless": True, "realistic": True, "protocolWide": False,
            "permanent": False, "directTheft": False, "violatesAssumptions": False,
            "chainable": False,
        },
        "confidenceScore": {
            "hasPoc": True, "rootCauseVerified": False,
            "impactQuantified": False, "autoConfidence": "low",
        },
        "platformRubric": {
            "platform": "code4rena",
            "suggestedSeverity": "Medium",
            "rubricNotes": "Code4rena: ...",
        },
    },
    {
        "findingId": "L-01",
        "title": "Missing zero-address check in constructor",
        "impactCategory": "Misconfiguration risk",
        "typicalSeverity": "Low",
        "accessLevel": "privileged",
        "scope": "multi-user",
        "triagePreFill": {
            "permissionless": False, "realistic": False, "protocolWide": False,
            "permanent": False, "directTheft": False, "violatesAssumptions": False,
            "chainable": False,
        },
        "confidenceScore": {
            "hasPoc": False, "rootCauseVerified": False,
            "impactQuantified": False, "autoConfidence": "low",
        },
        "platformRubric": {
            "platform": "code4rena",
            "suggestedSeverity": "Low",
            "rubricNotes": "Code4rena: ...",
        },
    },
]

SAMPLE_VALIDATED_FINDINGS = {
    "findings": [
        {
            "id": "H-01",
            "title": "Attacker can drain vault via share inflation",
            "classification": "theft",
            "impact": "Attacker profits up to 100% of TVL ($5M)",
            "poc": "function test_exploit() { ... }",
            "rootCause": "totalAssets uses balanceOf instead of internal tracking",
            "affectedCode": "src/Vault.sol:deposit()",
        },
        {
            "id": "H-02",
            "title": "Admin can freeze all user funds permanently",
            "classification": "permanent-freeze",
            "impact": "All user funds permanently locked",
            "poc": "",
            "rootCause": "setPaused has no timelock and no unpause path",
            "affectedCode": "src/Vault.sol:setPaused()",
        },
        {
            "id": "M-01",
            "title": "Oracle price can be stale for 24h",
            "classification": "oracle-abuse",
            "impact": "Price deviates, users liquidated unfairly",
            "poc": "function test_stale_oracle() { ... }",
            "rootCause": "",
            "affectedCode": "src/PriceOracle.sol:getPrice()",
        },
        {
            "id": "L-01",
            "title": "Missing zero-address check in constructor",
            "classification": "misconfiguration",
            "impact": "Constructor can be bricked if zero address passed",
            "poc": "",
            "rootCause": "",
            "affectedCode": "",
        },
    ],
}

SAMPLE_THREAT_MODEL = {
    "trustBoundaries": [{"name": "admin"}],
    "assumptions": ["Admin is trusted to not act maliciously"],
}

SAMPLE_SCOPE = {
    "platform": "code4rena",
    "target": {"tvl": "$50M"},
}


# ── 7B.1  Severity Suggestion ───────────────────────────────────────────

class TestSuggestSeverity:
    def test_uses_platform_rubric_suggestion(self):
        pf = [{"findingId": "F-1", "title": "T", "platformRubric": {"suggestedSeverity": "High"}, "typicalSeverity": "Critical"}]
        result = suggest_severity(pf)
        assert len(result) == 1
        assert result[0].severitySuggestion == "High"

    def test_falls_back_to_typical_severity(self):
        pf = [{"findingId": "F-1", "title": "T", "platformRubric": {}, "typicalSeverity": "Critical"}]
        result = suggest_severity(pf)
        assert result[0].severitySuggestion == "Critical"

    def test_an_underivable_severity_stays_empty(self):
        # It used to default to Medium, which turned all 30 records 7A could
        # not grade into Mediums indistinguishable from measured ones. "We
        # could not derive a severity" and "we derived Medium" are different
        # statements, and the artefact recorded the second. (#3443)
        pf = [{"findingId": "F-1", "title": "T"}]
        result = suggest_severity(pf)
        assert result[0].severitySuggestion == ""
        assert any("NOT a Medium" in w for w in result[0].calibrationWarnings)

    def test_preserves_id_and_title(self):
        pf = [{"findingId": "MY-ID", "title": "My Title", "platformRubric": {"suggestedSeverity": "Low"}}]
        result = suggest_severity(pf)
        assert result[0].findingId == "MY-ID"
        assert result[0].title == "My Title"

    def test_empty_list(self):
        assert suggest_severity([]) == []

    def test_multiple_findings(self):
        pf = [
            {"findingId": "F-1", "title": "A", "platformRubric": {"suggestedSeverity": "Critical"}},
            {"findingId": "F-2", "title": "B", "platformRubric": {"suggestedSeverity": "Low"}},
        ]
        result = suggest_severity(pf)
        assert len(result) == 2
        assert result[0].severitySuggestion == "Critical"
        assert result[1].severitySuggestion == "Low"


class TestClampSeverity:
    def test_clamp_within_bounds(self):
        assert _clamp_severity("High") == "High"

    def test_clamp_to_ceiling(self):
        assert _clamp_severity("Critical", ceiling=3) == "High"

    def test_clamp_to_floor(self):
        assert _clamp_severity("Low", floor=2) == "Medium"

    def test_unknown_defaults_medium(self):
        assert _clamp_severity("Unknown") == "Medium"


class TestSeverityLadderIsCanonical:
    """#1174: 7B must not keep a private severity ladder that can drift from the
    canonical one phase 6.7 uses. Its title-case rank maps are now derived from
    ``exploit_chaining.severity_rank``; these lock that delegation in, so a
    re-hardcoded, divergent copy would fail here."""

    def test_ranks_delegate_to_canonical_severity_rank(self):
        # Every 7B severity resolves to the exact rank the canonical function
        # assigns (case-insensitively) — the ladder is not a private copy.
        from audit_core.exploit_chaining import severity_rank
        from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
            _SEVERITY_RANK,
        )
        assert _SEVERITY_RANK  # non-empty
        for label, rank in _SEVERITY_RANK.items():
            assert rank == severity_rank(label)

    def test_ranks_match_canonical_table(self):
        # 7B's title-case keys map to the same ranks the canonical lowercase
        # ladder assigns: one source of truth, two casings.
        from audit_core.exploit_chaining import SEVERITY_RANK as CANON
        from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
            _SEVERITY_RANK,
        )
        for label, rank in _SEVERITY_RANK.items():
            assert CANON[label.lower()] == rank

    def test_rank_to_severity_round_trips(self):
        from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
            _RANK_TO_SEVERITY,
            _SEVERITY_RANK,
        )
        for label, rank in _SEVERITY_RANK.items():
            assert _RANK_TO_SEVERITY[rank] == label


# ── 7B.2  Chain Detection ───────────────────────────────────────────────

class TestExtractCodeTokens:
    def test_extracts_meaningful_tokens(self):
        tokens = _extract_code_tokens({"affectedCode": "src/Vault.sol:deposit()"})
        assert "vault" in tokens
        assert "deposit" in tokens

    def test_ignores_short_tokens(self):
        tokens = _extract_code_tokens({"affectedCode": "src/A.sol"})
        assert "src" not in tokens  # 3 chars — not > 3
        assert "sol" not in tokens

    def test_extracts_from_multiple_code_fields(self):
        tokens = _extract_code_tokens({
            "affectedCode": "src/Vault.sol",
            "affectedFunction": "previewRedeem",
            "callSequence": ["vault.deposit(1)", "vault.redeem(1)"],
        })
        assert {"vault", "previewredeem", "deposit", "redeem"} <= tokens

    def test_narrative_fields_are_not_chain_substrate(self):
        """`rootCause`, `title` and `preconditions` are auditor narrative, and
        with a one-shared-token edge predicate over them the chain graph went
        complete: 625 of 630 pairs linked on a single-file target. The top
        tokens by frequency were `never`, `that`, `with`, `holds`, `only`,
        `cannot`, `while`, `once`, `every`, `from` -- a stopword blacklist
        cannot enumerate English. (#3666)"""
        tokens = _extract_code_tokens({
            "rootCause": "the rate is never updated once the epoch holds",
            "title": "validator cannot exit while stake remains",
            "preconditions": ["the owner has not paused the contract"],
        })
        assert tokens == set()

    def test_empty_finding(self):
        assert _extract_code_tokens({}) == set()

    def test_stopwords_stripped(self):
        # #1182: shared STOPWORDS must not survive as chain tokens, or 7B
        # chains what p6 treats as unrelated. Read from a CODE field now:
        # `rootCause` is no longer substrate at all. (#3666)
        tokens = _extract_code_tokens(
            {"affectedCode": "transfer balance owner deposit"})
        assert "transfer" not in tokens
        assert "balance" not in tokens
        assert "owner" not in tokens
        assert "deposit" in tokens


class TestDetectChains:
    def test_shared_root_function(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="High"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "affectedCode": "src/Vault.sol:deposit()"},
            {"id": "F-2", "affectedCode": "src/Vault.sol:withdraw()"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is True
        assert "F-2" in cfs[0].chainDetection.chainedWith
        assert cfs[1].chainDetection.isChained is True
        assert "F-1" in cfs[1].chainDetection.chainedWith

    def test_complementary_alone_is_not_an_edge(self):
        """`chainable()` (#1152) requires a shared code token for ANY edge, and
        7B's `shared_roots or complementary` made it strictly more permissive
        than the shared core it is supposed to agree with: a complementary pair
        with nothing in common chained on the classification table alone.
        (#3666)"""
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Low"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "classification": "misconfiguration"},
            {"id": "F-2", "classification": "theft"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is False
        assert cfs[1].chainDetection.isChained is False

    def test_complementary_with_a_shared_locus_is_an_edge(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Low"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "classification": "misconfiguration",
             "affectedCode": "src/Vault.sol:setFee()"},
            {"id": "F-2", "classification": "theft",
             "affectedCode": "src/Vault.sol:withdraw()"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is True
        assert cfs[1].chainDetection.isChained is True

    def test_chained_severity_escalates(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "classification": "misconfiguration", "affectedCode": "src/Vault.sol"},
            {"id": "F-2", "classification": "theft", "affectedCode": "src/Vault.sol"},
        ]
        detect_chains(cfs, findings, [])
        # Both Medium → chained severity should be High (one rank up from max)
        assert cfs[0].chainDetection.chainedSeverity == "High"

    def test_fund_word_in_text_does_not_escalate_without_fund_classification(self):
        # #1184: a fund-word substring in title/impact must not drive escalation;
        # only a fund/state classification does. Both members are non-fund classes.
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "classification": "misconfiguration",
             "title": "share balance asset drift", "affectedCode": "src/Vault.sol"},
            {"id": "F-2", "classification": "dos",
             "title": "fund collateral handling", "affectedCode": "src/Vault.sol"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.chainedSeverity == "Medium"  # held, not High

    def test_chained_severity_caps_at_critical(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Critical"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="High"),
        ]
        findings = [
            {"id": "F-1", "classification": "misconfiguration", "affectedCode": "src/Vault.sol"},
            {"id": "F-2", "classification": "theft", "affectedCode": "src/Vault.sol"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.chainedSeverity == "Critical"

    def test_no_chain_when_no_shared_roots(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="High"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="High"),
        ]
        findings = [
            {"id": "F-1", "classification": "dos", "affectedCode": "src/Token.sol:transfer()"},
            {"id": "F-2", "classification": "dos", "affectedCode": "src/Oracle.sol:getPrice()"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is False
        assert cfs[1].chainDetection.isChained is False

    def test_single_finding_not_chained(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="High")]
        findings = [{"id": "F-1", "affectedCode": "src/Vault.sol:deposit()"}]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is False

    def test_privileged_theft_chain_not_permissionless_critical(self):
        # #1183: access is joined from prep — two privileged theft findings must
        # NOT escalate to Critical via the permissionless-loss rule.
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "classification": "theft", "affectedCode": "src/Vault.sol"},
            {"id": "F-2", "classification": "theft", "affectedCode": "src/Vault.sol"},
        ]
        prep = [
            {"findingId": "F-1", "accessLevel": "privileged"},
            {"findingId": "F-2", "accessLevel": "privileged"},
        ]
        detect_chains(cfs, findings, prep)
        assert cfs[0].chainDetection.chainedSeverity != "Critical"

    def test_empty_findings(self):
        detect_chains([], [], [])  # should not crash

    def test_oracle_theft_complementary(self):
        # The oracle-abuse -> theft pairing still links these; it needs the
        # shared locus every other pair needs. (#1152, #3666)
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="High"),
        ]
        findings = [
            {"id": "F-1", "classification": "oracle-abuse",
             "affectedCode": "src/Pricer.sol:spotPrice()"},
            {"id": "F-2", "classification": "theft",
             "affectedCode": "src/Pricer.sol:redeem()"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is True
        assert cfs[1].chainDetection.isChained is True

    def test_shared_pair_table_extends_detection(self):
        """access-control → theft is in the canonical pair table (shared with
        phase 6.7) but was absent from phase 7's old local list. The table
        still upgrades a link -- it just no longer FORMS one on its own, so
        these two findings need a shared locus like every other pair. (#1152,
        #3666)"""
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="High"),
        ]
        findings = [
            {"id": "F-1", "classification": "access-control",
             "affectedCode": "src/Vault.sol:setOwner()"},
            {"id": "F-2", "classification": "theft",
             "affectedCode": "src/Vault.sol:withdraw()"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is True
        assert cfs[1].chainDetection.isChained is True

        # ...and with genuinely distinct loci, the pair table alone does not.
        apart = [
            {"id": "F-1", "classification": "access-control",
             "affectedCode": "src/Admin.sol:setOwner()"},
            {"id": "F-2", "classification": "theft",
             "affectedCode": "src/Vault.sol:withdraw()"},
        ]
        cfs2 = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="High"),
        ]
        detect_chains(cfs2, apart, [])
        assert cfs2[0].chainDetection.isChained is False


# ── 7B.3  Condition Annotation ───────────────────────────────────────────

class TestAnnotateConditions:
    def test_no_conditions(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.hasConditions is False
        assert cfs[0].conditionAnnotation.conditionRealism == "likely"

    def test_conditions_from_string_field(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "conditions": "requires specific market state"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.hasConditions is True
        assert len(cfs[0].conditionAnnotation.conditions) == 1
        assert cfs[0].conditionAnnotation.conditionRealism == "likely"

    def test_conditions_from_list_field(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "preconditions": ["need 100% utilization", "oracle stale"]}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.hasConditions is True
        assert len(cfs[0].conditionAnnotation.conditions) == 2

    def test_unlikely_realism(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "conditions": "requires extremely rare market event"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.conditionRealism == "unlikely"

    def test_edge_case_realism(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "conditions": "theoretical edge case with near-impossible timing"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.conditionRealism == "edge-case"

    def test_poc_assumptions_extracted_from_poc_source(self, tmp_path: Path):
        # #2223: the extraction used to scan `poc["file"]` — a filesystem path —
        # line-by-line for "assume"/"setup:", so for the canonical PoCInfo shape
        # it found nothing. It now reads the PoC's real source text, resolved by
        # the orchestrator (the shell) and parsed by a pure core.
        poc = tmp_path / "Exploit.t.sol"
        poc.write_text(
            "// setup: deploy the vault with a 0 balance\n"
            "// assume the oracle is stale\n"
            "function test_exploit() {}\n"
        )
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "poc": {"file": str(poc)}}]
        annotate_conditions(cfs, findings, _read_poc_sources(tmp_path, findings))
        ann = cfs[0].conditionAnnotation
        assert ann.hasConditions is True
        assert any("setup:" in c for c in ann.conditions)
        assert any("assume" in c for c in ann.conditions)

    def test_poc_source_absent_contributes_no_conditions(self, tmp_path: Path):
        # A PoC path that does not exist degrades to no conditions rather than
        # inventing a pseudo-condition out of the path string. (#2223)
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "poc": {"file": "test/Missing.t.sol"}}]
        annotate_conditions(cfs, findings, _read_poc_sources(tmp_path, findings))
        assert cfs[0].conditionAnnotation.hasConditions is False

    def test_extract_poc_assumptions_is_pure(self):
        assert extract_poc_assumptions(
            "pragma solidity ^0.8.0;\n// given: attacker holds 1 ether\nfoo();"
        ) == ["// given: attacker holds 1 ether"]
        assert extract_poc_assumptions("") == []

    def test_poc_dict_shape_does_not_crash(self):
        # Canonical schema: ValidatedFinding.poc is a PoCInfo dict, not a
        # string. Regression: (orig.get("poc") or "").strip() raised
        # AttributeError on the dict, aborting all of phase 7B.
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "poc": {
            "file": "test/Exploit.t.sol",
            "command": "forge test",
            "expectedOutput": "setup: deal attacker 1 ether\nassume oracle stale",
        }}]
        annotate_conditions(cfs, findings)  # must not raise on a dict poc
        assert cfs[0].conditionAnnotation is not None

    def test_poc_empty_dict_no_crash(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "poc": {"file": "", "command": "", "expectedOutput": ""}}]
        annotate_conditions(cfs, findings)  # must not raise
        assert cfs[0].conditionAnnotation.hasConditions is False

    def test_assumptions_field(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "assumptions": "Admin does not act maliciously"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.hasConditions is True

    def test_assumptions_list(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "assumptions": ["Cond A", "Cond B"]}]
        annotate_conditions(cfs, findings)
        assert len(cfs[0].conditionAnnotation.conditions) == 2

    def test_empty_list(self):
        annotate_conditions([], [])  # should not crash

    def test_unmatched_finding(self):
        cfs = [SeverityCalibrationFinding(findingId="MISSING")]
        annotate_conditions(cfs, [{"id": "OTHER"}])
        assert cfs[0].conditionAnnotation.hasConditions is False


# ── 7B.4  Design vs Implementation ──────────────────────────────────────

class TestFlagDesignVsImpl:
    def test_by_design_keyword(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "description": "This is intended behavior"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.isDesignIssue is True

    def test_documented_behavior(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "rootCause": "documented in NatSpec as specification"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.isDesignIssue is True
        assert cfs[0].designVsImpl.documentedBehavior is True

    def test_users_warned(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "description": "users are warned via disclaimer"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.usersWarned is True

    def test_not_design_issue(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "description": "Implementation bug in transfer logic"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.isDesignIssue is False
        assert cfs[0].designVsImpl.documentedBehavior is False
        assert cfs[0].designVsImpl.usersWarned is False

    def test_working_as_intended(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "notes": "working as intended per team"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.isDesignIssue is True

    def test_known_limitation(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "description": "This is a known limitation of the protocol"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.isDesignIssue is True

    def test_empty_list(self):
        flag_design_vs_impl([], [])  # should not crash

    def test_missing_finding_no_flag(self):
        cfs = [SeverityCalibrationFinding(findingId="MISSING")]
        flag_design_vs_impl(cfs, [])
        assert cfs[0].designVsImpl.isDesignIssue is False


# ── 7B.5  Calibration Mistake Check ─────────────────────────────────────

class TestCheckCalibrationMistakes:
    def test_privileged_actor_critical(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Critical")]
        findings = [{"id": "F-1"}]
        prep = [{"findingId": "F-1", "accessLevel": "privileged", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("trusted in threat model" in w for w in cfs[0].calibrationWarnings)

    def test_rounding_high(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", title="Rounding error in shares", severitySuggestion="High")]
        findings = [{"id": "F-1", "title": "Rounding error in shares"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("rounding" in w.lower() for w in cfs[0].calibrationWarnings)

    def test_dos_critical(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Critical")]
        findings = [{"id": "F-1", "classification": "dos"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("recovery path" in w for w in cfs[0].calibrationWarnings)

    def test_reentrancy_without_quantified_impact(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", title="Reentrancy in withdraw", severitySuggestion="High")]
        findings = [{"id": "F-1", "title": "Reentrancy in withdraw", "impact": "reentrancy possible"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("reentrancy" in w.lower() for w in cfs[0].calibrationWarnings)

    def test_reentrancy_with_quantified_impact_no_warning(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", title="Reentrancy in withdraw", severitySuggestion="High")]
        findings = [{"id": "F-1", "title": "Reentrancy in withdraw", "impact": "steals 50% of vault ($2.5M)"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert not any("reentrancy" in w.lower() for w in cfs[0].calibrationWarnings)

    def test_reentrancy_incidental_digit_still_warns(self):
        # #1757: an incidental digit in the impact prose ("ERC20", "L2",
        # "2-step") is NOT quantified value extraction. The reentrancy guardrail
        # must still fire — matching the shared 7A `_NUMERIC_PATTERN` (#1190),
        # not the old bare `\d+|%` test that any digit satisfied.
        cfs = [SeverityCalibrationFinding(findingId="F-1", title="Reentrancy in withdraw", severitySuggestion="High")]
        findings = [{"id": "F-1", "title": "Reentrancy in withdraw",
                     "impact": "Reentrancy in the ERC20 callback drains the L2 vault via a 2-step path"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("reentrancy" in w.lower() and "quantified" in w.lower()
                   for w in cfs[0].calibrationWarnings)

    def test_low_confidence_high_sev(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="High")]
        findings = [{"id": "F-1"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "low"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("capping at Medium" in w for w in cfs[0].calibrationWarnings)

    def test_no_platform_calibration(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium")]
        findings = [{"id": "F-1"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("platform-specific" in w for w in cfs[0].calibrationWarnings)

    def test_edge_case_high_severity(self):
        cfs = [SeverityCalibrationFinding(
            findingId="F-1", severitySuggestion="Critical",
            conditionAnnotation=ConditionAnnotation(hasConditions=True, conditionRealism="edge-case"),
        )]
        findings = [{"id": "F-1"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("edge-case" in w.lower() for w in cfs[0].calibrationWarnings)

    def test_design_issue_high_severity(self):
        cfs = [SeverityCalibrationFinding(
            findingId="F-1", severitySuggestion="High",
            designVsImpl=DesignVsImpl(isDesignIssue=True),
        )]
        findings = [{"id": "F-1"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("design issue" in w.lower() for w in cfs[0].calibrationWarnings)

    def test_no_warnings_clean_finding(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium")]
        findings = [{"id": "F-1", "classification": "theft"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert cfs[0].calibrationWarnings == []

    def test_empty_list(self):
        check_calibration_mistakes([], [], [])  # should not crash


# ── #1273  threat model informs calibration ──────────────────────────────

class TestThreatModelInformsCalibration:
    """calibration must READ the threaded p2 threat model, not just load it
    (#1273). A finding that crosses a high-risk trust boundary or violates an
    unenforced environment assumption gets a calibration warning naming it;
    without the threat model no such warning is emitted."""

    THREAT_MODEL = {
        "environmentAssumptions": [
            {
                "assumption": "Oracle price freshness is validated before use",
                "enforcedInCode": False,
                "breakageConsequence": "Stale oracle price enables unfair liquidation",
            },
        ],
        "trustBoundaries": [
            {
                "name": "Protocol ↔ oracle",
                "crossingData": "Oracle provides external price data",
                "riskLevel": "high",
            },
        ],
    }

    ORACLE_FINDING = {
        "id": "F-1",
        "classification": "oracle-abuse",
        "title": "Stale oracle price used in liquidation",
        "rootCause": "getPrice lacks a staleness check",
        "impact": "users liquidated unfairly",
    }

    def _prep(self, fid="F-1"):
        return [{"findingId": fid, "accessLevel": "permissionless",
                 "confidenceScore": {"autoConfidence": "high"},
                 "platformRubric": {"platform": "code4rena"}}]

    def test_boundary_crossing_adds_warning(self):
        cf = SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium")
        check_calibration_mistakes(
            [cf], [self.ORACLE_FINDING], self._prep(), self.THREAT_MODEL,
        )
        threat_warnings = [w for w in cf.calibrationWarnings if w.startswith("Threat model:")]
        assert threat_warnings
        assert "trust boundary" in threat_warnings[0]
        assert "assumption" in threat_warnings[0]

    def test_no_warning_without_threat_model(self):
        cf = SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium")
        check_calibration_mistakes([cf], [self.ORACLE_FINDING], self._prep(), {})
        assert not any(w.startswith("Threat model:") for w in cf.calibrationWarnings)

    def test_unrelated_finding_no_warning(self):
        unrelated = {
            "id": "F-2", "classification": "misconfiguration",
            "title": "Missing zero-address check", "rootCause": "no validation",
            "impact": "constructor bricked",
        }
        cf = SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium")
        check_calibration_mistakes([cf], [unrelated], self._prep("F-2"), self.THREAT_MODEL)
        assert not any(w.startswith("Threat model:") for w in cf.calibrationWarnings)

    def test_orchestrator_threads_threat_model(self, tmp_path: Path):
        # End-to-end: the loaded-but-unused threat_model is now actually read.
        prep = {"findings": [{
            "findingId": "F-1",
            "title": "Stale oracle price used in liquidation",
            "accessLevel": "permissionless",
            "platformRubric": {"suggestedSeverity": "Medium", "platform": "code4rena"},
            "confidenceScore": {"autoConfidence": "high"},
        }]}
        validated = {"findings": [self.ORACLE_FINDING]}
        with_tm = run_semi_automated_calibration(
            tmp_path, prep, validated, self.THREAT_MODEL, {"platform": "code4rena"},
        )
        without_tm = run_semi_automated_calibration(
            tmp_path, prep, validated, {}, {"platform": "code4rena"},
        )
        assert any(w.startswith("Threat model:")
                   for w in with_tm.findings[0].calibrationWarnings)
        assert not any(w.startswith("Threat model:")
                       for w in without_tm.findings[0].calibrationWarnings)


# ── Orchestrator ─────────────────────────────────────────────────────────

class TestRunSemiAutomatedCalibration:
    def test_full_pipeline(self, tmp_path: Path):
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        result = run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE, output_dir=tmp_path,
        )
        assert isinstance(result, SeverityCalibration)
        assert len(result.findings) == 4

        # H-01: Critical theft, permissionless, high confidence
        h01 = result.findings[0]
        assert h01.findingId == "H-01"
        assert h01.severitySuggestion == "Critical"

        # H-02: privileged actor → should have warning
        h02 = result.findings[1]
        assert h02.findingId == "H-02"

        # L-01: Low severity, no warnings expected for low sev
        l01 = result.findings[3]
        assert l01.findingId == "L-01"
        assert l01.severitySuggestion == "Low"

    def test_chain_detection_in_pipeline(self, tmp_path: Path):
        """H-01 and H-02 share Vault.sol → should be chained."""
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        result = run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE,
        )
        h01 = result.findings[0]
        h02 = result.findings[1]
        assert h01.chainDetection.isChained is True
        assert "H-02" in h01.chainDetection.chainedWith
        assert h02.chainDetection.isChained is True
        assert "H-01" in h02.chainDetection.chainedWith

    def test_empty_findings(self, tmp_path: Path):
        result = run_semi_automated_calibration(
            tmp_path, {"findings": []}, {"findings": []}, {}, {},
        )
        assert len(result.findings) == 0

    def test_candidates_fallback(self, tmp_path: Path):
        prep = {"findings": [
            {"findingId": "C-1", "title": "Test", "platformRubric": {"suggestedSeverity": "Medium"}},
        ]}
        validated = {"candidates": [
            {"id": "C-1", "title": "Test", "classification": "theft"},
        ]}
        result = run_semi_automated_calibration(
            tmp_path, prep, validated, {}, {},
        )
        assert len(result.findings) == 1

    def test_saves_raw_summary(self, tmp_path: Path):
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE, output_dir=tmp_path,
        )
        raw_files = list(tmp_path.glob("raw/severity-calibration-summary*"))
        assert len(raw_files) == 1

    def test_serialization_roundtrip(self, tmp_path: Path):
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        result = run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE,
        )
        d = result.to_dict()
        j = json.dumps(d, indent=2)
        loaded = json.loads(j)
        assert len(loaded["findings"]) == 4
        assert loaded["findings"][0]["findingId"] == "H-01"
        assert "chainDetection" in loaded["findings"][0]
        assert "conditionAnnotation" in loaded["findings"][0]
        assert "designVsImpl" in loaded["findings"][0]
        assert "calibrationWarnings" in loaded["findings"][0]

    def test_no_output_dir(self, tmp_path: Path):
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        result = run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE,
        )
        assert len(result.findings) == 4

    def test_h02_privileged_warning(self, tmp_path: Path):
        """H-02 (privileged, Medium suggested) should get privileged warning if prep says so."""
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        result = run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE,
        )
        h02 = result.findings[1]
        # H-02 suggested severity is Medium (from platform rubric) - privileged warning
        # only fires for Critical/High suggested, so this should NOT have the privileged warning
        # but it should have "low confidence + High" if the suggestion were high
        # In this case suggestedSeverity = "Medium" so no privileged warning
        assert h02.severitySuggestion == "Medium"

    def test_no_duplicates_from_findings_and_candidates(self, tmp_path: Path):
        prep = {"findings": [
            {"findingId": "F-1", "title": "T", "platformRubric": {"suggestedSeverity": "High"}},
        ]}
        validated = {
            "findings": [{"id": "F-1", "title": "T", "classification": "theft"}],
            "candidates": [{"id": "F-1", "title": "T dup", "classification": "theft"}],
        }
        result = run_semi_automated_calibration(
            tmp_path, prep, validated, {}, {},
        )
        assert len(result.findings) == 1


# ── CLI integration ──────────────────────────────────────────────────────

class TestCLIIntegration:
    def test_cmd_severity_calibration(self, tmp_path: Path):
        import argparse

        from audit_core.cli import _cmd_severity_calibration

        out = tmp_path / "audit-output"
        p0 = out / "p0_scoping"
        p2 = out / "p2_threat_modeling"
        p6 = out / "p6_exploit_development"
        p7 = out / "p7_severity_triage"
        for d in (p0, p2, p6, p7):
            d.mkdir(parents=True)

        (p0 / "scope.json").write_text(json.dumps(SAMPLE_SCOPE))
        (p2 / "threat-model.json").write_text(json.dumps(SAMPLE_THREAT_MODEL))
        (p6 / "validated-findings.json").write_text(json.dumps(SAMPLE_VALIDATED_FINDINGS))
        (p7 / "severity-prep.json").write_text(
            json.dumps({"findings": SAMPLE_PREP_FINDINGS})
        )

        args = argparse.Namespace(
            repo=tmp_path,
            severity_prep=None,
            validated_findings=None,
            scope=None,
            threat_model=None,
            output_dir=out,
        )
        _cmd_severity_calibration(args)

        result_path = p7 / "severity-calibration.json"
        assert result_path.exists()
        data = json.loads(result_path.read_text())
        assert len(data["findings"]) == 4
        assert data["findings"][0]["findingId"] == "H-01"
        assert "chainDetection" in data["findings"][0]



MOD = "audit_core.phases.p7_severity_triage.semi_automated_calibration"




class TestRunCalibration:
    """#2223: was TestRunCalibrationLLM, asserting `llmSeverity == ""`. Those
    fields were residue from a removed posture-A LLM path that no producer ever
    wrote, and have been deleted; the orchestrator assertion is kept as a plain
    smoke test that 7B produces a calibrated finding per prep finding."""

    def test_orchestrator_calibrates_every_prep_finding(self, tmp_path: Path):
        result = run_semi_automated_calibration(
            tmp_path,
            {"findings": SAMPLE_PREP_FINDINGS},
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
        )
        assert len(result.findings) == len(SAMPLE_PREP_FINDINGS)
        assert not hasattr(result.findings[0], "llmSeverity")


# ── 7B.7  Immunefi TVL → payout bands (#1189) ────────────────────────────

IMMUNEFI_SCOPE_SMALL = {"platform": "immunefi", "target": {"tvl": "$500K"}}
IMMUNEFI_SCOPE_MID = {"platform": "immunefi", "target": {"tvl": "$50M"}}
IMMUNEFI_SCOPE_BIG = {"platform": "immunefi", "target": {"tvl": "$500M"}}


class TestImmunefiPayoutBands:
    def test_band_scales_across_tvl_tiers(self):
        """A Critical band's cap/estimate differs across the documented TVL
        tiers — the payout scales with funds-at-risk / TVL. (#1189)"""
        small = compute_immunefi_payout_band("critical", 0.0, 500_000)
        mid = compute_immunefi_payout_band("critical", 0.0, 50_000_000)
        big = compute_immunefi_payout_band("critical", 0.0, 500_000_000)
        assert small.known and mid.known and big.known
        assert small.tvlTier != mid.tvlTier != big.tvlTier
        # Estimates strictly grow with the TVL tier.
        est = [
            _scope_tvl_usd({"target": {"tvl": b.estimateUsd}})
            for b in (small, mid, big)
        ]
        assert est[0] < est[1] < est[2]

    def test_explicit_funds_at_risk_drives_estimate(self):
        """When the finding states funds-at-risk, the estimate scales off it
        (Critical ≈ 10%), independent of the impact-first TVL fallback."""
        band = compute_immunefi_payout_band("critical", 2_000_000, 50_000_000)
        assert band.fundsAtRiskUsd == "$2M"
        assert band.estimateUsd == "$200K"  # 10% of $2M, under the tier cap

    def test_unknown_magnitude_degrades_gracefully(self):
        """No funds-at-risk and no TVL (and sub-High severity) → no band."""
        band = compute_immunefi_payout_band("medium", 0.0, 0.0)
        assert band.known is False
        assert band.estimateUsd == ""

    def test_params_override_payout_pct(self):
        """The documented default % is tunable via params."""
        default = compute_immunefi_payout_band("critical", 1_000_000, 50_000_000)
        tuned = compute_immunefi_payout_band(
            "critical", 1_000_000, 50_000_000,
            params={"immunefi": {"payoutPct": {"critical": 0.05}}},
        )
        assert default.estimateUsd != tuned.estimateUsd

    def test_annotate_only_for_immunefi_platform(self):
        """The 7B.7 step attaches bands for an Immunefi scope; findings carry a
        known band when a magnitude is reachable (TVL for Critical)."""
        cals = suggest_severity(SAMPLE_PREP_FINDINGS)
        annotate_immunefi_payout(
            cals,
            SAMPLE_VALIDATED_FINDINGS["findings"],
            IMMUNEFI_SCOPE_MID,
        )
        h01 = next(c for c in cals if c.findingId == "H-01")
        # H-01 is Critical and its impact prose states "$5M" → banded.
        assert h01.immunefiPayout.known is True
        assert h01.immunefiPayout.severity == "critical"

    def test_finding_funds_at_risk_parsed_from_impact(self):
        f = {"impact": "Attacker profits up to 100% of TVL ($5M)"}
        assert _finding_funds_at_risk_usd(f) == 5_000_000

    def test_orchestrator_bands_immunefi_scope(self, tmp_path: Path):
        result = run_semi_automated_calibration(
            tmp_path,
            {"findings": SAMPLE_PREP_FINDINGS},
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            IMMUNEFI_SCOPE_MID,
        )
        h01 = next(c for c in result.findings if c.findingId == "H-01")
        assert h01.immunefiPayout.known is True

    def test_orchestrator_no_bands_for_non_immunefi(self, tmp_path: Path):
        result = run_semi_automated_calibration(
            tmp_path,
            {"findings": SAMPLE_PREP_FINDINGS},
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,  # code4rena
        )
        h01 = next(c for c in result.findings if c.findingId == "H-01")
        assert h01.immunefiPayout.known is False

    def test_medium_small_tvl_floor_never_exceeds_scaled_cap(self):
        """#1754: for a small-TVL tier the published (unscaled) floor can exceed
        the TVL-scaled cap — Medium at <$1M: cap $10K×0.02 = $200 but floor $1K.
        The estimate must not land above its own reported cap, and the reported
        floor must not exceed the reported cap."""
        band = compute_immunefi_payout_band("medium", 100_000, 500_000)
        assert band.known is True
        assert band.tvlTier == "TVL<$1M"
        est = _parse_usd(band.estimateUsd)
        cap = _parse_usd(band.payoutCapUsd)
        floor = _parse_usd(band.payoutFloorUsd)
        # The pre-#1754 bug produced estimate $1,000 (the unscaled floor) while
        # the cap was $200.
        assert est <= cap, f"estimate {band.estimateUsd} > cap {band.payoutCapUsd}"
        assert floor <= cap, f"floor {band.payoutFloorUsd} > cap {band.payoutCapUsd}"
        assert band.estimateUsd == "$200"
        assert band.payoutCapUsd == "$200"


# ── #2213 — sub-reporting-bar platform labels must not escalate ──────────


class TestOffLadderPlatformLabels:
    """7A.4 legitimately emits labels outside the canonical ladder — `QA`
    (Code4rena / CodeHawks) and `invalid` (Sherlock). Ranking an unrecognised
    label 2 (Medium) let two findings the rubric graded *below the reporting
    bar* satisfy the ">= 2 Medium+" chain rule and surface as a High. (#2213)
    """

    @staticmethod
    def _pair(label: str, classification: str) -> tuple[dict, list[dict]]:
        base = {"id": "F-1", "severity": label, "classification": classification,
                "accessLevel": "permissionless"}
        other = {"id": "F-2", "severity": label, "classification": classification,
                 "accessLevel": "permissionless"}
        return base, [other]

    def test_two_qa_findings_stay_qa(self):
        base, chained = self._pair("QA", "oracle-abuse")
        sev, rationale = compute_chain_severity(base, chained)
        assert sev == "QA", rationale
        assert "below the reporting bar" in rationale

    def test_two_invalid_findings_stay_invalid(self):
        base, chained = self._pair("invalid", "dilution")
        sev, rationale = compute_chain_severity(base, chained)
        assert sev == "invalid", rationale

    def test_off_ladder_label_is_not_rewritten_to_informational(self):
        # Ranking unknown labels 0 would make max_rank <= 1 return
        # _RANK_TO_SEVERITY[0] = "Informational", *rewriting* the platform's own
        # label. The no-escalation path must hold the original label.
        base, chained = self._pair("QA", "theft")
        sev, _ = compute_chain_severity(base, chained)
        assert sev == "QA"

    def test_off_ladder_constituent_does_not_count_toward_medium_plus(self):
        # One genuine Medium + one QA is not "2 Medium+ findings".
        base = {"id": "F-1", "severity": "Medium", "classification": "theft",
                "accessLevel": "conditional"}
        chained = [{"id": "F-2", "severity": "QA", "classification": "theft",
                    "accessLevel": "conditional"}]
        sev, rationale = compute_chain_severity(base, chained)
        assert sev == "Medium", rationale

    def test_genuine_two_medium_chain_still_escalates(self):
        # The existing behaviour must be untouched.
        base = {"id": "F-1", "severity": "Medium", "classification": "theft",
                "accessLevel": "conditional"}
        chained = [{"id": "F-2", "severity": "Medium", "classification": "dilution",
                    "accessLevel": "conditional"}]
        sev, rationale = compute_chain_severity(base, chained)
        assert sev == "High", rationale


# ── #2215 / #2216 — whole-word keyword matching ─────────────────────────


class TestKeywordBoundaries:
    @staticmethod
    def _design(text: str):
        cf = SeverityCalibrationFinding(findingId="F-1")
        flag_design_vs_impl([cf], [{"id": "F-1", "title": text}])
        return cf.designVsImpl

    @staticmethod
    def _realism(text: str) -> str:
        cf = SeverityCalibrationFinding(findingId="F-1")
        annotate_conditions([cf], [{"id": "F-1", "conditions": text}])
        return cf.conditionAnnotation.conditionRealism

    def test_unintended_is_not_a_design_issue(self):
        # "unintended" contains "intended". (#2215)
        assert self._design("Unintended fee accrual to the wrong sink").isDesignIssue is False

    def test_undocumented_is_not_documented_behaviour(self):
        d = self._design("Undocumented admin backdoor")
        assert d.isDesignIssue is False
        assert d.documentedBehavior is False

    def test_spec_contradiction_is_not_a_design_issue(self):
        # The damaging row: a spec violation is the highest-value bug class here
        # and was graded "working as intended".
        d = self._design("implementation contradicts the specification")
        assert d.isDesignIssue is False
        assert d.documentedBehavior is False

    def test_genuine_design_issue_still_flagged(self):
        d = self._design("This is working as intended and documented in the readme")
        assert d.isDesignIssue is True
        assert d.documentedBehavior is True

    def test_whenever_does_not_read_as_unlikely(self):
        assert self._realism("whenever a liquidation occurs") == "likely"

    def test_ledger_and_hedge_do_not_read_as_edge_case(self):
        assert self._realism("the ledger balance is updated") == "likely"
        assert self._realism("a hedge position is open") == "likely"

    def test_genuine_realism_keywords_still_fire(self):
        assert self._realism("requires an extreme price move") == "unlikely"
        assert self._realism("only in an edge case") == "edge-case"
        assert self._realism("theoretical only") == "edge-case"


class TestCalibrationReadsTheUpstreamGrade:
    """#3443 — 7B consulted the platform rubric and `typicalSeverity` and
    nothing else, so it agreed with p6 on 15 of 101 and emptied a whole tier."""

    def test_the_upstream_grade_is_recorded(self):
        [r] = suggest_severity([{
            "findingId": "F-1", "title": "T",
            "upstreamSeverity": "High", "typicalSeverity": "High"}])
        assert r.upstreamSeverity == "High"
        assert r.severityDelta == 0
        assert not any("moved this" in w for w in r.calibrationWarnings)

    def test_a_move_is_flagged_with_its_delta(self):
        [r] = suggest_severity([{
            "findingId": "F-1", "title": "T",
            "upstreamSeverity": "Informational", "typicalSeverity": "Critical"}])
        assert r.severityDelta == 4
        assert any("moved this 4 tier(s) up" in w for w in r.calibrationWarnings)

    def test_a_refuted_record_is_not_escalated(self):
        # A record titled "REFUTED reentry path" was promoted to Critical and
        # became the top of the severity table.
        [r] = suggest_severity([{
            "findingId": "F-1",
            "title": "REFUTED reentry path, recorded so it is not re-derived",
            "upstreamSeverity": "Informational", "typicalSeverity": "Critical"}])
        assert r.severitySuggestion == "Informational"
        assert any("marked refuted" in w for w in r.calibrationWarnings)

    def test_a_refuted_record_can_still_be_downgraded(self):
        # The guard is one-directional: holding at the upstream grade is about
        # not PROMOTING a documented non-bug.
        [r] = suggest_severity([{
            "findingId": "F-1", "title": "REFUTED: not a DoS",
            "upstreamSeverity": "High", "typicalSeverity": "Low"}])
        assert r.severitySuggestion == "Low"

    def test_a_verified_poc_outranks_a_refut_stem_in_prose(self):
        # #3907 — the same defect class as #3906, in 7B's copy of the pattern.
        # `_is_refuted` decided on a prose match against the TITLE and never
        # consulted whether the finding had been demonstrated, so a title that
        # scopes a refuted SUB-argument read as a refuted FINDING. It cost the
        # reported run its only High: a poc-verified finding held at its
        # upstream grade under a warning ("a finding the audit argued against")
        # that is the opposite of that record's own contents.
        prep = {
            "findingId": "CAND-001",
            "title": "Sequencer grace window gates valuation reads but not the "
                     "collateral-exit write (mechanism reproduced; drain "
                     "refuted on the economics)",
            "upstreamSeverity": "High",
            "platformRubric": {"suggestedSeverity": "Critical"},
        }
        demonstrated = {
            "id": "CAND-001", "severity": "high", "status": "investigation",
            "poc": {"verified": True, "scaffold": False,
                    "file": "test/fork/PocSeqGraceWindow.t.sol"},
            "title": prep["title"],
        }
        [r] = suggest_severity([prep], [demonstrated])
        assert r.severitySuggestion == "Critical"
        assert not any("marked refuted" in w for w in r.calibrationWarnings)

        # …and the fallback still fires on a genuinely refuted lead, recorded
        # as a negative so a later phase does not re-derive it. `poc.verified`
        # is what separates the two; on the reported run it separated them
        # exactly. This is the #3443 case and it must stay caught.
        lead_prep = {
            "findingId": "CAND-044",
            "title": "LEAD-1 REFUTED (recorded as a negative so Phase 5/6 do "
                     "not re-derive it). startLiquidation carries the guard.",
            "upstreamSeverity": "Informational",
            "platformRubric": {"suggestedSeverity": "Critical"},
        }
        lead = {
            "id": "CAND-044", "severity": "", "status": "investigation",
            "poc": {"verified": False, "scaffold": False},
            "title": lead_prep["title"],
        }
        [r2] = suggest_severity([lead_prep], [lead])
        assert r2.severitySuggestion == "Informational"
        assert any("marked refuted" in w for w in r2.calibrationWarnings)
        # A missing / blank poc block is not a demonstration either, and
        # neither is an unmatched id.
        for validated in ([{**lead, "poc": {}}],
                          [{k: v for k, v in lead.items() if k != "poc"}],
                          [], None):
            [r3] = suggest_severity([lead_prep], validated)
            assert r3.severitySuggestion == "Informational"

        # An explicit refuting STATUS is the phase's own verdict and outranks
        # the PoC: a record the audit withdrew is not escalated because an
        # exploit once ran.
        [r4] = suggest_severity(
            [{**prep, "status": "withdrawn"}], [demonstrated],
        )
        assert r4.severitySuggestion == "High"


# ── #3666: the chain graph degenerated to all-pairs ─────────────────────────


class TestChainGraphDoesNotDegenerate:
    """7B linked a pair on ANY single shared token, drawn from prose fields
    filtered by a 28-word stopword list. On a single-protocol target every pair
    shares something, so 625 of 630 pairs linked and 33 of 36 findings listed
    all 35 others. With a complete graph the "conditional/privileged combines
    with permissionless fund loss" rule stops being a property of a PAIR and
    becomes a property of the whole run: one permissionless-loss finding
    anywhere made every on-ladder finding Critical, including one suggested
    Informational. (#3666)"""

    @staticmethod
    def _single_protocol_set(n: int = 12):
        """*n* findings that share only the protocol's own vocabulary."""
        cfs, findings = [], []
        for i in range(n):
            fid = f"F-{i:02d}"
            cfs.append(SeverityCalibrationFinding(
                findingId=fid, severitySuggestion="Medium"))
            findings.append({
                "id": fid,
                "classification": "misconfiguration",
                # Every finding names the one in-scope contract, as they must.
                "affectedCode": f"contracts/DelegatedStaking.sol:fn{i}()",
                "rootCause": (
                    "the validator that holds stake is never updated once the "
                    "epoch ends, so the rate cannot change while it is frozen"
                ),
                "preconditions": ["the owner has not paused the contract"],
            })
        # Exactly one permissionless fund-loss finding, as on the real run.
        findings[0]["classification"] = "theft"
        findings[0]["requiredActor"] = "attacker"
        return cfs, findings

    def test_a_single_protocol_set_is_not_all_pairs(self):
        cfs, findings = self._single_protocol_set()
        detect_chains(cfs, findings, [])
        widest = max(len(c.chainDetection.chainedWith) for c in cfs)
        assert widest < len(cfs) - 1, (
            f"all-pairs component: one finding chains to {widest} of "
            f"{len(cfs) - 1} others")

    def test_one_loss_finding_does_not_escalate_the_whole_run(self):
        cfs, findings = self._single_protocol_set()
        detect_chains(cfs, findings, [])
        criticals = [c.findingId for c in cfs
                     if c.chainDetection.chainedSeverity == "Critical"]
        assert not criticals, f"escalated to Critical on chain math: {criticals}"

    def test_a_component_larger_than_the_cap_is_a_detection_failure(self):
        """`exploit_chaining` has MAX_CHAIN_STEPS = 6 for exactly this reason
        and 7B had no cap, so a degenerate component produced 36-member
        "chains" whose rationales each named the same 36 ids in a rotated
        order."""
        from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
            _MAX_CHAIN_MEMBERS,
        )

        n = _MAX_CHAIN_MEMBERS + 4
        cfs, findings = [], []
        for i in range(n):
            fid = f"G-{i:02d}"
            cfs.append(SeverityCalibrationFinding(
                findingId=fid, severitySuggestion="Medium"))
            # A locus token deliberately shared by every member.
            findings.append({"id": fid, "classification": "misconfiguration",
                             "affectedFunction": "sharedHelperFn"})
        detect_chains(cfs, findings, [])
        assert all(not c.chainDetection.isChained for c in cfs)


def test_corpus_terms_suppress_the_protocols_own_vocabulary():
    """A token present in most findings is a corpus term, not a locus. On a
    target with one in-scope file, co-location is worth nothing. (#3666)"""
    from audit_core.exploit_chaining import corpus_terms

    per_finding = {
        "a": {"delegatedstaking", "stake", "unstake"},
        "b": {"delegatedstaking", "stake", "redeem"},
        "c": {"delegatedstaking", "stake", "claim"},
        "d": {"delegatedstaking", "transferout"},
    }
    common = corpus_terms(per_finding)
    assert "delegatedstaking" in common
    assert "unstake" not in common


def test_a_two_finding_set_has_no_corpus_to_measure():
    """The threshold is scale-aware, not simply raised: with two findings there
    is no frequency to measure and no degeneracy to prevent."""
    from audit_core.exploit_chaining import corpus_terms

    assert corpus_terms({"a": {"vault"}, "b": {"vault"}}) == set()


def test_prose_never_reaches_the_chain_substrate():
    from audit_core.exploit_chaining import locus_tokens

    assert "never" not in locus_tokens({"rootCause": "the rate is never updated"})
    assert locus_tokens({"title": "validator cannot exit while stake remains"}) == set()
