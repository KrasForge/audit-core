"""Tests for Phase 8C — Manual Report Writing."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    Report,
    ReportFinding,
    ReportMeta,
)
from audit_core.phases.p8_reporting.manual_report_writing import (
    _extract_informationals,
    annotate_disputes,
    apply_platform_compliance,
    apply_platform_format,
    build_chained_exploits,
    build_submission_order,
    build_token_compatibility,
    compose_executive_summary,
    finalize_report_hygiene,
    merge_report,
    polish_findings,
    run_manual_report_writing,
)

# ── Sample data ──────────────────────────────────────────────────────────

SAMPLE_META = {
    "commitHash": "abc123def456",
    "platform": "code4rena",
    "scope": "VaultProtocol",
    "auditor": "auditor1",
    "date": "2026-04-08",
    "toolsUsed": ["slither", "foundry"],
    "methodology": "manual + automated",
}

SAMPLE_REPORT_PREP = {
    "meta": SAMPLE_META,
    "findingIds": [
        {"findingId": "F-001", "assignedId": "H-01", "severity": "High", "title": "Share inflation"},
        {"findingId": "F-002", "assignedId": "M-01", "severity": "Medium", "title": "Stale oracle"},
        {"findingId": "F-003", "assignedId": "L-01", "severity": "Low", "title": "Missing check"},
    ],
    "preFilled": [
        {
            "assignedId": "H-01",
            "title": "Share inflation via first-depositor attack",
            "severity": "High",
            "confidence": "high",
            "affectedCode": "src/Vault.sol:deposit()",
            "rootCause": "totalAssets uses balanceOf allowing manipulation",
            "attackScenario": "Attacker deposits 1 wei, donates tokens, next depositor loses funds",
            "impact": "Attacker steals 100% of vault ($5M TVL)",
            "poc": "function test_exploit() { ... }",
            "recommendation": "Track internal balance",
        },
        {
            "assignedId": "M-01",
            "title": "Stale oracle price for 24h",
            "severity": "Medium",
            "confidence": "medium",
            "affectedCode": "src/PriceOracle.sol:getPrice()",
            "rootCause": "No staleness check",
            "attackScenario": "Oracle goes stale, users liquidated at wrong price",
            "impact": "Users lose $500K in unfair liquidations",
            "poc": "function test_stale() { ... }",
            "recommendation": "Add staleness check",
        },
        {
            "assignedId": "L-01",
            "title": "Missing zero-address check",
            "severity": "Low",
            "confidence": "high",
            "affectedCode": "src/Vault.sol:constructor()",
            "rootCause": "No validation",
            "attackScenario": "",
            "impact": "Constructor can brick deployment",
            "poc": "",
            "recommendation": "Add require(addr != address(0))",
        },
    ],
    "platformTemplate": "markdown-c4",
    "submissionPreSort": ["H-01", "M-01", "L-01 [low-value-pattern]"],
}

SAMPLE_REPORT_VALIDATION = {
    "hardeningFlags": [
        {"assignedId": "L-01", "flag": "No PoC", "category": "missing-poc", "suggestion": "Add inline PoC"},
        {"assignedId": "L-01", "flag": "No scenario", "category": "unstated-precondition", "suggestion": "Describe attack path"},
    ],
    "completenessChecks": [
        {"assignedId": "H-01", "missingFields": [], "complete": True},
        {"assignedId": "M-01", "missingFields": [], "complete": True},
        {"assignedId": "L-01", "missingFields": ["Attack scenario", "PoC (inline)"], "complete": False},
    ],
    "packagingWarnings": [],
    "platformCompliance": [
        {"assignedId": "H-01", "compliant": True, "issues": []},
        {"assignedId": "M-01", "compliant": True, "issues": []},
        {"assignedId": "L-01", "compliant": False, "issues": ["Code4rena requires explicit recommendation"]},
    ],
    "disputePrep": [
        {
            "assignedId": "H-01",
            "likelyCounterarguments": ["EIP-4626 handles this", "Known issue"],
            "rebuttalTemplates": ["EIP-4626 does not protect against first depositor", "No mitigation in code"],
        },
        {
            "assignedId": "M-01",
            "likelyCounterarguments": ["Oracle provider handles liveness"],
            "rebuttalTemplates": ["No fallback oracle in contract"],
        },
        {
            "assignedId": "L-01",
            "likelyCounterarguments": [],
            "rebuttalTemplates": [],
        },
    ],
}

SAMPLE_TRIAGED_FINDINGS = {
    "findings": [
        {"id": "H-01", "severity": "High", "title": "Share inflation", "classification": "theft", "impactCategory": "direct-theft"},
        {"id": "M-01", "severity": "Medium", "title": "Stale oracle", "classification": "oracle-abuse", "impactCategory": "unfair-liquidation"},
        {"id": "L-01", "severity": "Low", "title": "Missing check", "classification": "misconfiguration"},
        {"id": "I-01", "severity": "Informational", "title": "Missing event emission"},
    ],
}

SAMPLE_VALIDATED_FINDINGS = {
    "proven": [{"id": "H-01"}, {"id": "M-01"}],
    "discarded": [
        {"id": "D-01", "title": "Reentrancy in withdraw", "reason": "False positive: CEI pattern followed"},
        {"id": "D-02", "title": "Front-running risk", "discardReason": "Impact below threshold"},
    ],
}

# p6.7 exploit-chains.json payload — an enabler (Medium access-control) that
# unlocks an extractor (theft), composing into a Critical chain. (#1278)
SAMPLE_EXPLOIT_CHAINS = {
    "chains": [
        {
            "id": "CHAIN-01",
            "title": "access-control → theft",
            "steps": [
                {
                    "order": 1, "findingId": "M-01", "title": "Stale oracle",
                    "role": "enabler", "classification": "access-control",
                    "action": "seize keeper role", "precondition": "attacker-reachable",
                    "postcondition": "enabler achieved: control of price push",
                    "callSequence": ["setKeeper(attacker)"], "provenance": "validated",
                },
                {
                    "order": 2, "findingId": "H-01", "title": "Share inflation",
                    "role": "extractor", "classification": "theft",
                    "action": "drain vault", "precondition": "control of price push",
                    "postcondition": "extractor achieved: vault drained",
                    "callSequence": ["deposit()", "withdraw()"], "provenance": "validated",
                },
            ],
            "combinedSeverity": "critical",
            "combinedImpact": "extractor achieved: vault drained",
            "rationale": "chain [M-01, H-01]: capability→impact chain reaching theft — Critical",
            "pocScaffoldPath": "ExploitChain_CHAIN_01.sol",
        },
    ],
    "notes": "constructed 1 exploit chain(s) from 2 finding(s)",
}

# p1.2.3 value-flow.json payload — weird-ERC20 / token-compatibility analysis
# that report-write folds into report.json's tokenCompatibility section. (#1297)
SAMPLE_VALUE_FLOW = {
    "tokenCompatibilityMatrix": [
        {
            "function": "deposit", "file": "src/Vault.sol",
            "feeOnTransfer": {"safe": False, "pattern": "balance-diff not measured"},
            "rebasing": {"safe": True, "pattern": ""},
            "erc777Callback": {"safe": False, "pattern": "reentrant hook"},
            "zeroDecimals": {"safe": True, "pattern": ""},
            "noReturnTransfer": {"safe": False, "pattern": "raw transfer, no SafeERC20"},
            "pausable": {"safe": True, "pattern": ""},
            "blocklist": {"safe": True, "pattern": ""},
        },
    ],
    "approvalExposure": [
        {
            "file": "src/Router.sol", "line": 88, "token": "USDC",
            "spender": "0xRouter", "amount": "type(uint256).max",
            "spenderUpgradeable": True, "revocationExists": False,
            "risk": "high", "note": "infinite approval to upgradeable spender",
        },
    ],
    "permit2Usage": [
        {
            "file": "src/Router.sol", "line": 120, "kind": "signature-transfer",
            "token": "DAI", "spender": "0xRouter", "amount": "1000e18",
            "expiration": "0", "risk": "medium", "note": "no expiration set",
        },
    ],
    "signatureSemantics": {
        "ecrecoverSites": [
            {"file": "src/Sig.sol", "line": 42, "category": "ecrecover",
             "pattern": "no s-value bound", "risk": "high", "note": "malleable"},
        ],
        "erc1271Sites": [],
        "permitSites": [],
        "malleabilityRisks": [],
        "domainSeparatorIssues": [],
        "replayRisks": [],
    },
    "returnValueAssumptions": [
        {
            "file": "src/Vault.sol", "line": 51, "externalCall": "token.transfer",
            "returnHandling": "discarded", "risk": "high",
            "note": "return value ignored",
        },
    ],
    # a couple of unrelated value-flow fields that must NOT leak into the section
    "accountingModel": "internal-shares",
    "feeExtractionPoints": ["swap"],
}

# value-flow with no weird-ERC20 signal (mirrors the empty init template).
SAMPLE_VALUE_FLOW_EMPTY = {
    "tokenCompatibilityMatrix": [],
    "approvalExposure": [],
    "permit2Usage": [],
    "signatureSemantics": {
        "ecrecoverSites": [], "erc1271Sites": [], "permitSites": [],
        "malleabilityRisks": [], "domainSeparatorIssues": [], "replayRisks": [],
    },
    "returnValueAssumptions": [],
}

SAMPLE_SCOPE_C4 = {"platform": "code4rena"}
SAMPLE_SCOPE_SHERLOCK = {"platform": "sherlock"}
SAMPLE_SCOPE_IMMUNEFI = {"platform": "immunefi"}
SAMPLE_SCOPE_PRIVATE = {"platform": "private"}
SAMPLE_SCOPE_UNKNOWN = {"platform": ""}

SAMPLE_FINGERPRINT = {
    # Fingerprint has no `architecture` field; real fields are category +
    # compositionModel.
    "category": "DeFi",
    "compositionModel": "ERC-4626 vault with lending pool",
    "dependencies": [
        {"name": "OpenZeppelin", "version": "4.9.0"},
        {"name": "Chainlink", "version": "0.8"},
    ],
}

SAMPLE_THREAT_MODEL = {
    "trustBoundaries": [
        {"name": "Admin → Protocol", "boundary": "admin-protocol"},
        {"name": "User → Vault", "boundary": "user-vault"},
    ],
}


# ── 8C.1 — Executive Summary & System Overview ──────────────────────────


class TestComposeExecutiveSummary:
    def test_returns_three_parts(self):
        meta, summary, overview = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert isinstance(meta, ReportMeta)
        assert isinstance(summary, str)
        assert isinstance(overview, str)

    def test_meta_fields_copied(self):
        meta, _, _ = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert meta.commitHash == "abc123def456"
        assert meta.platform == "code4rena"
        assert meta.scope == "VaultProtocol"
        assert "slither" in meta.toolsUsed

    def test_summary_contains_severity_counts(self):
        _, summary, _ = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert "High" in summary
        assert "Medium" in summary
        # Count comes from the 3 assembled (preFilled) findings, NOT the 4 raw
        # triaged ones (the extra informational was deduped/merged away). (#1782)
        assert "3 finding" in summary

    def test_count_reflects_assembled_not_raw_triaged(self):
        # #1782: SAMPLE triaged carries 4 findings (incl. an informational that
        # never made it into preFilled); the assembled report body has 3, so the
        # headline count must say 3 — not the raw triaged 4.
        _, summary, _ = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert "3 finding" in summary
        assert "4 finding" not in summary

    def test_severity_distribution_tracks_prefilled(self):
        # #1782: both the total and the severity breakdown are computed over the
        # assembled preFilled set; deduped-away triaged items don't inflate them.
        prep = {"preFilled": [
            {"assignedId": "H-01", "severity": "High"},
            {"assignedId": "H-02", "severity": "High"},
        ]}
        triaged = {"findings": [
            {"id": "H-01", "severity": "High"},
            {"id": "H-02", "severity": "High"},
            {"id": "M-01", "severity": "Medium"},
            {"id": "L-01", "severity": "Low"},
        ]}
        _, summary, _ = compose_executive_summary(prep, triaged, {}, {})
        assert "2 finding" in summary
        assert "2 High" in summary
        # the two deduped-away triaged items must not leak into the headline
        assert "Medium" not in summary
        assert "Low" not in summary

    def test_distribution_counts_assembled_body_not_stale_prep(self):
        # #1962: when the assembled report body (the ReportFinding list) is
        # supplied, the headline histogram is computed from IT — never from a
        # report-prep field baked before a later severity recalibration. Here prep
        # still carries the stale "1 High"; the body is the corrected grades.
        stale_prep = {"preFilled": [{"assignedId": "H-01", "severity": "High"}]}
        body = [
            ReportFinding(id="M-01", severity="Medium", title="a"),
            ReportFinding(id="L-01", severity="Low", title="b"),
            ReportFinding(id="L-02", severity="Low", title="c"),
        ]
        _, summary, _ = compose_executive_summary(
            stale_prep, {"findings": []}, {}, {}, body,
        )
        assert "3 finding" in summary
        assert "1 Medium, 2 Low" in summary
        # the stale prep High must NOT leak into the headline
        assert "High" not in summary

    def test_summary_contains_risk_themes(self):
        _, summary, _ = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert "direct-theft" in summary or "theft" in summary or "oracle" in summary

    def test_overview_contains_architecture(self):
        _, _, overview = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert "ERC-4626" in overview or "vault" in overview

    def test_overview_contains_trust_boundaries(self):
        _, _, overview = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert "Trust boundaries" in overview

    def test_overview_contains_dependencies(self):
        _, _, overview = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert "OpenZeppelin" in overview

    def test_empty_inputs(self):
        meta, summary, overview = compose_executive_summary(
            {}, {"findings": []}, {}, {},
        )
        assert meta.commitHash == ""
        assert "0 finding" in summary
        assert overview == "" or isinstance(overview, str)

    def test_commit_hash_truncated(self):
        _, summary, _ = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert "abc123de..." in summary

    def test_string_dependencies(self):
        fp = {"dependencies": ["OpenZeppelin", "Chainlink"]}
        _, _, overview = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS, fp, {},
        )
        assert "OpenZeppelin" in overview

    def test_string_boundaries(self):
        tm = {"trustBoundaries": ["admin-protocol", "user-vault"]}
        _, _, overview = compose_executive_summary(
            SAMPLE_REPORT_PREP, SAMPLE_TRIAGED_FINDINGS, {}, tm,
        )
        assert "admin-protocol" in overview


# ── 8C.2 — Finding Prose Polishing ─────────────────────────────────────


class TestPolishFindings:
    def test_returns_report_findings(self):
        findings = polish_findings(SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION)
        assert all(isinstance(f, ReportFinding) for f in findings)
        assert len(findings) == 3

    def test_complete_finding_clean(self):
        findings = polish_findings(SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION)
        h01 = [f for f in findings if f.id == "H-01"][0]
        assert h01.title == "Share inflation via first-depositor attack"
        assert h01.severity == "High"
        assert h01.poc != ""
        assert h01.disputeStatus == "none"

    def test_incomplete_finding_has_notes(self):
        findings = polish_findings(SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION)
        l01 = [f for f in findings if f.id == "L-01"][0]
        assert "Missing fields" in l01.platformNotes
        assert "Add inline PoC" in l01.platformNotes

    def test_empty_inputs(self):
        findings = polish_findings({"preFilled": []}, {})
        assert findings == []

    def test_fields_preserved(self):
        findings = polish_findings(SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION)
        m01 = [f for f in findings if f.id == "M-01"][0]
        assert m01.affectedCode == "src/PriceOracle.sol:getPrice()"
        assert m01.rootCause == "No staleness check"
        assert m01.confidence == "medium"

    def test_no_validation_data(self):
        findings = polish_findings(SAMPLE_REPORT_PREP, {})
        assert len(findings) == 3
        for f in findings:
            assert f.disputeStatus == "none"


# ── 8A.6 — CWE/SWC tagging + per-finding status (#1208) ─────────────────


class TestCweSwcStatus:
    """Lock-in for #1208: report findings carry CWE/SWC tags + status.

    A finding of a known class (reentrancy) gets its CWE/SWC populated; an
    unknown class defaults to empty; a carried status is preserved; and the
    fields round-trip through JSON serialisation.
    """

    def test_known_class_from_explicit_classification(self):
        prep = {"preFilled": [{
            "assignedId": "H-01", "title": "Vault drain",
            "classification": "reentrancy",
        }]}
        f = polish_findings(prep, {})[0]
        assert f.swc == "SWC-107"
        assert f.cwe == "CWE-841"

    def test_known_class_from_title_keyword_fallback(self):
        # No explicit classification — derived from the title/root-cause prose.
        prep = {"preFilled": [{
            "assignedId": "H-01",
            "title": "Cross-function reentrancy in withdraw()",
        }]}
        f = polish_findings(prep, {})[0]
        assert f.swc == "SWC-107"
        assert f.cwe == "CWE-841"

    def test_unknown_class_defaults_empty(self):
        prep = {"preFilled": [{
            "assignedId": "L-01", "title": "Missing NatSpec comment",
            "classification": "documentation-nit",
        }]}
        f = polish_findings(prep, {})[0]
        assert f.cwe == ""
        assert f.swc == ""

    def test_status_defaults_open(self):
        prep = {"preFilled": [{"assignedId": "H-01", "title": "x"}]}
        assert polish_findings(prep, {})[0].status == "open"

    def test_status_carried_when_present(self):
        prep = {"preFilled": [{
            "assignedId": "H-01", "title": "x", "status": "confirmed",
        }]}
        assert polish_findings(prep, {})[0].status == "confirmed"

    def test_serialization_round_trips(self):
        f = ReportFinding(
            id="H-01", title="Reentrancy", cwe="CWE-841", swc="SWC-107",
            status="acknowledged",
        )
        payload = json.dumps(f.__dict__)
        restored = ReportFinding(**json.loads(payload))
        assert restored.cwe == "CWE-841"
        assert restored.swc == "SWC-107"
        assert restored.status == "acknowledged"


# ── 8C.3 — Platform-Specific Formatting ─────────────────────────────────


class TestApplyPlatformFormat:
    def _make_findings(self):
        return [
            ReportFinding(id="H-01", title="Test", severity="High", poc="test"),
            ReportFinding(id="M-01", title="Test2", severity="Medium", poc=""),
            ReportFinding(id="L-01", title="Test3", severity="Low", poc=""),
        ]

    def test_c4_format(self):
        findings, fmt = apply_platform_format(self._make_findings(), SAMPLE_SCOPE_C4)
        assert fmt == "markdown-c4"

    def test_sherlock_format(self):
        findings, fmt = apply_platform_format(self._make_findings(), SAMPLE_SCOPE_SHERLOCK)
        assert fmt == "markdown-sherlock"

    def test_immunefi_format(self):
        findings, fmt = apply_platform_format(self._make_findings(), SAMPLE_SCOPE_IMMUNEFI)
        assert fmt == "impact-first-immunefi"

    def test_private_format(self):
        findings, fmt = apply_platform_format(self._make_findings(), SAMPLE_SCOPE_PRIVATE)
        assert fmt == "pdf-private"

    def test_unknown_format(self):
        findings, fmt = apply_platform_format(self._make_findings(), SAMPLE_SCOPE_UNKNOWN)
        assert fmt == "markdown-generic"

    def test_c4_missing_poc_high(self):
        report = {"findings": [{"id": "H-01", "severity": "Critical", "poc": ""}]}
        out = apply_platform_compliance(report, SAMPLE_SCOPE_C4)
        assert any("[C4]" in n for n in out["findings"][0]["complianceNotes"])

    def test_cantina_format_and_tag(self):
        # Cantina maps to its own format and is tagged [Cantina], not [C4] (#1209)
        _, fmt = apply_platform_format(
            [ReportFinding(id="H-01", severity="Critical", poc="")],
            {"platform": "cantina"})
        assert fmt == "markdown-cantina"
        report = {"findings": [{"id": "H-01", "severity": "Critical", "poc": ""}]}
        notes = apply_platform_compliance(
            report, {"platform": "cantina"})["findings"][0]["complianceNotes"]
        assert any("[Cantina]" in n for n in notes)
        assert not any("[C4]" in n for n in notes)

    def test_codehawks_and_hats_formats(self):
        for platform, expected in (("codehawks", "markdown-codehawks"),
                                   ("hats", "markdown-hats")):
            _, fmt = apply_platform_format(self._make_findings(), {"platform": platform})
            assert fmt == expected

    def test_c4_has_poc_no_warning(self):
        report = {"findings": [{"id": "H-01", "severity": "High", "poc": "test()"}]}
        out = apply_platform_compliance(report, SAMPLE_SCOPE_C4)
        assert out["findings"][0]["complianceNotes"] == []

    def test_sherlock_missing_scenario(self):
        report = {"findings": [{"id": "H-01", "severity": "High",
                                "attackScenario": ""}]}
        out = apply_platform_compliance(report, SAMPLE_SCOPE_SHERLOCK)
        assert any("[Sherlock]" in n for n in out["findings"][0]["complianceNotes"])

    def test_immunefi_missing_poc(self):
        report = {"findings": [{"id": "H-01", "severity": "High", "poc": ""}]}
        out = apply_platform_compliance(report, SAMPLE_SCOPE_IMMUNEFI)
        assert any("[Immunefi]" in n for n in out["findings"][0]["complianceNotes"])

    def test_immunefi_no_dollar_impact(self):
        report = {"findings": [{"id": "H-01", "severity": "High", "poc": "test",
                                "impact": "Users lose funds"}]}
        out = apply_platform_compliance(report, SAMPLE_SCOPE_IMMUNEFI)
        notes = " ".join(out["findings"][0]["complianceNotes"]).lower()
        assert "dollar amount" in notes

    def test_preserves_existing_notes(self):
        report = {"findings": [{"id": "H-01", "severity": "High", "poc": "",
                                "platformNotes": "existing note"}]}
        out = apply_platform_compliance(report, SAMPLE_SCOPE_C4)
        assert out["findings"][0]["platformNotes"] == "existing note"

    def test_empty_findings(self):
        findings, fmt = apply_platform_format([], SAMPLE_SCOPE_C4)
        assert findings == []
        assert fmt == "markdown-c4"


# ── 8C.4 — Submission Ordering ──────────────────────────────────────────


class TestBuildSubmissionOrder:
    def test_uses_presort(self):
        findings = [
            ReportFinding(id="H-01"), ReportFinding(id="M-01"), ReportFinding(id="L-01"),
        ]
        order = build_submission_order(findings, SAMPLE_REPORT_PREP)
        assert order == ["H-01", "M-01", "L-01"]

    def test_presort_with_flags_stripped(self):
        prep = {"submissionPreSort": ["H-01 [low-value-pattern]", "M-01"]}
        findings = [ReportFinding(id="H-01"), ReportFinding(id="M-01")]
        order = build_submission_order(findings, prep)
        assert order[0] == "H-01"
        assert order[1] == "M-01"

    def test_adds_missing_findings(self):
        prep = {"submissionPreSort": ["H-01"]}
        findings = [ReportFinding(id="H-01"), ReportFinding(id="M-01")]
        order = build_submission_order(findings, prep)
        assert "M-01" in order

    def test_fallback_severity_sort(self):
        findings = [
            ReportFinding(id="L-01", severity="Low", confidence="high"),
            ReportFinding(id="H-01", severity="High", confidence="high"),
            ReportFinding(id="M-01", severity="Medium", confidence="medium"),
        ]
        order = build_submission_order(findings, {"submissionPreSort": []})
        assert order[0] == "H-01"
        assert order[1] == "M-01"
        assert order[2] == "L-01"

    def test_empty_findings(self):
        order = build_submission_order([], {"submissionPreSort": []})
        assert order == []

    def test_no_presort_key(self):
        findings = [
            ReportFinding(id="H-01", severity="High", confidence="high"),
        ]
        order = build_submission_order(findings, {})
        assert order == ["H-01"]


# ── 8C.5 — Dispute Annotation ───────────────────────────────────────────


class TestAnnotateDisputes:
    def test_annotates_findings(self):
        findings = [
            ReportFinding(id="H-01"),
            ReportFinding(id="M-01"),
            ReportFinding(id="L-01"),
        ]
        annotated = annotate_disputes(findings, SAMPLE_REPORT_VALIDATION)
        h01 = [f for f in annotated if f.id == "H-01"][0]
        assert "counter-arguments" in h01.disputeNotes.lower()
        assert "EIP-4626" in h01.disputeNotes or "Known issue" in h01.disputeNotes

    def test_no_dispute_material(self):
        findings = [ReportFinding(id="L-01")]
        annotated = annotate_disputes(findings, SAMPLE_REPORT_VALIDATION)
        assert annotated[0].disputeNotes == ""

    def test_empty_findings(self):
        annotated = annotate_disputes([], SAMPLE_REPORT_VALIDATION)
        assert annotated == []

    def test_m01_has_oracle_dispute(self):
        findings = [ReportFinding(id="M-01")]
        annotated = annotate_disputes(findings, SAMPLE_REPORT_VALIDATION)
        assert "oracle" in annotated[0].disputeNotes.lower() or "liveness" in annotated[0].disputeNotes.lower()

    def test_no_validation_data(self):
        findings = [ReportFinding(id="H-01")]
        annotated = annotate_disputes(findings, {})
        assert annotated[0].disputeNotes == ""

    def test_preserves_other_fields(self):
        findings = [ReportFinding(id="H-01", title="Test", severity="High")]
        annotated = annotate_disputes(findings, SAMPLE_REPORT_VALIDATION)
        assert annotated[0].title == "Test"
        assert annotated[0].severity == "High"


# ── Informationals Extraction ────────────────────────────────────────────


class TestExtractInformationals:
    def test_discarded_findings(self):
        info = _extract_informationals(SAMPLE_VALIDATED_FINDINGS, {"findings": []})
        assert len(info) == 2
        assert any("Reentrancy" in i for i in info)

    def test_informational_findings_are_not_repeated_here(self):
        """#2198: an informational-severity *finding* keeps its `I-` id and
        stays in report.findings. Re-collecting it here produced a "Findings"
        section followed by an "Informationals" section restating the same
        items — one home per item."""
        info = _extract_informationals({"discarded": []}, SAMPLE_TRIAGED_FINDINGS)
        assert info == []

    def test_carries_only_discarded_candidates(self):
        info = _extract_informationals(SAMPLE_VALIDATED_FINDINGS, SAMPLE_TRIAGED_FINDINGS)
        discarded = SAMPLE_VALIDATED_FINDINGS.get("discarded") or []
        assert len(info) == len([d for d in discarded if d.get("title") or d.get("id")])

    def test_empty_inputs(self):
        info = _extract_informationals({}, {"findings": []})
        assert info == []

    def test_the_discard_reason_stays_out_of_the_deliverable(self):
        """#3538: "insufficient confidence signals" is internal triage
        vocabulary. Printed next to work the audit confirmed it actively
        misleads, and a reader who needs it can read validated-findings.json."""
        vf = {"discarded": [{"title": "Test", "reason": "FP"}]}
        info = _extract_informationals(vf, {"findings": []})
        assert info[0] == "Test"

        vf = {"discarded": [{"title": "Test", "discardReason": "below threshold"}]}
        info = _extract_informationals(vf, {"findings": []})
        assert "below threshold" not in info[0]


# ── 8C.7 — Chained Exploits (#1278) ─────────────────────────────────────


class TestBuildChainedExploits:
    def test_surfaces_chains(self):
        chains = build_chained_exploits(SAMPLE_EXPLOIT_CHAINS)
        assert len(chains) == 1
        assert chains[0]["id"] == "CHAIN-01"
        assert chains[0]["combinedSeverity"] == "critical"
        # steps carried through verbatim so the composed narrative survives
        assert [s["findingId"] for s in chains[0]["steps"]] == ["M-01", "H-01"]

    def test_absent_payload_is_empty(self):
        assert build_chained_exploits(None) == []

    def test_non_escalating_chain_suppressed(self):
        # #1967: a "chain" the builder itself marked as non-escalating (co-located
        # findings sharing state; no capability→impact escalation) is not a chain —
        # it must be dropped, not inflate the report.
        payload = {"chains": [{
            "id": "CHAIN-01",
            "title": "passkey flag → floating pragma",
            "steps": [
                {"findingId": "L-01", "role": "enabler", "classification": "config"},
                {"findingId": "I-01", "role": "enabler", "classification": "code-quality"},
            ],
            "combinedSeverity": "low",
            "rationale": "chain [L-01, I-01]: co-located findings sharing state; "
                         "no capability→impact escalation",
        }]}
        assert build_chained_exploits(payload) == []

    def test_held_at_max_member_chain_suppressed(self):
        # #1967: an enabler unlocking only a low-impact extractor is "held at max
        # member severity, not escalated" — also not a real chain.
        payload = {"chains": [{
            "id": "CHAIN-02", "title": "x",
            "steps": [
                {"findingId": "M-01", "role": "enabler", "classification": "access"},
                {"findingId": "L-01", "role": "extractor", "classification": "dos"},
            ],
            "combinedSeverity": "medium",
            "rationale": "chain [M-01, L-01]: an enabler unlocks a low-impact "
                         "extractor — held at max member severity, not escalated",
        }]}
        assert build_chained_exploits(payload) == []

    def test_real_escalating_chain_kept(self):
        # #1967 regression guard: a genuine capability→impact chain is still folded.
        assert len(build_chained_exploits(SAMPLE_EXPLOIT_CHAINS)) == 1

    def test_over_length_chain_dropped(self):
        # #1975: a sprawling chain (> 4 steps) that concatenates unrelated findings
        # is dropped even if it nominally has an enabler + extractor.
        steps = [{"findingId": f"F-{i}", "role": "enabler"} for i in range(5)]
        steps.append({"findingId": "F-X", "role": "extractor"})
        payload = {"chains": [{
            "id": "CHAIN-06", "title": "6-step sprawl",
            "steps": steps, "combinedSeverity": "high",
            "rationale": "chain: an enabler unlocks an extractor — escalated one step",
        }]}
        assert build_chained_exploits(payload) == []

    def test_composing_length_chain_kept(self):
        # a genuine 3-step enabler→pivot→extractor chain is within the cap.
        payload = {"chains": [{
            "id": "CHAIN-07", "title": "x",
            "steps": [
                {"findingId": "A", "role": "enabler"},
                {"findingId": "B", "role": "pivot"},
                {"findingId": "C", "role": "extractor"},
            ],
            "combinedSeverity": "high",
            "rationale": "chain: an enabler unlocks an extractor — escalated one step",
        }]}
        assert len(build_chained_exploits(payload)) == 1


class TestChainScorecardGateSurfaced:
    """#3698: the scorecard gate is realised in the deliverable. A chain set
    that did not clear its own quality bar is a coverage fact a report reader
    must see, not something buried in exploit-chains.json."""

    def test_not_publishable_scorecard_becomes_a_coverage_limitation(self):
        from audit_core.phases.p8_reporting.manual_report_writing import (
            chain_publication_limit,
        )
        payload = {"chains": [], "scorecard": {
            "publishable": False,
            "notPublishableBecause": "40 of 40 transition(s) were never executed",
        }}
        line = chain_publication_limit(payload)
        assert "not published as severity-bearing" in line
        assert "never executed" in line

    def test_publishable_scorecard_adds_no_limitation(self):
        from audit_core.phases.p8_reporting.manual_report_writing import (
            chain_publication_limit,
        )
        assert chain_publication_limit(
            {"scorecard": {"publishable": True}}) == ""
        # No scorecard at all (an old artefact) is silent, not a false alarm.
        assert chain_publication_limit({"chains": []}) == ""
        assert chain_publication_limit(None) == ""


# ── 8C hygiene — relativize paths + redact before shipping (#1967) ─────────


class TestFinalizeReportHygiene:
    def test_relativizes_repo_and_output_paths(self):
        report = {"findings": [{
            "id": "H-01",
            "affectedCode": "/home/alice/audit/targets/x/src/Vault.sol:42",
            "poc": "/home/alice/audit/targets/x/audit-output/p6/Exploit.t.sol",
        }]}
        out = finalize_report_hygiene(
            report,
            repo="/home/alice/audit/targets/x",
            output_dir="/home/alice/audit/targets/x/audit-output",
        )
        f = out["findings"][0]
        assert f["affectedCode"] == "src/Vault.sol:42"          # repo prefix stripped
        assert f["poc"] == "p6/Exploit.t.sol"                   # output prefix stripped

    def test_collapses_foreign_home_dir(self):
        # a machine-local path from another artefact (not under repo/output) still
        # gets its username collapsed so nothing leaks.
        report = {"findings": [{"id": "H-01",
                                "rootCause": "see /home/Ikey/notes/x.md"}]}
        out = finalize_report_hygiene(report, repo="/srv/repo", output_dir="/srv/out")
        assert "/home/Ikey/" not in out["findings"][0]["rootCause"]
        assert "~/notes/x.md" in out["findings"][0]["rootCause"]

    def test_redacts_secret_leaked_into_report(self):
        report = {"meta": {"methodology": "ran with key sk_live_" + "A" * 32}}
        out = finalize_report_hygiene(report, repo="/r", output_dir="/o")
        assert "REDACTED" in out["meta"]["methodology"]

    def test_clean_report_unchanged(self):
        report = {"findings": [{"id": "H-01", "affectedCode": "src/Vault.sol:42"}]}
        assert finalize_report_hygiene(report, repo="/r", output_dir="/o") == report

    def test_empty_payload_is_empty(self):
        assert build_chained_exploits({}) == []
        assert build_chained_exploits({"chains": []}) == []

    def test_malformed_payload_degrades(self):
        assert build_chained_exploits({"chains": "oops"}) == []
        # non-dict entries are dropped, dict entries kept
        assert build_chained_exploits({"chains": [None, {"id": "CHAIN-01"}]}) == [
            {"id": "CHAIN-01"}
        ]


# ── 8C.8 — Token & Signature Compatibility (#1297) ──────────────────────


class TestBuildTokenCompatibility:
    def test_surfaces_populated_fields(self):
        tc = build_token_compatibility(SAMPLE_VALUE_FLOW)
        # all five weird-ERC20 / token-compat sub-analyses carried through verbatim
        assert set(tc) == {
            "tokenCompatibilityMatrix", "approvalExposure", "permit2Usage",
            "signatureSemantics", "returnValueAssumptions",
        }
        assert tc["tokenCompatibilityMatrix"][0]["function"] == "deposit"
        assert tc["approvalExposure"][0]["risk"] == "high"
        assert tc["signatureSemantics"]["ecrecoverSites"][0]["pattern"] == "no s-value bound"

    def test_ignores_unrelated_value_flow_fields(self):
        # only the token-compat dimension is folded in, not the whole value-flow doc
        tc = build_token_compatibility(SAMPLE_VALUE_FLOW)
        assert "accountingModel" not in tc
        assert "feeExtractionPoints" not in tc

    def test_absent_payload_is_empty(self):
        assert build_token_compatibility(None) == {}

    def test_empty_payload_is_empty(self):
        assert build_token_compatibility({}) == {}
        # all-empty analysis (the init template shape) degrades to no section
        assert build_token_compatibility(SAMPLE_VALUE_FLOW_EMPTY) == {}

    def test_malformed_payload_degrades(self):
        assert build_token_compatibility("oops") == {}
        assert build_token_compatibility({"tokenCompatibilityMatrix": "nope"}) == {}
        # signatureSemantics with only empty category lists is dropped
        assert build_token_compatibility(
            {"signatureSemantics": {"ecrecoverSites": []}}
        ) == {}

    def test_partial_payload_keeps_only_nonempty(self):
        tc = build_token_compatibility({
            "approvalExposure": [{"token": "USDC", "risk": "high"}],
            "permit2Usage": [],
        })
        assert set(tc) == {"approvalExposure"}


# ── Orchestrator Tests ───────────────────────────────────────────────────


class TestRunManualReportWriting:
    def test_returns_report(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert isinstance(result, Report)

    def test_meta_populated(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert result.meta.commitHash == "abc123def456"
        assert result.meta.platform == "code4rena"

    def test_executive_summary_populated(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert result.executiveSummary != ""
        assert "finding" in result.executiveSummary.lower()

    def test_system_overview_populated(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert result.systemOverview != ""

    def test_findings_populated(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert len(result.findings) == 3
        ids = [f.id for f in result.findings]
        assert "H-01" in ids
        assert "M-01" in ids
        assert "L-01" in ids

    def test_informationals_populated(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert len(result.informationals) >= 2

    def test_submission_order(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert len(result.submissionOrder) >= 3
        assert result.submissionOrder[0] == "H-01"

    def test_platform_format(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert result.platformFormat == "markdown-c4"

    def test_to_dict(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        d = result.to_dict()
        assert "meta" in d
        assert "executiveSummary" in d
        assert "systemOverview" in d
        assert "findings" in d
        assert "informationals" in d
        assert "submissionOrder" in d
        assert "platformFormat" in d

    def test_json_serializable(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        text = json.dumps(result.to_dict(), indent=2)
        parsed = json.loads(text)
        assert isinstance(parsed["findings"], list)
        assert parsed["findings"][0]["id"] in ("H-01", "M-01", "L-01")

    def test_empty_inputs(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            {}, {}, {"findings": []}, {}, {}, {}, {},
        )
        assert isinstance(result, Report)
        assert result.findings == []
        assert result.informationals == []

    def test_output_dir(self, tmp_path):
        out = tmp_path / "p8"
        out.mkdir()
        result = run_manual_report_writing(
            tmp_path,
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            output_dir=out,
        )
        assert isinstance(result, Report)

    def test_dispute_annotations_applied(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        h01 = [f for f in result.findings if f.id == "H-01"][0]
        assert h01.disputeNotes != ""

    def test_sherlock_platform(self):
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_SHERLOCK, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert result.platformFormat == "markdown-sherlock"

    def test_exploit_chains_surfaced(self):
        # p6.7 chains, when supplied, reach report.json's chainedExploits (#1278)
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            exploit_chains=SAMPLE_EXPLOIT_CHAINS,
        )
        assert len(result.chainedExploits) == 1
        assert result.chainedExploits[0]["id"] == "CHAIN-01"
        d = result.to_dict()
        assert d["chainedExploits"][0]["combinedSeverity"] == "critical"

    def test_exploit_chains_absent_is_noop(self):
        # No exploit-chains payload → empty section, never breaks the report (#1278)
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert result.chainedExploits == []
        assert "chainedExploits" in result.to_dict()

    def test_token_compatibility_surfaced(self):
        # p1 value-flow weird-ERC20 analysis, when supplied, reaches report.json's
        # tokenCompatibility section (#1297)
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            value_flow=SAMPLE_VALUE_FLOW,
        )
        tc = result.tokenCompatibility
        assert tc["tokenCompatibilityMatrix"][0]["function"] == "deposit"
        assert tc["approvalExposure"][0]["risk"] == "high"
        d = result.to_dict()
        assert "tokenCompatibility" in d
        assert d["tokenCompatibility"]["permit2Usage"][0]["kind"] == "signature-transfer"

    def test_token_compatibility_absent_is_noop(self):
        # No value-flow payload → empty section, never breaks the report (#1297)
        result = run_manual_report_writing(
            Path("/tmp/repo"),
            SAMPLE_REPORT_PREP, SAMPLE_REPORT_VALIDATION,
            SAMPLE_TRIAGED_FINDINGS, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_SCOPE_C4, SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
        )
        assert result.tokenCompatibility == {}
        assert "tokenCompatibility" in result.to_dict()


# ── CLI Integration Tests ────────────────────────────────────────────────


class TestCLIReportWrite:
    def test_cli_report_write(self, tmp_path):
        import sys

        from audit_core.cli import main as cli_main

        repo = tmp_path / "repo"
        repo.mkdir()
        out = tmp_path / "audit-output"
        out.mkdir()

        p0 = out / "p0_scoping"
        p0.mkdir(parents=True)
        (p0 / "scope.json").write_text(json.dumps(SAMPLE_SCOPE_C4))

        p1 = out / "p1_fingerprinting"
        p1.mkdir(parents=True)
        (p1 / "fingerprint.json").write_text(json.dumps(SAMPLE_FINGERPRINT))

        p2 = out / "p2_threat_modeling"
        p2.mkdir(parents=True)
        (p2 / "threat-model.json").write_text(json.dumps(SAMPLE_THREAT_MODEL))

        p6 = out / "p6_exploit_development"
        p6.mkdir(parents=True)
        (p6 / "validated-findings.json").write_text(json.dumps(SAMPLE_VALIDATED_FINDINGS))

        p7 = out / "p7_severity_triage"
        p7.mkdir(parents=True)
        (p7 / "triaged-findings.json").write_text(json.dumps(SAMPLE_TRIAGED_FINDINGS))

        p8 = out / "p8_reporting"
        p8.mkdir(parents=True)
        (p8 / "report-prep.json").write_text(json.dumps(SAMPLE_REPORT_PREP))
        (p8 / "report-validation.json").write_text(json.dumps(SAMPLE_REPORT_VALIDATION))

        old_argv = sys.argv
        sys.argv = [
            "audit-core", "report-write",
            str(repo),
            "--output-dir", str(out),
        ]
        try:
            cli_main()
        except SystemExit:
            pass
        finally:
            sys.argv = old_argv

        rw_path = p8 / "report.json"
        assert rw_path.exists()
        data = json.loads(rw_path.read_text())
        assert "meta" in data
        assert "executiveSummary" in data
        assert "findings" in data
        assert len(data["findings"]) == 3

    def test_cli_report_write_folds_exploit_chains(self, tmp_path):
        # End-to-end: a p6.7 exploit-chains.json on disk reaches report.json;
        # its absence is a clean no-op. (#1278)
        import sys

        from audit_core.cli import main as cli_main

        def _run(out: Path) -> dict:
            old_argv = sys.argv
            sys.argv = ["audit-core", "report-write", str(out.parent / "repo"),
                        "--output-dir", str(out)]
            try:
                cli_main()
            except SystemExit:
                pass
            finally:
                sys.argv = old_argv
            return json.loads((out / "p8_reporting" / "report.json").read_text())

        def _scaffold(out: Path) -> Path:
            (out.parent / "repo").mkdir(parents=True, exist_ok=True)
            for rel, payload in (
                ("p0_scoping/scope.json", SAMPLE_SCOPE_C4),
                ("p1_fingerprinting/fingerprint.json", SAMPLE_FINGERPRINT),
                ("p2_threat_modeling/threat-model.json", SAMPLE_THREAT_MODEL),
                ("p6_exploit_development/validated-findings.json", SAMPLE_VALIDATED_FINDINGS),
                ("p7_severity_triage/triaged-findings.json", SAMPLE_TRIAGED_FINDINGS),
                ("p8_reporting/report-prep.json", SAMPLE_REPORT_PREP),
                ("p8_reporting/report-validation.json", SAMPLE_REPORT_VALIDATION),
            ):
                p = out / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps(payload))
            return out

        # With exploit-chains.json present → chain surfaced in report.json
        out_with = _scaffold(tmp_path / "with")
        (out_with / "p6_exploit_development" / "exploit-chains.json").write_text(
            json.dumps(SAMPLE_EXPLOIT_CHAINS)
        )
        data = _run(out_with)
        assert data["chainedExploits"], "present exploit-chains.json must reach report.json"
        assert data["chainedExploits"][0]["id"] == "CHAIN-01"
        assert data["chainedExploits"][0]["combinedSeverity"] == "critical"

        # Without exploit-chains.json → clean no-op (empty section, report intact)
        out_without = _scaffold(tmp_path / "without")
        data2 = _run(out_without)
        assert data2["chainedExploits"] == []
        assert len(data2["findings"]) == 3

    def test_cli_report_write_folds_token_compatibility(self, tmp_path):
        # End-to-end: a p1 value-flow.json on disk surfaces its weird-ERC20 /
        # token-compatibility analysis in report.json; absence is a clean no-op. (#1297)
        import sys

        from audit_core.cli import main as cli_main
        from audit_core.render import render as render_md
        from audit_core.render import render_html

        def _run(out: Path) -> dict:
            old_argv = sys.argv
            sys.argv = ["audit-core", "report-write", str(out.parent / "repo"),
                        "--output-dir", str(out)]
            try:
                cli_main()
            except SystemExit:
                pass
            finally:
                sys.argv = old_argv
            return json.loads((out / "p8_reporting" / "report.json").read_text())

        def _scaffold(out: Path) -> Path:
            (out.parent / "repo").mkdir(parents=True, exist_ok=True)
            for rel, payload in (
                ("p0_scoping/scope.json", SAMPLE_SCOPE_C4),
                ("p1_fingerprinting/fingerprint.json", SAMPLE_FINGERPRINT),
                ("p2_threat_modeling/threat-model.json", SAMPLE_THREAT_MODEL),
                ("p6_exploit_development/validated-findings.json", SAMPLE_VALIDATED_FINDINGS),
                ("p7_severity_triage/triaged-findings.json", SAMPLE_TRIAGED_FINDINGS),
                ("p8_reporting/report-prep.json", SAMPLE_REPORT_PREP),
                ("p8_reporting/report-validation.json", SAMPLE_REPORT_VALIDATION),
            ):
                p = out / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps(payload))
            return out

        # With value-flow.json present → token-compat analysis surfaced + rendered
        out_with = _scaffold(tmp_path / "with")
        (out_with / "p1_fingerprinting" / "value-flow.json").write_text(
            json.dumps(SAMPLE_VALUE_FLOW)
        )
        data = _run(out_with)
        assert data["tokenCompatibility"], "present value-flow.json must reach report.json"
        assert data["tokenCompatibility"]["approvalExposure"][0]["risk"] == "high"
        md = render_md("report.json", data)
        assert "Token & Signature Compatibility" in md
        assert "Weird-ERC20 Compatibility Matrix" in md
        html = render_html("report.json", data)
        assert "Token &amp; Signature Compatibility" in html

        # Without value-flow.json → clean no-op (empty section, report intact)
        out_without = _scaffold(tmp_path / "without")
        data2 = _run(out_without)
        assert data2["tokenCompatibility"] == {}
        assert len(data2["findings"]) == 3
        assert "Token & Signature Compatibility" not in render_md("report.json", data2)


# ── MCP Integration Test ────────────────────────────────────────────────


class TestMCPReportWrite:
    def test_report_write_tool_registered(self):
        from audit_core.mcp_server import mcp

        tool_names = []
        for tool in mcp._tool_manager._tools.values():
            tool_names.append(tool.name)
        assert "report_write" in tool_names


# ── merge_report: idempotent re-run preserves auditor prose (#1195) ────────


class TestMergeReport:
    def test_no_existing_returns_rebuilt(self):
        rebuilt = {"findings": [{"id": "H-01", "title": "t"}]}
        assert merge_report(None, rebuilt) == rebuilt

    def test_preserves_executive_summary_and_finding_prose(self):
        existing = {
            "executiveSummary": "Hand-written summary by the auditor.",
            "findings": [{"id": "H-01", "recommendation": "Use SafeERC20 everywhere."}],
        }
        rebuilt = {
            "executiveSummary": "Auto-generated boilerplate.",
            "findings": [{"id": "H-01", "recommendation": "TODO", "impact": "fresh"}],
        }
        merged = merge_report(existing, rebuilt)
        assert merged["executiveSummary"] == "Hand-written summary by the auditor."
        f = merged["findings"][0]
        assert f["recommendation"] == "Use SafeERC20 everywhere."  # auditor prose wins
        assert f["impact"] == "fresh"                              # rebuild fills blank

    def test_keeps_existing_only_finding_and_adds_new(self):
        existing = {"findings": [{"id": "X-99", "title": "auditor-added"}]}
        rebuilt = {"findings": [{"id": "H-01", "title": "auto"}]}
        ids = {f["id"] for f in merge_report(existing, rebuilt)["findings"]}
        assert ids == {"H-01", "X-99"}

    def test_idempotent_without_upstream_change(self):
        rebuilt = {"executiveSummary": "s", "findings": [{"id": "H-01", "title": "t"}]}
        once = merge_report(None, rebuilt)
        assert merge_report(once, rebuilt) == once

    def test_structured_fields_track_rebuild(self):
        # #1782: a re-run's corrected structured fields (severity/confidence/cwe/
        # swc/status) overwrite the stale on-disk values instead of freezing, while
        # the auditor's prose is still preserved.
        existing = {"findings": [{
            "id": "H-01",
            "severity": "High", "confidence": "high",
            "cwe": "CWE-000", "swc": "SWC-000", "status": "open",
            "recommendation": "Auditor-written fix guidance.",
        }]}
        rebuilt = {"findings": [{
            "id": "H-01",
            "severity": "Medium", "confidence": "medium",
            "cwe": "CWE-841", "swc": "SWC-107", "status": "confirmed",
            "recommendation": "TODO",
        }]}
        f = merge_report(existing, rebuilt)["findings"][0]
        assert f["severity"] == "Medium"
        assert f["confidence"] == "medium"
        assert f["cwe"] == "CWE-841"
        assert f["swc"] == "SWC-107"
        assert f["status"] == "confirmed"
        # prose still wins for the auditor
        assert f["recommendation"] == "Auditor-written fix guidance."

    def test_structured_field_falls_back_when_rebuild_blank(self):
        # #1782: tracking the rebuild must not destroy an existing structured value
        # the rebuild happened to leave blank.
        existing = {"findings": [{"id": "H-01", "cwe": "CWE-841", "status": "confirmed"}]}
        rebuilt = {"findings": [{"id": "H-01", "cwe": "", "status": ""}]}
        f = merge_report(existing, rebuilt)["findings"][0]
        assert f["cwe"] == "CWE-841"
        assert f["status"] == "confirmed"

    def test_prose_field_preserved_over_rebuild(self):
        # #1782 (regression guard): prose fields still keep the auditor's non-blank
        # edit even when the rebuild supplies its own value.
        existing = {"findings": [{
            "id": "H-01",
            "rootCause": "Auditor root-cause prose.",
            "impact": "Auditor impact prose.",
        }]}
        rebuilt = {"findings": [{
            "id": "H-01",
            "rootCause": "Auto-generated stub.",
            "impact": "Auto-generated stub.",
        }]}
        f = merge_report(existing, rebuilt)["findings"][0]
        assert f["rootCause"] == "Auditor root-cause prose."
        assert f["impact"] == "Auditor impact prose."

    def test_hand_set_dispute_status_preserved_with_notes(self):
        # #1195/#1782: polish_findings always rebuilds disputeStatus to the
        # constant default "none" (never an upstream correction), so an auditor's
        # hand-set "disputed" must be preserved alongside its paired disputeNotes
        # prose — otherwise the status/notes pair goes internally contradictory.
        existing = {"findings": [{
            "id": "H-01",
            "disputeStatus": "disputed",
            "disputeNotes": "Client says trusted-admin, out of scope.",
        }]}
        rebuilt = {"findings": [{
            "id": "H-01", "disputeStatus": "none", "disputeNotes": "",
        }]}
        f = merge_report(existing, rebuilt)["findings"][0]
        assert f["disputeStatus"] == "disputed"
        assert f["disputeNotes"] == "Client says trusted-admin, out of scope."

    def test_regrade_does_not_duplicate_finding(self):
        # #1961: a re-graded finding gets a NEW assigned id (H-/M-/L- encode
        # severity), but its upstream findingId is stable. Keying the merge on the
        # stable id must upsert it in place — not leave the old-id copy and append
        # a new one, which multiplied the report's finding set on every re-run.
        existing = {"findings": [
            {"id": "M-01", "findingId": "CAND-001", "severity": "Medium",
             "title": "Floating pragma"},
        ]}
        rebuilt = {"findings": [
            {"id": "I-01", "findingId": "CAND-001", "severity": "Informational",
             "title": "Floating pragma"},
        ]}
        merged = merge_report(existing, rebuilt)["findings"]
        assert len(merged) == 1                       # not duplicated
        assert merged[0]["id"] == "I-01"              # re-graded id wins
        assert merged[0]["severity"] == "Informational"

    def test_repeated_regrade_runs_converge(self):
        # #1961: report_write must be idempotent — repeated runs after a severity
        # correction converge to the same single-finding report, never a growing
        # pile of duplicate ids.
        rebuilt = {"findings": [
            {"id": "I-01", "findingId": "CAND-001", "severity": "Informational",
             "title": "Floating pragma"},
        ]}
        # First run started from a Medium-graded on-disk report.
        report = {"findings": [
            {"id": "M-01", "findingId": "CAND-001", "severity": "Medium",
             "title": "Floating pragma"},
        ]}
        report = merge_report(report, rebuilt)
        assert len(report["findings"]) == 1
        # A third identical run reproduces the file exactly.
        assert merge_report(report, rebuilt) == report


# ── #2194 — a degraded run must not render as a clean pass ──────────────


class TestCoverageLimitationsCarry:
    """8A computes the #1279 degradation warning into
    `ReportMeta.coverageLimitations`; 8C rebuilt the meta block from 7 of its 8
    fields and omitted it, so it never reached report.json and the "Coverage &
    Limitations" section rendered empty in every deliverable. (#2194)"""

    def test_coverage_limitations_survive_8a_to_8c(self):
        note = ("Dynamic analysis did not run (test runners skipped or absent): "
                "the absence of property violations and proven properties is "
                "unverified, not a clean result.")
        prep = {"meta": {"commitHash": "abc", "platform": "code4rena",
                         "coverageLimitations": [note]}}
        meta, _summary, _overview = compose_executive_summary(prep, {}, {}, {}, [])
        assert meta.coverageLimitations == [note]
        assert meta.commitHash == "abc"

    def test_meta_is_rebuilt_wholesale_so_no_field_can_be_dropped(self):
        import dataclasses

        from audit_core.models import ReportMeta as _RM
        raw = {}
        for f in dataclasses.fields(_RM):
            raw[f.name] = ["x"] if f.type.startswith("list") else "x"
        meta, _s, _o = compose_executive_summary({"meta": raw}, {}, {}, {}, [])
        for f in dataclasses.fields(_RM):
            assert getattr(meta, f.name) == raw[f.name], f"8C dropped meta.{f.name}"

    def test_unknown_meta_keys_degrade_instead_of_raising(self):
        meta, _s, _o = compose_executive_summary(
            {"meta": {"commitHash": "abc", "somethingNew": 1}}, {}, {}, {}, [],
        )
        assert meta.commitHash == "abc"

    def test_report_provenance_is_populated_from_upstream(self):
        """The other dead half of `_coverage_limitation_lines`: Report.provenance
        existed and was never set, so neither source produced a line. (#2194)"""
        prep = {"meta": {}, "provenance": {
            "degraded": True, "toolsSkipped": ["echidna"], "completeness": 0.5,
            "toolsRun": [{"name": "slither", "version": "0.10", "ok": True}],
        }}
        result = run_manual_report_writing(
            Path("."), prep, {}, {"findings": []}, {}, {}, {}, {},
        )
        assert result.provenance.degraded is True
        assert "echidna" in result.provenance.toolsSkipped
        assert result.provenance.completeness == 0.5

    def test_report_provenance_defaults_clean_without_upstream(self):
        result = run_manual_report_writing(
            Path("."), {"meta": {}}, {}, {"findings": []}, {}, {}, {}, {},
        )
        assert result.provenance.degraded is False
        assert result.provenance.completeness == 1.0


# ── #2197 — cross-tier merge provenance reaches report.json ─────────────


def test_merged_from_is_carried_into_report_findings():
    """#1305's dedup half shipped; the "one finding backed by the union of the
    evidence" half was dropped at 8C, so report.json could not show that a
    finding was independently corroborated. (#2197)"""
    prep = {"preFilled": [{
        "assignedId": "H-01", "title": "Reentrancy in withdraw",
        "severity": "High", "mergedFrom": ["S-1", "M-1"],
    }]}
    findings = polish_findings(prep, {})
    assert findings[0].mergedFrom == ["S-1", "M-1"]


def test_single_source_finding_has_empty_merged_from():
    prep = {"preFilled": [{"assignedId": "H-01", "title": "x", "severity": "High"}]}
    assert polish_findings(prep, {})[0].mergedFrom == []


# ── #2195 / #2204 — platform resolution and compliance ──────────────────


def test_apply_platform_format_survives_non_dict_engagement():
    """#1781 added the `_engagement()` guard in 8A only; 8C kept the raw
    `(scope.get("engagement") or {}).get(...)` and crashed on the same scope
    *after* 8A had already succeeded with it. (#2195)"""
    findings, fmt = apply_platform_format(
        [ReportFinding(id="H-01", severity="high")],
        {"engagement": "code4rena", "target": {}},
    )
    assert fmt == "markdown-generic"
    assert findings[0].id == "H-01"


def test_codehawks_and_hats_get_platform_notes():
    """#1209 gave CodeHawks/Hats 8A templates and 8C formats, but
    apply_platform_format special-cased only c4/cantina/sherlock/immunefi, so
    their findings carried no platform guidance. (#2204)"""
    for platform, tag in (("codehawks", "CodeHawks"), ("hats", "Hats")):
        scope = {"engagement": {"platform": platform}}
        _, fmt = apply_platform_format(
            [ReportFinding(id="H-01", severity="high")], scope)
        assert fmt == f"markdown-{platform}"
        out = apply_platform_compliance(
            {"findings": [{"id": "H-01", "severity": "high"}]}, scope)
        assert any(tag in n for n in out["findings"][0]["complianceNotes"])


class TestRenderedFindingsCountUp:
    """#3456 — 8A numbers ids by (severity, confidence, title) while
    `polish_findings` iterated the p7 arrival order, so a client report read
    C-02, C-01, C-03, C-04."""

    PREP = {"preFilled": [
        {"assignedId": "C-02", "severity": "critical", "title": "b"},
        {"assignedId": "C-01", "severity": "critical", "title": "a"},
        {"assignedId": "H-03", "severity": "high", "title": "c"},
        {"assignedId": "H-01", "severity": "high", "title": "d"},
        {"assignedId": "M-02", "severity": "medium", "title": "e"},
        {"assignedId": "M-01", "severity": "medium", "title": "f"},
    ]}

    def test_ids_ascend_within_each_tier(self):
        got = [f.id for f in polish_findings(self.PREP, {})]
        assert got == ["C-01", "C-02", "H-01", "H-03", "M-01", "M-02"]

    def test_tiers_stay_in_ladder_order(self):
        got = [f.severity.lower() for f in polish_findings(self.PREP, {})]
        assert got == ["critical", "critical", "high", "high", "medium", "medium"]

    def test_a_two_digit_id_sorts_numerically(self):
        prep = {"preFilled": [
            {"assignedId": "M-10", "severity": "medium", "title": "a"},
            {"assignedId": "M-09", "severity": "medium", "title": "b"},
            {"assignedId": "M-2", "severity": "medium", "title": "c"},
        ]}
        assert [f.id for f in polish_findings(prep, {})] == ["M-2", "M-09", "M-10"]


# ── #3672 — a RETAINED duplicate needs a p8 reader ─────────────────────────


class TestRetainedDuplicateClusters:
    """`duplicateOf` was written by p7 since #3534 and read by nothing in p8,
    so "this is a real finding AND it is the same bug as F-012, keep both in
    the table" was unexpressible: the only handshake-reachable route was the
    `duplicate` verdict, which blanks the severity and drops the evidence."""

    def _prep(self) -> dict:
        return {"preFilled": [
            {"assignedId": "H-01", "title": "primary", "sourceId": "F-1",
             "severity": "High"},
            {"assignedId": "H-02", "title": "same bug, second path",
             "sourceId": "F-2", "severity": "High", "duplicateOf": "F-1"},
        ]}

    def test_both_rows_survive_and_the_link_is_recorded(self):
        out = {f.id: f for f in polish_findings(self._prep(), {})}
        assert set(out) == {"H-01", "H-02"}
        assert out["H-02"].duplicateOf == "H-01", \
            "resolved to the report id: F-1 is not a row in this document"
        assert out["H-01"].duplicateOf == ""

    def test_a_primary_outside_the_report_is_kept_verbatim(self):
        prep = {"preFilled": [
            {"assignedId": "H-02", "title": "t", "sourceId": "F-2",
             "duplicateOf": "F-1"},
        ]}
        assert polish_findings(prep, {})[0].duplicateOf == "F-1"

    def test_the_link_reaches_the_reader(self):
        from audit_core.render import render, render_html

        report = {"meta": {}, "findings": [
            f.__dict__ for f in polish_findings(self._prep(), {})]}
        assert "**Duplicate of:** H-01" in render("report.json", report)
        assert "Duplicate of:" in render_html("report.json", report)

    def test_the_handshake_can_set_it_without_closing_the_record(self):
        from audit_core.phases.p7_severity_triage.severity_proposals import (
            apply_severity_decisions,
            schema_hint,
        )

        assert "duplicateOf" in schema_hint("code4rena")
        triaged = {"findings": [
            {"findingId": "F-2", "recordKind": "finding", "severity": "high"}]}
        apply_severity_decisions(
            triaged, {"F-2": {"duplicateOf": "F-1",
                              "justification": "same root cause as F-1"}})
        row = triaged["findings"][0]
        assert row["duplicateOf"] == "F-1"
        assert row["recordKind"] == "finding", "retained, not closed"
        assert row["severity"] == "high", "the grade survives"


# ── #3673 — a re-run must not undo a deletion or an edit ───────────────────


class TestInformationalsSurviveARerun:
    """`merge_report` unioned the rebuild into the auditor's list. #3615 was
    right that "existing wins" is wrong; "union" is not its complement — it
    makes deletion and edit unrepresentable. On a phase that had to run twice
    (the 8B/8C cycle) the operator re-applied the prune by hand every time."""

    def test_a_deleted_entry_does_not_come_back(self):
        rebuilt = {"informationals": ["A", "B"]}
        first = merge_report(None, rebuilt)
        assert first["informationals"] == ["A", "B"]
        # The auditor prunes B, then 8C runs again with the same p6 input.
        pruned = dict(first, informationals=["A"])
        second = merge_report(pruned, rebuilt)
        assert second["informationals"] == ["A"]

    def test_deleting_every_entry_is_also_a_decision(self):
        rebuilt = {"informationals": ["A", "B"]}
        first = merge_report(None, rebuilt)
        emptied = dict(first, informationals=[])
        assert merge_report(emptied, rebuilt)["informationals"] == []

    def test_an_edited_entry_does_not_reappear_beside_its_edit(self):
        # `_entry_key` falls back to the text for a bare string, so an edit
        # looked like an insertion and both survived — the client report showed
        # the pre-edit text next to the edited version.
        rebuilt = {"informationals": ["ibRatio floors to zero"]}
        first = merge_report(None, rebuilt)
        edited = dict(first, informationals=["ibRatio floors to zero (QA)"])
        assert merge_report(edited, rebuilt)["informationals"] == [
            "ibRatio floors to zero (QA)"]

    def test_a_genuinely_new_p6_discard_is_still_added(self):
        # Not a mute button: the two populations #3615 identified are still
        # both in the section.
        rebuilt = {"informationals": ["A"]}
        first = merge_report(None, rebuilt)
        held_back = dict(first, informationals=["A", "auditor's own note"])
        second = merge_report(held_back, {"informationals": ["A", "C"]})
        assert second["informationals"] == ["A", "auditor's own note", "C"]

    def test_a_report_written_before_the_ledger_still_merges(self):
        legacy = {"informationals": ["A"]}
        merged = merge_report(legacy, {"informationals": ["A", "B"]})
        assert merged["informationals"] == ["A", "B"]
