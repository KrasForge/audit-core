"""Tests for the self-contained HTML report renderer."""

from __future__ import annotations

import re

from audit_core.render import render_html

REPORT = {
    "meta": {
        "auditor": "audit-core",
        "platform": "code4rena",
        "date": "2026-07-08",
        "commitHash": "abc1234",
        "scope": "Vault protocol",
    },
    "executiveSummary": "Two criticals & <script>alert(1)</script> found.",
    "systemOverview": "An ERC4626 vault.",
    "findings": [
        {
            "id": "C-01",
            "title": "Share inflation on first deposit",
            "severity": "Critical",
            "confidence": "high",
            "rootCause": "no virtual shares",
            "impact": "attacker steals deposits",
            "poc": "function testInflate() public { ... }",
            "recommendation": "seed the vault",
        },
        {
            "id": "M-01",
            "title": "Rounding favors user",
            "severity": "medium",
            "affectedCode": "Vault.sol:120",
        },
    ],
    "informationals": ["Consider NatSpec", "Pin the pragma"],
}


class TestRenderHtml:
    def test_returns_document(self):
        html = render_html("report.json", REPORT)
        assert html.startswith("<!doctype html>")
        assert "</html>" in html
        assert "<title>Vault protocol</title>" in html

    def test_self_contained(self):
        html = render_html("report.json", REPORT)
        # No external resource references — inline CSS only.
        assert "<style>" in html
        assert not re.search(r'src\s*=\s*["\']https?:', html)
        assert not re.search(r'href\s*=\s*["\']https?:', html)
        assert "<link" not in html
        assert "<script" not in html.replace("&lt;script&gt;", "")  # only escaped

    def test_contains_each_finding_id_and_severity(self):
        html = render_html("report.json", REPORT)
        for f in REPORT["findings"]:
            assert f["id"] in html
            assert f["severity"] in html  # severity badge text preserved

    def test_severity_distribution(self):
        html = render_html("report.json", REPORT)
        assert "1 critical" in html
        assert "1 medium" in html

    def test_escapes_user_content(self):
        html = render_html("report.json", REPORT)
        # The injected <script> must be escaped, not live markup.
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;" in html

    def test_unknown_artifact_returns_empty(self):
        assert render_html("fingerprint.json", {}) == ""

    def test_empty_report(self):
        html = render_html("report.json", {})
        assert html.startswith("<!doctype html>")
        assert "Audit Report" in html  # default title/heading


REPORT_ORDERED = {
    "meta": {"scope": "Vault protocol", "platform": "code4rena"},
    "executiveSummary": "Summary prose.",
    "systemOverview": "Overview prose.",
    "submissionOrder": ["M-01", "C-01"],
    "findings": [
        {
            "id": "C-01", "title": "Crit", "severity": "critical",
            "impact": "steals funds", "recommendation": "fix it",
            "affectedCode": "Vault.sol:10", "poc": "PROOF_OF_CONCEPT_CODE",
        },
        {
            "id": "M-01", "title": "Med", "severity": "medium",
            "impact": "minor", "recommendation": "note it",
            "poc": "MED_POC_CODE",
        },
    ],
    "traceability": [{"findingId": "C-01", "title": "Crit", "sourcePhase": "p4"}],
    "informationals": ["info one"],
}


class TestReportViews:
    def test_full_is_default_and_includes_poc_and_traceability(self):
        html = render_html("report.json", REPORT_ORDERED)
        assert "PROOF_OF_CONCEPT_CODE" in html
        assert "Traceability" in html
        # No view tag on the default full deliverable.
        assert "class='viewtag'" not in html

    def test_exec_view_condenses_and_drops_poc(self):
        html = render_html("report.json", REPORT_ORDERED, view="exec")
        assert "Executive Summary" in html
        # Condensed: no PoC, no affected-code, no traceability table.
        assert "PROOF_OF_CONCEPT_CODE" not in html
        assert "Affected Code" not in html
        assert "Traceability" not in html
        assert "Executive Summary</span>" in html  # view tag rendered
        # Findings still summarised by severity + impact.
        assert "C-01" in html and "steals funds" in html

    def test_submission_view_orders_findings_and_omits_prose(self):
        html = render_html("report.json", REPORT_ORDERED, view="submission")
        # submissionOrder places M-01 before C-01.
        assert html.index("M-01") < html.index("C-01")
        # Front-matter prose is dropped for the submission body.
        assert "Overview prose." not in html
        assert "Summary prose." not in html
        # But full technical detail (PoC) is retained.
        assert "PROOF_OF_CONCEPT_CODE" in html

    def test_unknown_view_falls_back_to_full(self):
        html = render_html("report.json", REPORT_ORDERED, view="bogus")
        assert "PROOF_OF_CONCEPT_CODE" in html
        assert "class='viewtag'" not in html


class TestThemeing:
    THEME = {
        "clientName": "Acme DAO",
        "auditorName": "KrasForge",
        "primaryColor": "#ff0066",
        "logo": "data:image/png;base64,AAAA",
    }

    def test_branding_header_and_accent(self):
        html = render_html("report.json", REPORT, theme=self.THEME)
        assert "Acme DAO" in html
        assert "KrasForge" in html
        assert "--accent: #ff0066;" in html
        assert "data:image/png;base64,AAAA" in html

    def test_external_logo_is_dropped_for_self_containment(self):
        theme = dict(self.THEME, logo="https://evil.example/logo.png")
        html = render_html("report.json", REPORT, theme=theme)
        assert "evil.example" not in html
        assert not re.search(r'src\s*=\s*["\']https?:', html)

    def test_print_stylesheet_present(self):
        html = render_html("report.json", REPORT)
        assert "@media print" in html

    def test_no_theme_omits_branding_header(self):
        html = render_html("report.json", REPORT, theme={})
        assert "class='brand'" not in html
        assert not re.search(r'src\s*=\s*["\']https?:', html)


# ── #2199 / #2197 — the HTML path had the same render gaps ──────────────


_REPORT_HTML = {
    "meta": {"scope": "Vault"},
    "findings": [{
        "id": "H-01", "title": "Reentrancy", "severity": "High",
        "description": "The withdraw path re-enters before state is written.",
        "cwe": "CWE-284", "swc": "SWC-107", "mergedFrom": ["S-1", "M-1"],
        "disclosure": {"track": "coordinated", "embargoDays": 30,
                       "publicOn": "2026-02-01"},
    }],
}


def test_html_renders_description_tags_merged_from_and_disclosure():
    html = render_html("report.json", _REPORT_HTML)
    assert "re-enters before state is written" in html
    assert "CWE-284" in html
    assert "SWC-107" in html
    assert "Corroborated by:" in html
    assert "S-1, M-1" in html
    assert "coordinated" in html


def test_html_exec_view_keeps_tags_but_drops_the_narrative():
    html = render_html("report.json", _REPORT_HTML, view="exec")
    assert "CWE-284" in html
    assert "re-enters before state is written" not in html


def test_html_finding_without_new_fields_still_renders():
    html = render_html("report.json", {"findings": [
        {"id": "L-01", "title": "x", "severity": "Low"},
    ]})
    assert "L-01" in html
    assert "Corroborated by:" not in html
