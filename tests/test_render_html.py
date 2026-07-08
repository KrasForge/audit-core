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
