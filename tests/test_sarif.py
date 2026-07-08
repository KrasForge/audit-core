"""Tests for SARIF 2.1.0 export."""

from __future__ import annotations

import json

from audit_core.sarif import (
    SARIF_VERSION,
    build_sarif,
    findings_to_sarif,
    write_sarif,
)

STATIC_ANALYSIS = {
    "runs": [
        {
            "tool": "oracle-scan",
            "findings": [
                {
                    "detector": "stale-oracle",
                    "severity": "high",
                    "file": "src/Oracle.sol",
                    "line": 42,
                    "description": "latestRoundData consumed without staleness check",
                },
                {
                    "detector": "spot-price",
                    "severity": "medium",
                    "file": "src/Pool.sol",
                    "line": 0,
                    "description": "price derived from live reserves",
                },
            ],
        },
        {
            "tool": "gas-scan",
            "findings": [
                {
                    "detector": "gas-griefing",
                    "severity": "low",
                    "file": "src/Loop.sol",
                    "line": 10,
                    "description": "unbounded loop",
                },
            ],
        },
    ]
}


class TestFindingsToSarif:
    def test_header(self):
        doc = findings_to_sarif(STATIC_ANALYSIS)
        assert doc["version"] == SARIF_VERSION
        assert doc["$schema"].endswith("sarif-2.1.0.json")
        assert doc["runs"][0]["tool"]["driver"]["name"] == "audit-core"

    def test_result_count(self):
        doc = findings_to_sarif(STATIC_ANALYSIS)
        assert len(doc["runs"][0]["results"]) == 3

    def test_level_mapping(self):
        results = findings_to_sarif(STATIC_ANALYSIS)["runs"][0]["results"]
        by_rule = {r["ruleId"]: r for r in results}
        assert by_rule["stale-oracle"]["level"] == "error"    # high
        assert by_rule["spot-price"]["level"] == "warning"    # medium
        assert by_rule["gas-griefing"]["level"] == "note"     # low

    def test_location_with_line(self):
        results = findings_to_sarif(STATIC_ANALYSIS)["runs"][0]["results"]
        stale = next(r for r in results if r["ruleId"] == "stale-oracle")
        loc = stale["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "src/Oracle.sol"
        assert loc["region"]["startLine"] == 42

    def test_location_without_line(self):
        results = findings_to_sarif(STATIC_ANALYSIS)["runs"][0]["results"]
        spot = next(r for r in results if r["ruleId"] == "spot-price")
        loc = spot["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "src/Pool.sol"
        assert "region" not in loc  # line 0 → no region

    def test_rules_deduped(self):
        doc = findings_to_sarif(STATIC_ANALYSIS)
        rule_ids = [r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]]
        assert rule_ids == ["stale-oracle", "spot-price", "gas-griefing"]
        assert len(rule_ids) == len(set(rule_ids))

    def test_security_severity_property(self):
        doc = findings_to_sarif(STATIC_ANALYSIS)
        rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
        assert rules["stale-oracle"]["properties"]["security-severity"] == "8.0"

    def test_rule_index_matches(self):
        doc = findings_to_sarif(STATIC_ANALYSIS)
        rules = doc["runs"][0]["tool"]["driver"]["rules"]
        for res in doc["runs"][0]["results"]:
            assert rules[res["ruleIndex"]]["id"] == res["ruleId"]

    def test_empty(self):
        doc = findings_to_sarif({})
        assert doc["runs"][0]["results"] == []
        assert doc["runs"][0]["tool"]["driver"]["rules"] == []


class TestTriagedFallback:
    def test_used_when_no_static_findings(self):
        triaged = {"findings": [
            {"id": "F-1", "title": "Reentrancy in withdraw",
             "severity": "critical", "impactCategory": "fund-loss"},
        ]}
        doc = findings_to_sarif({"runs": []}, triaged)
        results = doc["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["ruleId"] == "fund-loss"
        assert results[0]["level"] == "error"
        assert results[0]["message"]["text"] == "Reentrancy in withdraw"
        assert "locations" not in results[0]  # no file/line on triaged findings

    def test_ignored_when_static_findings_present(self):
        triaged = {"findings": [{"id": "F-1", "title": "x", "severity": "high"}]}
        doc = findings_to_sarif(STATIC_ANALYSIS, triaged)
        # only the 3 static-analysis results, triaged not double-counted
        assert len(doc["runs"][0]["results"]) == 3


class TestWriteBuild:
    def test_write_and_build(self, tmp_path):
        sa_dir = tmp_path / "p3_automated_triage"
        sa_dir.mkdir(parents=True)
        (sa_dir / "static-analysis.json").write_text(json.dumps(STATIC_ANALYSIS))

        path = write_sarif(tmp_path)
        assert path == tmp_path / "findings.sarif"
        assert path.exists()
        doc = json.loads(path.read_text())
        assert len(doc["runs"][0]["results"]) == 3

        built = build_sarif(tmp_path)
        assert built == doc

    def test_missing_artifacts(self, tmp_path):
        doc = build_sarif(tmp_path)
        assert doc["runs"][0]["results"] == []
