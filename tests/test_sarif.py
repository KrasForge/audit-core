"""Tests for SARIF 2.1.0 export."""

from __future__ import annotations

import json
import sys

from audit_core.sarif import (
    SARIF_VERSION,
    apply_baseline,
    build_sarif,
    findings_to_sarif,
    result_fingerprint,
    sarif_baseline_diff,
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


def _mixed_severity_analysis(first: str, second: str) -> dict:
    # One detector ("X") emits two findings at different severities, in the
    # given order, so the rule-level security-severity must reflect the higher.
    return {"runs": [{"tool": "x-scan", "findings": [
        {"detector": "X", "severity": first, "file": "src/A.sol", "line": 1,
         "description": "first"},
        {"detector": "X", "severity": second, "file": "src/B.sol", "line": 2,
         "description": "second"},
    ]}]}


class TestSecuritySeverityMax:
    """Regression for #1719: a rule's security-severity is the max seen, not the
    first sighting — else GitHub ranks a later critical at an earlier low score."""

    def _sec(self, doc: dict) -> str:
        rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
        return rules["X"]["properties"]["security-severity"]

    def test_low_then_critical_ranks_critical(self):
        assert self._sec(findings_to_sarif(_mixed_severity_analysis(
            "low", "critical"))) == "9.5"

    def test_critical_then_low_stays_critical(self):
        assert self._sec(findings_to_sarif(_mixed_severity_analysis(
            "critical", "low"))) == "9.5"

    def test_unranked_first_then_ranked_gains_property(self):
        # "informational" has no numeric mapping; the property must still appear
        # once a ranked severity is seen under the same rule.
        assert self._sec(findings_to_sarif(_mixed_severity_analysis(
            "informational", "high"))) == "8.0"

    def test_result_levels_still_per_finding(self):
        # The per-result level stays faithful to each finding's own severity;
        # only the rule-level ranking property is aggregated.
        results = findings_to_sarif(
            _mixed_severity_analysis("low", "critical"))["runs"][0]["results"]
        assert {r["level"] for r in results} == {"note", "error"}


class TestTriagedMerge:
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
        # No p4 artefact passed → nothing to join a location from.
        assert "locations" not in results[0]

    def test_merged_with_static_findings(self):
        # Rewritten from test_ignored_when_static_findings_present, which
        # asserted the old fallback gating: triaged findings were dropped
        # outright whenever static analysis produced any result. (#2366)
        triaged = {"findings": [{"id": "F-1", "title": "x", "severity": "high"}]}
        doc = findings_to_sarif(STATIC_ANALYSIS, triaged)
        results = doc["runs"][0]["results"]
        assert len(results) == 4  # 3 static + the triaged finding
        assert "x" in [r["message"]["text"] for r in results]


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


# A second static-analysis fixture that adds one new finding on top of the
# three in STATIC_ANALYSIS (the extra "reentrancy" detector in Vault.sol).
STATIC_ANALYSIS_PLUS = {
    "runs": [
        STATIC_ANALYSIS["runs"][0],
        STATIC_ANALYSIS["runs"][1],
        {
            "tool": "reentrancy-scan",
            "findings": [
                {
                    "detector": "reentrancy",
                    "severity": "critical",
                    "file": "src/Vault.sol",
                    "line": 88,
                    "description": "external call before state update",
                },
            ],
        },
    ]
}


class TestBaselineDiff:
    def test_fingerprint_stable_and_identity_bearing(self):
        # Same identity → same fingerprint even across independently built docs.
        a = findings_to_sarif(STATIC_ANALYSIS)["runs"][0]["results"][0]
        b = findings_to_sarif(STATIC_ANALYSIS)["runs"][0]["results"][0]
        assert result_fingerprint(a) == result_fingerprint(b)
        # Different rule/location → different fingerprint.
        others = findings_to_sarif(STATIC_ANALYSIS)["runs"][0]["results"][1]
        assert result_fingerprint(a) != result_fingerprint(others)

    def test_current_equals_baseline_all_unchanged(self):
        doc = findings_to_sarif(STATIC_ANALYSIS)
        diff = sarif_baseline_diff(doc, doc)
        assert diff.new == []
        assert diff.fixed == []
        assert len(diff.unchanged) == 3

    def test_extra_result_is_new(self):
        baseline = findings_to_sarif(STATIC_ANALYSIS)
        current = findings_to_sarif(STATIC_ANALYSIS_PLUS)
        diff = sarif_baseline_diff(current, baseline)
        assert len(diff.new) == 1
        assert diff.new[0]["ruleId"] == "reentrancy"
        assert diff.fixed == []
        assert len(diff.unchanged) == 3

    def test_missing_result_is_fixed(self):
        # Baseline has the extra finding; current does not → classified fixed.
        baseline = findings_to_sarif(STATIC_ANALYSIS_PLUS)
        current = findings_to_sarif(STATIC_ANALYSIS)
        diff = sarif_baseline_diff(current, baseline)
        assert diff.new == []
        assert len(diff.fixed) == 1
        assert diff.fixed[0]["ruleId"] == "reentrancy"
        assert len(diff.unchanged) == 3

    def test_empty_baseline_all_new(self):
        current = findings_to_sarif(STATIC_ANALYSIS)
        diff = sarif_baseline_diff(current, {})
        assert len(diff.new) == 3
        assert diff.unchanged == []

    def test_apply_baseline_filters_to_new_and_annotates(self):
        baseline = findings_to_sarif(STATIC_ANALYSIS)
        current = findings_to_sarif(STATIC_ANALYSIS_PLUS)
        filtered = apply_baseline(current, baseline)
        results = filtered["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["ruleId"] == "reentrancy"
        assert results[0]["baselineState"] == "new"
        # Rules array is preserved so ruleIndex references stay valid.
        rules = filtered["runs"][0]["tool"]["driver"]["rules"]
        assert rules[results[0]["ruleIndex"]]["id"] == "reentrancy"

    def test_apply_baseline_none_is_identity(self):
        current = findings_to_sarif(STATIC_ANALYSIS)
        assert apply_baseline(current, None) == current


class TestSarifCliBaseline:
    def _write_sa(self, out_dir, fixture):
        sa_dir = out_dir / "p3_automated_triage"
        sa_dir.mkdir(parents=True, exist_ok=True)
        (sa_dir / "static-analysis.json").write_text(json.dumps(fixture))

    def test_cli_baseline_end_to_end(self, tmp_path, monkeypatch, capsys):
        from audit_core.cli import main

        # 1) First audit: emit a baseline SARIF from the smaller fixture.
        base_out = tmp_path / "base"
        base_out.mkdir()
        self._write_sa(base_out, STATIC_ANALYSIS)
        monkeypatch.setattr(sys, "argv", ["audit-core", "sarif", str(base_out)])
        main()
        baseline_path = base_out / "findings.sarif"
        assert baseline_path.exists()

        # 2) Re-audit: bigger fixture, filtered against the baseline.
        re_out = tmp_path / "reaudit"
        re_out.mkdir()
        self._write_sa(re_out, STATIC_ANALYSIS_PLUS)
        monkeypatch.setattr(sys, "argv", [
            "audit-core", "sarif", str(re_out),
            "--baseline", str(baseline_path)])
        main()

        doc = json.loads((re_out / "findings.sarif").read_text())
        results = doc["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["ruleId"] == "reentrancy"
        assert results[0]["baselineState"] == "new"

        err = capsys.readouterr().err
        assert "1 new" in err and "0 fixed" in err and "3 unchanged" in err

    def test_cli_no_baseline_is_full_document(self, tmp_path, monkeypatch):
        from audit_core.cli import main

        out = tmp_path / "full"
        out.mkdir()
        self._write_sa(out, STATIC_ANALYSIS_PLUS)
        monkeypatch.setattr(sys, "argv", ["audit-core", "sarif", str(out)])
        main()
        doc = json.loads((out / "findings.sarif").read_text())
        assert len(doc["runs"][0]["results"]) == 4
        # Default path adds no baselineState annotation.
        assert all("baselineState" not in r for r in doc["runs"][0]["results"])


# A finding whose description quotes secret-shaped source: a 64-hex private key
# and an RPC URL carrying an embedded API key. SARIF is uploaded to GitHub code
# scanning, so neither may survive into the emitted document.
_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
_RPC_KEY = "abcdef0123456789abcdef0123456789"
SECRETS_ANALYSIS = {
    "runs": [
        {
            "tool": "code-hygiene-scan",
            "findings": [
                {
                    "detector": "hardcoded-key",
                    "severity": "critical",
                    "file": "src/Signer.sol",
                    "line": 7,
                    "description": f"signer key {_PRIVATE_KEY} committed to source",
                },
                {
                    "detector": "leaked-rpc",
                    "severity": "high",
                    "file": "script/Fork.s.sol",
                    "line": 3,
                    "description": f"fork RPC https://mainnet.infura.io/v3/{_RPC_KEY}",
                },
            ],
        }
    ]
}


class TestRedaction:
    """SARIF must be scrubbed before it leaves the module (outward-facing)."""

    def test_secret_masked_in_message(self):
        doc = findings_to_sarif(SECRETS_ANALYSIS)
        by_rule = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
        key_msg = by_rule["hardcoded-key"]["message"]["text"]
        assert "[REDACTED]" in key_msg
        assert _PRIVATE_KEY not in key_msg
        rpc_msg = by_rule["leaked-rpc"]["message"]["text"]
        assert "[REDACTED]" in rpc_msg
        assert _RPC_KEY not in rpc_msg

    def test_no_secret_anywhere_in_serialized_doc(self):
        blob = json.dumps(findings_to_sarif(SECRETS_ANALYSIS))
        assert _PRIVATE_KEY not in blob
        assert _RPC_KEY not in blob

    def test_written_file_is_redacted(self, tmp_path):
        sa_dir = tmp_path / "p3_automated_triage"
        sa_dir.mkdir(parents=True)
        (sa_dir / "static-analysis.json").write_text(json.dumps(SECRETS_ANALYSIS))
        path = write_sarif(tmp_path)
        blob = path.read_text()
        assert _PRIVATE_KEY not in blob
        assert _RPC_KEY not in blob
        assert "[REDACTED]" in blob

    def test_triaged_fallback_is_redacted(self):
        triaged = {"findings": [
            {"id": "F-1", "severity": "critical",
             "title": f"deployer key {_PRIVATE_KEY} reused across chains"},
        ]}
        doc = findings_to_sarif({"runs": []}, triaged)
        msg = doc["runs"][0]["results"][0]["message"]["text"]
        assert "[REDACTED]" in msg and _PRIVATE_KEY not in msg

    def test_ordinary_content_not_over_masked(self):
        # Regression guard: conservative redaction must leave normal audit prose
        # (and file paths, detector names) untouched.
        doc = findings_to_sarif(STATIC_ANALYSIS)
        blob = json.dumps(doc)
        assert "[REDACTED]" not in blob
        by_rule = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
        assert by_rule["gas-griefing"]["message"]["text"] == "unbounded loop"
        loc = by_rule["stale-oracle"]["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "src/Oracle.sol"


# ── #2201 — the 8A.6 CWE/SWC tags must reach a consumer ─────────────────


class TestCweSwcTags:
    """`cwe_swc.py` named the SARIF exporter as its consumer, but the exporter
    sourced findings from static-analysis.json / triaged-findings.json and never
    read report.json — so the tags were produced and consumed by nothing.
    `grep -n 'cwe\\|swc' src/audit_core/sarif.py` used to return nothing. (#2201)"""

    _STATIC = {"runs": [{"findings": [
        {"detector": "reentrancy", "severity": "high", "description": "d",
         "file": "src/Vault.sol", "line": 42, "findingId": "CAND-001"},
    ]}]}
    _REPORT = {"findings": [
        {"id": "H-01", "findingId": "CAND-001", "sourceId": "F-001",
         "cwe": "CWE-284", "swc": "SWC-107"},
    ]}

    def test_tags_are_joined_onto_matching_results(self):
        doc = findings_to_sarif(self._STATIC, None, self._REPORT)
        result = doc["runs"][0]["results"][0]
        assert result["properties"]["tags"] == ["CWE-284", "SWC-107"]

    def test_cwe_taxonomy_is_emitted(self):
        doc = findings_to_sarif(self._STATIC, None, self._REPORT)
        run = doc["runs"][0]
        assert run["taxonomies"][0]["name"] == "CWE"
        assert [t["id"] for t in run["taxonomies"][0]["taxa"]] == ["CWE-284"]
        assert run["results"][0]["taxa"][0]["id"] == "CWE-284"

    def test_join_falls_back_to_the_source_id(self):
        static = {"runs": [{"findings": [
            {"detector": "reentrancy", "severity": "high", "sourceId": "F-001"},
        ]}]}
        doc = findings_to_sarif(static, None, self._REPORT)
        assert "CWE-284" in doc["runs"][0]["results"][0]["properties"]["tags"]

    def test_triaged_fallback_results_are_tagged_too(self):
        triaged = {"findings": [{"id": "H-01", "severity": "high", "title": "t"}]}
        doc = findings_to_sarif(None, triaged, self._REPORT)
        assert "CWE-284" in doc["runs"][0]["results"][0]["properties"]["tags"]

    def test_absent_report_changes_nothing(self):
        # Graceful degradation: a run that never reached p8 still exports.
        doc = findings_to_sarif(self._STATIC, None, None)
        result = doc["runs"][0]["results"][0]
        assert "properties" not in result or "tags" not in result.get("properties", {})
        assert "taxonomies" not in doc["runs"][0]

    def test_untagged_finding_gets_no_empty_tag_list(self):
        report = {"findings": [{"id": "H-01", "findingId": "CAND-001",
                                "cwe": "", "swc": ""}]}
        doc = findings_to_sarif(self._STATIC, None, report)
        result = doc["runs"][0]["results"][0]
        assert "tags" not in result.get("properties", {})

    def test_build_sarif_reads_report_json(self, tmp_path):
        import json as _json
        (tmp_path / "p3_automated_triage").mkdir(parents=True)
        (tmp_path / "p8_reporting").mkdir(parents=True)
        (tmp_path / "p3_automated_triage" / "static-analysis.json").write_text(
            _json.dumps(self._STATIC))
        (tmp_path / "p8_reporting" / "report.json").write_text(
            _json.dumps(self._REPORT))
        doc = build_sarif(tmp_path)
        assert "CWE-284" in doc["runs"][0]["results"][0]["properties"]["tags"]


# ── #2366 — manual/triaged findings must survive alongside detector noise ──

# One informational slither note: enough, under the old fallback gating, to make
# `if not results and triaged` false and drop every human-confirmed finding.
_NOISE_ONLY = {"runs": [{"tool": "slither", "findings": [
    {"detector": "naming-convention", "severity": "informational",
     "file": "src/Vault.sol", "line": 3,
     "description": "parameter _x is not in mixedCase"},
]}]}

# The p4 manual finding — the only artefact carrying its file/line …
_MANUAL = {"findings": [
    {"id": "F-001", "title": "Share inflation drains vault",
     "severity": "critical", "file": "src/Vault.sol", "line": 88},
]}

# … and the p7 triaged record, which keeps only the sourceId back-ref.
_TRIAGED = {"findings": [
    {"id": "H-01", "sourceId": "F-001", "severity": "critical",
     "impactCategory": "fund-loss", "title": "Share inflation drains vault"},
]}


def _write_case(out_dir, static=None, triaged=None, manual=None):
    for sub, name, payload in (
        ("p3_automated_triage", "static-analysis.json", static),
        ("p7_severity_triage", "triaged-findings.json", triaged),
        ("p4_manual_review", "findings.json", manual),
    ):
        if payload is None:
            continue
        (out_dir / sub).mkdir(parents=True, exist_ok=True)
        (out_dir / sub / name).write_text(json.dumps(payload))


class TestManualFindingsReachSarif:
    """The p7 triaged findings were a *fallback* gated on `if not results and
    triaged`, so one informational static hit omitted every human-confirmed,
    severity-calibrated finding from /sarif — the CI / code-scanning surface —
    and p4_manual_review/findings.json (the only source of a manual finding's
    file/line) was never read at all. (#2366)"""

    def test_critical_survives_an_informational_static_hit(self, tmp_path):
        # An output dir with one informational naming-convention note plus a
        # critical manual finding used to export exactly one result: the note.
        _write_case(tmp_path, static=_NOISE_ONLY, triaged=_TRIAGED,
                    manual=_MANUAL)
        results = build_sarif(tmp_path)["runs"][0]["results"]
        by_rule = {r["ruleId"]: r for r in results}
        assert set(by_rule) == {"naming-convention", "fund-loss"}
        critical = by_rule["fund-loss"]
        assert critical["level"] == "error"
        assert critical["message"]["text"] == "Share inflation drains vault"

    def test_manual_location_is_joined_through_the_source_id(self, tmp_path):
        # A triaged finding carries no file/line of its own; joining p4 on
        # sourceId is what anchors it to src/Vault.sol:88 in code scanning.
        _write_case(tmp_path, static=_NOISE_ONLY, triaged=_TRIAGED,
                    manual=_MANUAL)
        results = build_sarif(tmp_path)["runs"][0]["results"]
        critical = next(r for r in results if r["ruleId"] == "fund-loss")
        phys = critical["locations"][0]["physicalLocation"]
        assert phys["artifactLocation"]["uri"] == "src/Vault.sol"
        assert phys["region"]["startLine"] == 88

    def test_manual_severity_ranks_the_rule_for_code_scanning(self, tmp_path):
        _write_case(tmp_path, static=_NOISE_ONLY, triaged=_TRIAGED,
                    manual=_MANUAL)
        rules = {r["id"]: r
                 for r in build_sarif(tmp_path)["runs"][0]["tool"]["driver"]["rules"]}
        assert rules["fund-loss"]["properties"]["security-severity"] == "9.5"

    def test_promoted_finding_is_not_double_counted(self):
        # The detector hit and the triaged record are the same bug (shared
        # findingId), so the merge must emit it once, not twice.
        static = {"runs": [{"findings": [
            {"detector": "reentrancy", "severity": "high", "description": "d",
             "file": "src/Vault.sol", "line": 42, "findingId": "CAND-001"},
        ]}]}
        triaged = {"findings": [
            {"id": "H-01", "sourceId": "CAND-001", "severity": "high",
             "impactCategory": "fund-loss", "title": "same bug"},
        ]}
        results = findings_to_sarif(static, triaged)["runs"][0]["results"]
        assert [r["ruleId"] for r in results] == ["reentrancy"]

    def test_missing_manual_artifact_still_exports_the_finding(self, tmp_path):
        # Graceful degradation: no p4 artefact means no location to join, never
        # a dropped finding.
        _write_case(tmp_path, static=_NOISE_ONLY, triaged=_TRIAGED)
        results = build_sarif(tmp_path)["runs"][0]["results"]
        critical = next(r for r in results if r["ruleId"] == "fund-loss")
        assert "locations" not in critical

    def test_malformed_manual_line_degrades_to_file_only(self):
        manual = {"findings": [
            {"id": "F-001", "file": "src/Vault.sol", "line": "~88"},
            "not-a-dict",
        ]}
        results = findings_to_sarif(
            None, _TRIAGED, None, manual)["runs"][0]["results"]
        phys = results[0]["locations"][0]["physicalLocation"]
        assert phys["artifactLocation"]["uri"] == "src/Vault.sol"
        assert "region" not in phys

    def test_manual_location_is_redacted(self):
        # The merged path is outward-facing too: a manual title quoting a key
        # must not reach GitHub code scanning.
        manual = {"findings": [
            {"id": "F-001", "file": "src/Vault.sol", "line": 88},
        ]}
        triaged = {"findings": [
            {"id": "H-01", "sourceId": "F-001", "severity": "critical",
             "title": f"deployer key {_PRIVATE_KEY} reused"},
        ]}
        blob = json.dumps(findings_to_sarif(_NOISE_ONLY, triaged, None, manual))
        assert _PRIVATE_KEY not in blob and "[REDACTED]" in blob
