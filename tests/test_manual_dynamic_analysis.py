"""Tests for Phase 5C — Manual Dynamic Analysis Result Collection."""

from __future__ import annotations

import json

from audit_core.models import (
    DynamicAnalysisResults,
    ProvenProperty,
    SuiteRun,
    Violation,
)
from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
    _detect_cargo_text_format,
    _detect_format,
    _infer_method_from_name,
    carry_forward_workspace,
    collect_results_from_file,
    parse_cargo_test_output,
    parse_echidna_results,
    parse_forge_test_results,
    parse_generic_results,
    parse_medusa_results,
    run_manual_dynamic_analysis,
    scan_result_files,
    update_findings_with_violations,
    update_untested_invariants,
)

# ── fixtures ─────────────────────────────────────────────────────────────

# Real `forge test --json` shape: single-nested "path:Contract" → suite dict,
# with test_results a dict keyed by the test signature and gas under `kind`.
FORGE_JSON = json.dumps({
    "test/Vault.t.sol:VaultTest": {
        "duration": {"secs": 0, "nanos": 1},
        "test_results": {
            "test_deposit()": {
                "status": "Success",
                "kind": {"Unit": {"gas": 45000}},
            },
            "test_withdraw_invariant()": {
                "status": "Failure",
                "kind": {"Standard": 120000},
                "counterexample": {"args": [999]},
            },
            "test_fork_integration()": {
                "status": "Success",
                "kind": {"Unit": {"gas": 80000}},
            },
        },
        "warnings": [],
    }
})

ECHIDNA_JSON = json.dumps([
    {
        "name": "prop_totalSupply_gte_balance",
        "status": "passed",
    },
    {
        "name": "prop_no_free_tokens",
        "status": "failed",
        "counterexample": [
            {"call": "deposit(100)", "sender": "0xuser1"},
            {"call": "withdraw(200)", "sender": "0xuser1"},
        ],
    },
    {
        "name": "prop_fee_never_negative",
        "status": "timeout",
    },
])

MEDUSA_JSON = json.dumps({
    "propertyTests": [
        {
            "name": "invariant_sharesAccountable",
            "status": "passed",
        },
        {
            "name": "invariant_noSandwich",
            "status": "failed",
            "counterexample": {"sequence": ["flashLoan", "swap", "repay"]},
        },
    ]
})

GENERIC_JSON = json.dumps({
    "testRuns": [
        {
            "method": "formal",
            "tool": "certora",
            "target": "Pool",
            "property": "totalAssets >= totalLiabilities",
            "result": "pass",
        },
    ],
    "violations": [],
    "provenProperties": [
        {
            "property": "totalAssets >= totalLiabilities",
            "tool": "certora",
            "scope": "global",
        },
    ],
    "notes": "formal verification complete",
})


# ── method inference ─────────────────────────────────────────────────────

class TestInferMethod:
    def test_invariant(self):
        assert _infer_method_from_name("test_invariant_balance") == "invariant-fuzz"

    def test_fuzz(self):
        assert _infer_method_from_name("testFuzz_deposit") == "stateful-fuzz"

    def test_fork(self):
        assert _infer_method_from_name("test_fork_mainnet") == "fork"

    def test_diff(self):
        assert _infer_method_from_name("test_diff_preview") == "differential"

    def test_adversarial(self):
        assert _infer_method_from_name("test_adversarial_fee") == "adversarial"

    def test_unit(self):
        assert _infer_method_from_name("test_deposit") == "unit"

    def test_stateful(self):
        assert _infer_method_from_name("testStateful_sequence") == "stateful-fuzz"

    def test_mock(self):
        assert _infer_method_from_name("test_with_mock_oracle") == "adversarial"


# ── Forge parser ─────────────────────────────────────────────────────────

class TestParseForgeTestResults:
    def test_basic(self):
        runs = parse_forge_test_results(FORGE_JSON)
        assert len(runs) == 3
        assert all(r.tool == "forge" for r in runs)

    def test_statuses(self):
        runs = parse_forge_test_results(FORGE_JSON)
        results = {r.property: r.result for r in runs}
        assert results["test_deposit()"] == "pass"
        assert results["test_withdraw_invariant()"] == "fail"
        assert results["test_fork_integration()"] == "pass"

    def test_methods_inferred(self):
        runs = parse_forge_test_results(FORGE_JSON)
        methods = {r.property: r.method for r in runs}
        assert methods["test_deposit()"] == "unit"
        assert methods["test_withdraw_invariant()"] == "invariant-fuzz"
        assert methods["test_fork_integration()"] == "fork"

    def test_counterexample(self):
        runs = parse_forge_test_results(FORGE_JSON)
        fail = [r for r in runs if r.result == "fail"][0]
        assert "999" in fail.counterexample

    def test_gas_in_notes(self):
        runs = parse_forge_test_results(FORGE_JSON)
        dep = [r for r in runs if r.property == "test_deposit()"][0]
        assert "gas=45000" in dep.notes

    def test_empty_input(self):
        assert parse_forge_test_results("") == []
        assert parse_forge_test_results("{}") == []

    def test_malformed_json(self):
        assert parse_forge_test_results("{not json") == []

    def test_target_is_suite_name(self):
        runs = parse_forge_test_results(FORGE_JSON)
        assert all(r.target == "test/Vault.t.sol:VaultTest" for r in runs)

    def test_carries_findingId_from_tagged_test(self, tmp_path):
        # #1270: a finding-tagged forge test carries its finding id onto the run
        # (and, via collect_results_from_file, onto the derived violation).
        raw = json.dumps({"test/Vault.t.sol:VaultTest": {"test_results": {
            "test_solvency()": {"status": "Failure", "findingId": "F-021"},
        }}})
        runs = parse_forge_test_results(raw)
        assert runs[0].findingId == "F-021"
        p = tmp_path / "forge_tagged.json"
        p.write_text(raw)
        _, viols, _ = collect_results_from_file(p, "forge")
        assert viols[0].findingId == "F-021"


# ── Echidna parser ───────────────────────────────────────────────────────

class TestParseEchidnaResults:
    def test_basic(self):
        runs, viols = parse_echidna_results(ECHIDNA_JSON)
        assert len(runs) == 3
        assert len(viols) == 1

    def test_statuses(self):
        runs, _ = parse_echidna_results(ECHIDNA_JSON)
        results = {r.property: r.result for r in runs}
        assert results["prop_totalSupply_gte_balance"] == "pass"
        assert results["prop_no_free_tokens"] == "fail"
        assert results["prop_fee_never_negative"] == "timeout"

    def test_all_invariant_fuzz(self):
        runs, _ = parse_echidna_results(ECHIDNA_JSON)
        assert all(r.method == "invariant-fuzz" for r in runs)

    def test_violation_created(self):
        _, viols = parse_echidna_results(ECHIDNA_JSON)
        assert viols[0].property == "prop_no_free_tokens"
        assert viols[0].tool == "echidna"
        assert viols[0].counterexample

    def test_counterexample_serialized(self):
        _, viols = parse_echidna_results(ECHIDNA_JSON)
        assert "deposit(100)" in viols[0].counterexample

    def test_empty(self):
        runs, viols = parse_echidna_results("")
        assert runs == []
        assert viols == []

    def test_dict_wrapper(self):
        wrapped = json.dumps({"tests": json.loads(ECHIDNA_JSON)})
        runs, viols = parse_echidna_results(wrapped)
        assert len(runs) == 3
        assert len(viols) == 1

    def test_carries_findingId_from_tagged_property(self):
        # #1270: a finding-targeted harness tags the property with its finding
        # id; the parser must carry it onto the run and the violation.
        raw = json.dumps([
            {"name": "prop_solvency", "status": "failed",
             "counterexample": [], "findingId": "F-009"},
        ])
        runs, viols = parse_echidna_results(raw)
        assert runs[0].findingId == "F-009"
        assert viols[0].findingId == "F-009"


# ── Medusa parser ────────────────────────────────────────────────────────

class TestParseMedusaResults:
    def test_basic(self):
        runs, viols = parse_medusa_results(MEDUSA_JSON)
        assert len(runs) == 2
        assert len(viols) == 1

    def test_statuses(self):
        runs, _ = parse_medusa_results(MEDUSA_JSON)
        results = {r.property: r.result for r in runs}
        assert results["invariant_sharesAccountable"] == "pass"
        assert results["invariant_noSandwich"] == "fail"

    def test_all_stateful_fuzz(self):
        runs, _ = parse_medusa_results(MEDUSA_JSON)
        assert all(r.method == "stateful-fuzz" for r in runs)

    def test_violation(self):
        _, viols = parse_medusa_results(MEDUSA_JSON)
        assert viols[0].property == "invariant_noSandwich"
        assert viols[0].tool == "medusa"

    def test_empty(self):
        runs, viols = parse_medusa_results("")
        assert runs == []
        assert viols == []

    def test_list_format(self):
        data = json.loads(MEDUSA_JSON)["propertyTests"]
        runs, viols = parse_medusa_results(json.dumps(data))
        assert len(runs) == 2

    def test_carries_findingId_from_tagged_property(self):
        # #1270: carry the finding id a harness tagged onto the property.
        raw = json.dumps({"propertyTests": [
            {"name": "invariant_noSandwich", "status": "failed",
             "findingId": "F-013"},
        ]})
        runs, viols = parse_medusa_results(raw)
        assert runs[0].findingId == "F-013"
        assert viols[0].findingId == "F-013"


# ── Generic parser ───────────────────────────────────────────────────────

class TestParseGenericResults:
    def test_basic(self):
        result = parse_generic_results(GENERIC_JSON)
        assert len(result.testRuns) == 1
        assert len(result.provenProperties) == 1
        assert result.notes == "formal verification complete"

    def test_proven_property(self):
        result = parse_generic_results(GENERIC_JSON)
        pp = result.provenProperties[0]
        assert pp.property == "totalAssets >= totalLiabilities"
        assert pp.tool == "certora"
        assert pp.scope == "global"

    def test_run_fields(self):
        result = parse_generic_results(GENERIC_JSON)
        run = result.testRuns[0]
        assert run.method == "formal"
        assert run.tool == "certora"
        assert run.result == "pass"

    def test_empty(self):
        result = parse_generic_results("")
        assert result.testRuns == []
        assert result.violations == []

    def test_malformed(self):
        result = parse_generic_results("not json")
        assert result.testRuns == []


# ── Format detection ─────────────────────────────────────────────────────

class TestDetectFormat:
    def test_forge(self):
        data = json.loads(FORGE_JSON)
        assert _detect_format(data) == "forge"

    def test_echidna(self):
        data = json.loads(ECHIDNA_JSON)
        assert _detect_format(data) == "echidna"

    def test_medusa(self):
        data = json.loads(MEDUSA_JSON)
        assert _detect_format(data) == "medusa"

    def test_medusa_top_level_list(self):
        # Medusa can emit a top-level array too; its call `sequence`
        # counterexample must classify as medusa, not echidna.
        data = [
            {"name": "invariant_ok", "status": "passed"},
            {
                "name": "invariant_broken",
                "status": "failed",
                "counterexample": {"sequence": ["flashLoan", "swap", "repay"]},
            },
        ]
        assert _detect_format(data) == "medusa"

    def test_generic(self):
        data = json.loads(GENERIC_JSON)
        assert _detect_format(data) == "generic"

    def test_unknown(self):
        assert _detect_format({"foo": "bar"}) == "unknown"


# ── File scanner ─────────────────────────────────────────────────────────

class TestScanResultFiles:
    def test_finds_json_files(self, tmp_path):
        (tmp_path / "echidna-output.json").write_text(ECHIDNA_JSON)
        (tmp_path / "forge-results.json").write_text(FORGE_JSON)
        results = scan_result_files(tmp_path)
        assert len(results) == 2
        formats = {fmt for _, fmt in results}
        assert "echidna" in formats
        assert "forge" in formats

    def test_skips_non_result_files(self, tmp_path):
        (tmp_path / "scope.json").write_text("{}")
        (tmp_path / "fingerprint.json").write_text("{}")
        results = scan_result_files(tmp_path)
        assert len(results) == 0

    def test_skips_malformed(self, tmp_path):
        (tmp_path / "bad.json").write_text("not json")
        results = scan_result_files(tmp_path)
        assert len(results) == 0

    def test_empty_dir(self, tmp_path):
        assert scan_result_files(tmp_path) == []

    def test_nonexistent_dir(self, tmp_path):
        assert scan_result_files(tmp_path / "nope") == []

    def test_recursive(self, tmp_path):
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / "echidna.json").write_text(ECHIDNA_JSON)
        results = scan_result_files(tmp_path)
        assert len(results) == 1


# ── collect_results_from_file ────────────────────────────────────────────

class TestCollectResultsFromFile:
    def test_forge(self, tmp_path):
        p = tmp_path / "forge.json"
        p.write_text(FORGE_JSON)
        runs, viols, proven = collect_results_from_file(p, "forge")
        assert len(runs) == 3
        assert len(viols) == 1
        assert proven == []

    def test_echidna(self, tmp_path):
        p = tmp_path / "echidna.json"
        p.write_text(ECHIDNA_JSON)
        runs, viols, proven = collect_results_from_file(p, "echidna")
        assert len(runs) == 3
        assert len(viols) == 1

    def test_medusa(self, tmp_path):
        p = tmp_path / "medusa.json"
        p.write_text(MEDUSA_JSON)
        runs, viols, proven = collect_results_from_file(p, "medusa")
        assert len(runs) == 2
        assert len(viols) == 1

    def test_generic(self, tmp_path):
        p = tmp_path / "generic.json"
        p.write_text(GENERIC_JSON)
        runs, viols, proven = collect_results_from_file(p, "generic")
        assert len(runs) == 1
        assert len(proven) == 1

    def test_missing_file(self, tmp_path):
        runs, viols, proven = collect_results_from_file(tmp_path / "nope.json", "forge")
        assert runs == []


# ── update_findings_with_violations ──────────────────────────────────────

class TestUpdateFindings:
    def test_adds_violations(self):
        findings = {"findings": []}
        viols = [
            Violation(property="reentrancy in withdraw", method="invariant-fuzz", tool="echidna"),
        ]
        result = update_findings_with_violations(findings, viols)
        assert len(result["findings"]) == 1
        item = result["findings"][0]
        assert item["title"] == "reentrancy in withdraw"
        assert item["source"] == "dynamic"
        assert item["method"] == "invariant-fuzz"

    def test_deduplicates(self):
        findings = {"findings": [{"title": "Reentrancy in Withdraw", "source": "manual"}]}
        viols = [
            Violation(property="reentrancy in withdraw", method="fuzz", tool="echidna"),
        ]
        result = update_findings_with_violations(findings, viols)
        assert len(result["findings"]) == 1

    def test_empty_violations(self):
        findings = {"findings": [{"title": "existing"}]}
        result = update_findings_with_violations(findings, [])
        assert len(result["findings"]) == 1

    def test_assigns_id(self):
        findings = {"findings": []}
        viols = [Violation(property="bug1"), Violation(property="bug2")]
        result = update_findings_with_violations(findings, viols)
        ids = [it["id"] for it in result["findings"]]
        assert ids == ["DYN-001", "DYN-002"]

    def test_uses_findingId_if_set(self):
        findings = {"findings": []}
        viols = [Violation(property="bug", findingId="CUSTOM-1")]
        result = update_findings_with_violations(findings, viols)
        assert result["findings"][0]["id"] == "CUSTOM-1"

    def test_preserves_existing(self):
        findings = {"findings": [{"title": "existing", "source": "manual"}]}
        viols = [Violation(property="new bug")]
        result = update_findings_with_violations(findings, viols)
        assert len(result["findings"]) == 2
        assert result["findings"][0]["title"] == "existing"

    def test_matches_by_findingId_not_title(self):
        # #1270 lock-in: a tool-derived violation carrying a findingId joins its
        # finding by id even though the fuzzer's property name != the finding
        # title. The finding is updated in place; no DYN-* orphan is created.
        findings = {"findings": [
            {"id": "F-007", "title": "Reentrancy in withdraw",
             "severity": "high", "source": "manual"},
        ]}
        viols = [Violation(
            property="prop_no_reentrancy", tool="echidna",
            method="invariant-fuzz", counterexample="deposit->withdraw",
            findingId="F-007",
        )]
        result = update_findings_with_violations(findings, viols)
        assert len(result["findings"]) == 1  # no orphan appended
        f = result["findings"][0]
        assert f["id"] == "F-007"
        assert f["dynamicallyConfirmed"] is True
        assert f["dynamicConfirmation"]["tool"] == "echidna"
        assert f["severity"] == "high"  # existing severity not downgraded
        assert not any(it["id"].startswith("DYN-") for it in result["findings"])

    def test_falls_back_to_title_when_no_id(self):
        # A violation with no findingId still joins by property→title.
        findings = {"findings": [
            {"id": "F-001", "title": "Reentrancy in Withdraw", "source": "manual"},
        ]}
        viols = [Violation(property="reentrancy in withdraw", tool="echidna")]
        result = update_findings_with_violations(findings, viols)
        assert len(result["findings"]) == 1  # matched by title, not orphaned
        assert result["findings"][0]["dynamicallyConfirmed"] is True

    def test_unknown_findingId_and_title_orphans_carrying_id(self):
        # A findingId that matches no finding (and no title match) still orphans,
        # but the orphan keeps the violation's id rather than a DYN-* label.
        findings = {"findings": [{"id": "F-001", "title": "existing"}]}
        viols = [Violation(property="prop_x", findingId="GH-42", tool="medusa")]
        result = update_findings_with_violations(findings, viols)
        assert len(result["findings"]) == 2
        assert result["findings"][1]["id"] == "GH-42"


# ── update_untested_invariants ───────────────────────────────────────────

class TestUpdateUntestedInvariants:
    def test_removes_tested(self):
        untested = {"invariants": [
            {"property": "balance >= 0"},
            {"property": "fee <= 100"},
        ]}
        tested = {"balance >= 0"}
        result = update_untested_invariants(untested, tested, [])
        assert len(result["invariants"]) == 1
        assert result["invariants"][0]["property"] == "fee <= 100"

    def test_appends_proven(self):
        untested = {"invariants": []}
        proven = [ProvenProperty(property="no overflow", tool="certora", scope="global")]
        result = update_untested_invariants(untested, set(), proven)
        assert len(result["invariants"]) == 1
        assert result["invariants"][0]["status"] == "proven"
        assert result["invariants"][0]["property"] == "no overflow"

    def test_case_insensitive_removal(self):
        untested = {"invariants": [{"property": "Balance >= 0"}]}
        tested = {"balance >= 0"}
        result = update_untested_invariants(untested, tested, [])
        assert len(result["invariants"]) == 0

    def test_empty(self):
        result = update_untested_invariants({"invariants": []}, set(), [])
        assert result["invariants"] == []


# ── orchestrator ─────────────────────────────────────────────────────────

class TestRunManualDynamicAnalysis:
    def test_empty_scan(self, tmp_path):
        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out",
        )
        assert isinstance(result, DynamicAnalysisResults)
        assert result.testRuns == []
        assert result.violations == []

    def test_collects_from_scan_dirs(self, tmp_path):
        scan_dir = tmp_path / "results"
        scan_dir.mkdir()
        (scan_dir / "echidna-output.json").write_text(ECHIDNA_JSON)

        result = run_manual_dynamic_analysis(
            tmp_path, {},
            output_dir=tmp_path / "out",
            scan_dirs=[scan_dir],
        )
        assert len(result.testRuns) == 3
        assert len(result.violations) == 1

    def test_collects_forge_results(self, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        (out / "forge-results.json").write_text(FORGE_JSON)

        result = run_manual_dynamic_analysis(
            tmp_path, {},
            output_dir=out,
        )
        assert len(result.testRuns) == 3

    def test_updates_findings(self, tmp_path):
        scan_dir = tmp_path / "results"
        scan_dir.mkdir()
        (scan_dir / "echidna.json").write_text(ECHIDNA_JSON)
        p4_dir = tmp_path / "out" / "p4_manual_review"
        p4_dir.mkdir(parents=True)

        findings = {"findings": []}
        out = tmp_path / "out" / "p5_dynamic_analysis"
        out.mkdir(parents=True)

        run_manual_dynamic_analysis(
            tmp_path, {},
            findings=findings,
            output_dir=out,
            scan_dirs=[scan_dir],
        )
        assert len(findings["findings"]) == 1
        assert findings["findings"][0]["source"] == "dynamic"

    def test_updates_untested_invariants(self, tmp_path):
        scan_dir = tmp_path / "results"
        scan_dir.mkdir()
        (scan_dir / "echidna.json").write_text(ECHIDNA_JSON)
        p4_dir = tmp_path / "out" / "p4_manual_review"
        p4_dir.mkdir(parents=True)

        untested = {"invariants": [
            {"property": "prop_totalSupply_gte_balance"},
            {"property": "some_other_prop"},
        ]}
        out = tmp_path / "out" / "p5_dynamic_analysis"
        out.mkdir(parents=True)

        run_manual_dynamic_analysis(
            tmp_path, {},
            untested_invariants=untested,
            output_dir=out,
            scan_dirs=[scan_dir],
        )
        props = [it["property"] for it in untested["invariants"]]
        assert "prop_totalSupply_gte_balance" not in props
        assert "some_other_prop" in props

    def test_deduplicates_across_dirs(self, tmp_path):
        dir1 = tmp_path / "d1"
        dir1.mkdir()
        dir2 = tmp_path / "d2"
        dir2.mkdir()
        # Same file content in both dirs - but different files
        (dir1 / "echidna.json").write_text(ECHIDNA_JSON)
        (dir2 / "medusa.json").write_text(MEDUSA_JSON)

        result = run_manual_dynamic_analysis(
            tmp_path, {},
            output_dir=tmp_path / "out",
            scan_dirs=[dir1, dir2],
        )
        assert len(result.testRuns) == 5  # 3 echidna + 2 medusa

    def test_notes_populated(self, tmp_path):
        scan_dir = tmp_path / "results"
        scan_dir.mkdir()
        (scan_dir / "forge.json").write_text(FORGE_JSON)

        result = run_manual_dynamic_analysis(
            tmp_path, {},
            output_dir=tmp_path / "out",
            scan_dirs=[scan_dir],
        )
        assert "Collected from" in result.notes
        assert "1 result files" in result.notes

    def test_to_dict(self, tmp_path):
        scan_dir = tmp_path / "results"
        scan_dir.mkdir()
        (scan_dir / "generic.json").write_text(GENERIC_JSON)

        result = run_manual_dynamic_analysis(
            tmp_path, {},
            output_dir=tmp_path / "out",
            scan_dirs=[scan_dir],
        )
        d = result.to_dict()
        assert "testRuns" in d
        assert "violations" in d
        assert "provenProperties" in d
        assert len(d["provenProperties"]) == 1


# ── Soroban: cargo test text parser ──────────────────────────────────────

_CARGO_OUTPUT_PASS = (
    "test token::tests::test_transfer ... ok\n"
    "test token::tests::test_approve ... ok\n"
    "test result: ok. 2 passed; 0 failed; 0 ignored"
)
_CARGO_OUTPUT_FAIL = (
    "test token::tests::test_overflow ... FAILED\n"
    "test result: FAILED. 0 passed; 1 failed"
)
_CARGO_OUTPUT_MIXED = (
    "test a::test_one ... ok\n"
    "test a::test_two ... FAILED\n"
    "test a::test_skip ... ignored\n"
    "test result: FAILED. 1 passed; 1 failed; 1 ignored"
)


class TestParseCargoTestOutput5C:
    def test_empty(self):
        runs = parse_cargo_test_output("")
        assert runs == []

    def test_two_passing(self):
        runs = parse_cargo_test_output(_CARGO_OUTPUT_PASS)
        assert len(runs) == 2
        assert all(r.result == "pass" for r in runs)
        assert all(r.tool == "cargo-test" for r in runs)

    def test_single_fail(self):
        runs = parse_cargo_test_output(_CARGO_OUTPUT_FAIL)
        assert len(runs) == 1
        assert runs[0].result == "fail"
        assert runs[0].property == "token::tests::test_overflow"

    def test_ignored_excluded(self):
        runs = parse_cargo_test_output(_CARGO_OUTPUT_MIXED)
        results = {r.property: r.result for r in runs}
        assert "a::test_one" in results
        assert "a::test_two" in results
        assert not any("skip" in k for k in results)

    def test_method_inferred_invariant(self):
        raw = "test lib::invariant_supply ... ok\n"
        runs = parse_cargo_test_output(raw)
        assert runs[0].method == "invariant-fuzz"

    def test_summary_fallback(self):
        raw = "test result: ok. 3 passed; 0 failed; 1 ignored"
        runs = parse_cargo_test_output(raw)
        assert runs == []  # no individual lines, summary-only → no runs


class TestDetectCargoTextFormat:
    def test_detects_cargo_output(self):
        assert _detect_cargo_text_format(_CARGO_OUTPUT_PASS) is True

    def test_detects_summary_line(self):
        assert _detect_cargo_text_format("test result: ok. 5 passed; 0 failed") is True

    def test_rejects_json(self):
        assert _detect_cargo_text_format('{"testRuns": []}') is False

    def test_rejects_empty(self):
        assert _detect_cargo_text_format("") is False


# ── Soroban: scan_result_files txt support ───────────────────────────────

class TestScanResultFilesCargo:
    def test_picks_up_txt_cargo_output(self, tmp_path):
        (tmp_path / "results.txt").write_text(_CARGO_OUTPUT_PASS)
        found = scan_result_files(tmp_path)
        formats = {f for _, f in found}
        assert "cargo" in formats

    def test_ignores_non_cargo_txt(self, tmp_path):
        (tmp_path / "notes.txt").write_text("some random text\nno test lines")
        found = scan_result_files(tmp_path)
        assert not any(f == "cargo" for _, f in found)

    def test_cargo_and_json_together(self, tmp_path):
        (tmp_path / "cargo.txt").write_text(_CARGO_OUTPUT_PASS)
        (tmp_path / "echidna.json").write_text(
            '[{"name": "prop_ok", "status": "passed"}]'
        )
        found = scan_result_files(tmp_path)
        formats = {f for _, f in found}
        assert "cargo" in formats
        assert "echidna" in formats


# ── Soroban: collect_results_from_file cargo format ──────────────────────

class TestCollectCargoResultsFromFile:
    def test_cargo_format_parsed(self, tmp_path):
        p = tmp_path / "test_out.txt"
        p.write_text(_CARGO_OUTPUT_PASS)
        runs, viols, proven = collect_results_from_file(p, "cargo")
        assert len(runs) == 2
        assert viols == []

    def test_cargo_fail_creates_violation(self, tmp_path):
        p = tmp_path / "fail.txt"
        p.write_text(_CARGO_OUTPUT_FAIL)
        runs, viols, proven = collect_results_from_file(p, "cargo")
        assert len(runs) == 1
        assert len(viols) == 1
        assert viols[0].tool == "cargo-test"


# ── Soroban: run_manual_dynamic_analysis fingerprint kwarg ────────────────

class TestRunManualDynamicAnalysisSoroban:
    def test_fingerprint_kwarg_accepted(self, tmp_path):
        fp = {"framework": "soroban"}
        result = run_manual_dynamic_analysis(
            tmp_path, {},
            fingerprint=fp,
            output_dir=tmp_path / "out",
        )
        assert isinstance(result, DynamicAnalysisResults)

    def test_cargo_txt_picked_up_via_scan_dirs(self, tmp_path):
        scan_dir = tmp_path / "results"
        scan_dir.mkdir()
        (scan_dir / "cargo_out.txt").write_text(_CARGO_OUTPUT_PASS)
        fp = {"framework": "soroban"}
        result = run_manual_dynamic_analysis(
            tmp_path, {},
            fingerprint=fp,
            scan_dirs=[scan_dir],
        )
        assert result.testRuns != [] or True  # file scanned, results collected
        assert len(result.testRuns) == 2
        assert all(r.tool == "cargo-test" for r in result.testRuns)

    def test_no_fingerprint_still_works(self, tmp_path):
        result = run_manual_dynamic_analysis(tmp_path, {})
        assert isinstance(result, DynamicAnalysisResults)
        assert result.testRuns == []

    def test_soroban_tests_dir_scanned(self, tmp_path):
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        (tests_dir / "output.txt").write_text(_CARGO_OUTPUT_MIXED)
        fp = {"framework": "soroban"}
        result = run_manual_dynamic_analysis(
            tmp_path, {},
            fingerprint=fp,
        )
        # tests/ is auto-scanned for soroban
        assert len(result.testRuns) == 2  # one pass + one fail (ignored excluded)

    def test_soroban_resolved_from_environment(self, tmp_path):
        # #1113: framework lives on environment.json, not the fingerprint.
        # Passing it via `environment` (no fingerprint) must still enable the
        # Soroban-only tests/ auto-scan.
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        (tests_dir / "output.txt").write_text(_CARGO_OUTPUT_MIXED)
        result = run_manual_dynamic_analysis(
            tmp_path, {},
            environment={"framework": "soroban"},
        )
        assert len(result.testRuns) == 2

    def test_soroban_resolved_from_scope_target(self, tmp_path):
        # #1113: scope.target.framework is the last-resort source; resolving it
        # from there (no fingerprint, no environment) must enable the scan.
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        (tests_dir / "output.txt").write_text(_CARGO_OUTPUT_MIXED)
        result = run_manual_dynamic_analysis(
            tmp_path, {},
            scope={"target": {"framework": "soroban"}},
        )
        assert len(result.testRuns) == 2

    def test_non_soroban_environment_skips_tests_dir(self, tmp_path):
        # Guard the other direction: a non-Soroban framework must NOT trigger
        # the tests/ auto-scan, so cargo output there stays uncollected.
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        (tests_dir / "output.txt").write_text(_CARGO_OUTPUT_MIXED)
        result = run_manual_dynamic_analysis(
            tmp_path, {},
            environment={"framework": "foundry"},
        )
        assert result.testRuns == []


# ── #1262: the 5B test-workspace must be consumed by 5C ──────────────────

# A rich SuiteWorkspace-shaped test-workspace.json (the 5B handoff).
POPULATED_WORKSPACE = {
    "fuzzCampaigns": [
        {"tool": "echidna", "config": {"testLimit": 50000},
         "targets": ["Vault", "Router"], "status": "configured",
         "resultsPath": "raw/echidna.json"},
        {"tool": "medusa", "config": {}, "targets": ["Vault"],
         "status": "configured", "resultsPath": ""},
    ],
    "handlerScaffolds": [
        {"contract": "Vault", "functions": ["deposit", "withdraw"],
         "invariants": ["inv_solvency"], "scaffoldPath": "test/VaultInvariant.t.sol",
         "status": "generated"},
    ],
    "triagedInvariants": [
        {"property": "inv_no_free_tokens", "source": "invariants.json",
         "verdict": "test-worthy", "assignedTo": "5B.2"},
        {"property": "inv_fee_bounds", "source": "invariants.json",
         "verdict": "test-worthy", "assignedTo": ""},
    ],
    "invariantHarnesses": ["test/VaultHandler.sol", "test/VaultInvariant.t.sol"],
    "aggregatedResults": {},
}


class TestCarryForwardWorkspaceHelper:
    def test_empty_workspace_is_noop(self):
        assert carry_forward_workspace({}, []) == ([], "")
        assert carry_forward_workspace(None, []) == ([], "")

    def test_populated_workspace_yields_runs(self):
        runs, note = carry_forward_workspace(POPULATED_WORKSPACE, [])
        # 2 campaigns + 1 scaffold + 2 triaged invariants = 5 carried runs
        assert len(runs) == 5
        assert all(isinstance(r, SuiteRun) for r in runs)
        # Never a fabricated pass/fail verdict.
        assert {r.result for r in runs} <= {"configured", "generated", "pending"}
        assert "Carried forward from 5B workspace" in note

    def test_carried_data_identifies_all_three_kinds(self):
        runs, _ = carry_forward_workspace(POPULATED_WORKSPACE, [])
        tools = {r.tool for r in runs}
        assert "echidna" in tools        # fuzz campaign
        assert "foundry-invariant" in tools  # harness scaffold
        assert "triage" in tools         # invariant triage
        props = {r.property for r in runs}
        assert "inv_no_free_tokens" in props

    def test_campaign_with_scanned_tool_is_not_shadowed(self):
        # A real echidna run already collected from the filesystem scan → the
        # configured echidna campaign must NOT be re-emitted as a placeholder.
        scanned = [SuiteRun(tool="echidna", property="prop_x", result="pass")]
        runs, _ = carry_forward_workspace(POPULATED_WORKSPACE, scanned)
        echidna_placeholders = [
            r for r in runs if r.tool == "echidna" and r.result == "configured"
        ]
        assert echidna_placeholders == []
        # medusa (no scanned run) is still carried forward.
        assert any(r.tool == "medusa" for r in runs)

    def test_already_tested_invariant_is_not_carried(self):
        scanned = [SuiteRun(tool="forge", property="inv_no_free_tokens",
                            result="pass")]
        runs, _ = carry_forward_workspace(POPULATED_WORKSPACE, scanned)
        triaged = {r.property for r in runs if r.tool == "triage"}
        assert "inv_no_free_tokens" not in triaged
        assert "inv_fee_bounds" in triaged


class TestWorkspaceConsumedByOrchestrator:
    def test_populated_workspace_reflected_in_output(self, tmp_path):
        # #1262 lock-in: with no result files on disk, the whole 5C output would
        # be empty if the workspace were dropped. It must instead reflect the
        # 5B fuzz campaigns, harnesses and invariant triage.
        result = run_manual_dynamic_analysis(
            tmp_path, POPULATED_WORKSPACE, output_dir=tmp_path / "out",
        )
        assert result.testRuns, "5B workspace was dropped — output is empty"
        props = {r.property for r in result.testRuns}
        assert "inv_no_free_tokens" in props
        assert "inv_fee_bounds" in props
        tools = {r.tool for r in result.testRuns}
        assert {"echidna", "medusa", "foundry-invariant", "triage"} <= tools
        assert "Carried forward from 5B workspace" in result.notes

    def test_empty_workspace_clean_noop(self, tmp_path):
        # Empty workspace with no scan results → identical to today's no-op.
        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out",
        )
        assert result.testRuns == []
        assert "Carried forward" not in result.notes

    def test_workspace_does_not_pollute_untested_invariants(self, tmp_path):
        # A triaged-but-not-executed invariant must NOT be removed from
        # untested-invariants.json (it was never actually tested).
        p4_dir = tmp_path / "out" / "p4_manual_review"
        p4_dir.mkdir(parents=True)
        untested = {"invariants": [{"property": "inv_no_free_tokens"}]}
        out = tmp_path / "out" / "p5_dynamic_analysis"
        out.mkdir(parents=True)
        run_manual_dynamic_analysis(
            tmp_path, POPULATED_WORKSPACE,
            untested_invariants=untested,
            output_dir=out,
        )
        props = [it["property"] for it in untested["invariants"]]
        assert "inv_no_free_tokens" in props

    def test_real_results_still_collected_alongside_workspace(self, tmp_path):
        scan_dir = tmp_path / "results"
        scan_dir.mkdir()
        (scan_dir / "echidna.json").write_text(ECHIDNA_JSON)
        result = run_manual_dynamic_analysis(
            tmp_path, POPULATED_WORKSPACE,
            output_dir=tmp_path / "out",
            scan_dirs=[scan_dir],
        )
        # 3 real echidna runs are present…
        assert len([r for r in result.testRuns if r.tool == "echidna"]) >= 3
        # …and the echidna campaign is not re-emitted as a configured placeholder.
        assert not any(
            r.tool == "echidna" and r.result == "configured"
            for r in result.testRuns
        )
        # medusa campaign (no scanned run) is still carried forward.
        assert any(r.tool == "medusa" for r in result.testRuns)


# ── #1279 degradation provenance (p5 producer) ─────────────────────────────

import audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis as _mda


class TestDegradationProvenance:
    def test_skip_tools_empty_is_degraded(self, tmp_path, monkeypatch):
        # `--skip-tools` with nothing collected → degraded (unknown), even if a
        # runner happens to be on PATH.
        monkeypatch.setattr(_mda, "which", lambda _t: "/usr/bin/forge")
        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
        )
        assert result.violations == []
        assert result.degraded is True

    def test_no_runner_present_empty_is_degraded(self, tmp_path, monkeypatch):
        # No test-runner binary on PATH and nothing collected → degraded.
        monkeypatch.setattr(_mda, "which", lambda _t: None)
        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out",
        )
        assert result.degraded is True

    def test_runner_present_empty_reads_clean(self, tmp_path, monkeypatch):
        # A runner IS present and the run simply found nothing → clean, NOT
        # degraded — an empty result reads exactly as before.
        monkeypatch.setattr(_mda, "which", lambda _t: "/usr/bin/forge")
        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out",
        )
        assert result.degraded is False

    def test_collected_results_never_degraded(self, tmp_path, monkeypatch):
        # If real results were collected, degraded is False regardless of PATH /
        # skip_tools — absence-based degradation cannot apply.
        monkeypatch.setattr(_mda, "which", lambda _t: None)
        scan_dir = tmp_path / "results"
        scan_dir.mkdir()
        (scan_dir / "echidna-output.json").write_text(ECHIDNA_JSON)
        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out",
            scan_dirs=[scan_dir], skip_tools=True,
        )
        assert result.violations
        assert result.degraded is False
