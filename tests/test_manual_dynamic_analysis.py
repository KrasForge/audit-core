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

    def test_forge_suite_named_after_echidna_is_still_forge(self):
        # The medusa/echidna substrings were tested against a 2000-char blob of
        # the whole document *before* the structural forge indicator, so a forge
        # result whose suite id merely contained "echidna" (an Echidna handler
        # contract kept beside the Foundry tests — a routine layout) was handed
        # to the echidna parser, which found no tests/results key and returned
        # nothing. Every run in the file was silently dropped. (#2248)
        data = {
            "test/echidna/EchidnaVault.t.sol:EchidnaVaultTest": {
                "test_results": {
                    "test_deposit()": {"status": "Failure", "test": "test_deposit()"},
                },
            },
        }
        assert _detect_format(data) == "forge"
        assert [r.result for r in parse_forge_test_results(json.dumps(data))] == ["fail"]

    def test_medusa_suite_name_does_not_capture_forge(self):
        data = {
            "test/medusa/MedusaVault.t.sol:MedusaVaultTest": {
                "test_results": {"test_x()": {"status": "Success", "test": "test_x()"}},
            },
        }
        assert _detect_format(data) == "forge"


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

    def test_campaign_output_named_after_an_artefact_word_is_kept(self, tmp_path):
        # The skip list was matched as a *substring* of the basename, so any
        # result file whose name merely contained "invariant", "findings",
        # "report", "exploit", "severity", "threat" or "scope" was dropped —
        # including the most natural names for an invariant-fuzzing campaign's
        # own output. A solved (broken) property in one never became a
        # Violation. (#2247)
        for name in ("echidna-invariant-run.json", "invariants-fuzz.json",
                     "medusa-invariant.json", "fuzz-findings.json",
                     "campaign-report.json"):
            (tmp_path / name).write_text(ECHIDNA_JSON)
        found = {p.name for p, _ in scan_result_files(tmp_path)}
        assert found == {
            "echidna-invariant-run.json", "invariants-fuzz.json",
            "medusa-invariant.json", "fuzz-findings.json",
            "campaign-report.json",
        }

    def test_our_own_artefacts_are_still_skipped_by_exact_name(self, tmp_path):
        # The narrower match must still keep the aggregator from re-ingesting
        # its own output and the p4/p2 artefacts. (#1805, #1810, #2247)
        for name in ("test-results.json", "test-results-summary.json",
                     "untested-invariants.json", "findings.json",
                     "medusa.json", "invariants.json"):
            (tmp_path / name).write_text(ECHIDNA_JSON)
        assert scan_result_files(tmp_path) == []

    def test_raw_tool_dumps_are_not_reingested(self, tmp_path):
        # 5A persists its runner stdout to `raw/cargo-test.txt`; 5C parsed it as
        # a result file, so the project's own unit tests reappeared as 5C
        # SuiteRuns and were double-counted against
        # test-prep.json.existingSuiteResults. (#2330)
        raw = tmp_path / "raw"
        raw.mkdir()
        (raw / "cargo-test.txt").write_text(
            "test vault::tests::deposit_works ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored\n")
        (raw / "halmos.txt").write_text("[PASS] check_x()\n")
        assert scan_result_files(tmp_path) == []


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

    def test_proven_go_to_their_own_key_not_into_invariants(self):
        # Proven properties used to be appended to `invariants` itself, so a
        # consumer counting `len(untested["invariants"])` — the natural reading
        # of the filename — counted proven properties as untested and inverted
        # the metric. (#2292)
        untested = {"invariants": []}
        proven = [ProvenProperty(property="no overflow", tool="certora", scope="global")]
        result = update_untested_invariants(untested, set(), proven)
        assert result["invariants"] == []
        assert len(result["provenProperties"]) == 1
        assert result["provenProperties"][0]["status"] == "proven"
        assert result["provenProperties"][0]["property"] == "no overflow"

    def test_proven_are_not_duplicated_across_runs(self):
        # Re-running 5C must not stack the same proven property twice. (#2292)
        untested: dict = {"invariants": []}
        proven = [ProvenProperty(property="no overflow", tool="certora", scope="global")]
        update_untested_invariants(untested, set(), proven)
        update_untested_invariants(untested, set(), proven)
        assert len(untested["provenProperties"]) == 1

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
        # Different result files in each dir. NB: a bare ``medusa.json`` basename
        # is the tool's own generated config and is skipped by scan_result_files
        # (#1810), so use a result-style basename here.
        (dir1 / "echidna.json").write_text(ECHIDNA_JSON)
        (dir2 / "medusa-output.json").write_text(MEDUSA_JSON)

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

    def test_runner_present_but_nothing_collected_is_still_degraded(
            self, tmp_path, monkeypatch):
        # Binary *presence* was the proxy for "a run could have happened", so a
        # container with forge installed but a non-Foundry target — zero result
        # files, no autorun — produced `degraded: false` with empty
        # violations/provenProperties, and p6/p8 read "nothing violated"
        # instead of "unknown". Nothing collected IS unknown. (#2246)
        monkeypatch.setattr(_mda, "which", lambda _t: "/usr/bin/forge")
        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out",
        )
        assert result.degraded is True
        assert "produced no results" in result.notes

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


# ── #1308 baseline Foundry invariant campaign (forge test) ────────────────
#
# Foundry's built-in stateful invariant fuzzer runs the generated
# test/audit-core suite as the baseline property-fuzzing campaign — no
# Echidna/Medusa/Halmos required. 5C runs it automatically when the target is a
# Foundry project and forge is present, so a forge-only environment gets an
# executed campaign instead of a scaffold hand-off.

class TestBaselineFoundryCampaign:
    def _foundry_project(self, repo):
        (repo / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n")
        suite = repo / "test" / "audit-core"
        suite.mkdir(parents=True, exist_ok=True)
        (suite / "Invariants.t.sol").write_text("// generated suite")

    def test_campaign_runs_and_ingests_violation(self, tmp_path, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import invariant_harness as ih

        self._foundry_project(tmp_path)

        class _Proc:
            returncode = 1
            stdout = (
                "Ran 1 test for test/audit-core/Invariants.t.sol:Invariants\n"
                "[FAIL. Reason: erc4626_share_solvency] "
                "invariant_erc4626_share_solvency() (runs: 12, calls: 3840)\n"
                "Suite result: FAILED. 0 passed; 1 failed\n"
            )
            stderr = ""

        monkeypatch.setattr(ih, "which", lambda _n: "/usr/bin/forge")
        monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())

        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out",
        )
        # A real property-fuzzing campaign ran and the breach was ingested.
        assert result.testRuns
        assert result.testRuns[0].method == "invariant-fuzz"
        assert result.violations
        assert result.violations[0].property == "invariant_erc4626_share_solvency"
        assert result.violations[0].method == "invariant-fuzz"
        assert result.degraded is False

    def test_clean_pass_records_run_no_violation(self, tmp_path, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import invariant_harness as ih

        self._foundry_project(tmp_path)

        class _Proc:
            returncode = 0
            stdout = (
                "Ran 1 test for test/audit-core/Invariants.t.sol:Invariants\n"
                "[PASS] invariant_supply() (runs: 256, calls: 3840)\n"
                "Suite result: ok. 1 passed; 0 failed\n"
            )
            stderr = ""

        monkeypatch.setattr(ih, "which", lambda _n: "/usr/bin/forge")
        monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())

        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out",
        )
        assert result.testRuns and result.testRuns[0].result == "pass"
        assert result.violations == []
        assert result.degraded is False

    def test_build_failure_yields_no_phantom_violation(self, tmp_path, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import invariant_harness as ih

        self._foundry_project(tmp_path)

        class _Proc:
            returncode = 1
            stdout = 'Error (6275): Source "src/Vault.sol" not found.\nCompiler run failed'
            stderr = ""

        monkeypatch.setattr(ih, "which", lambda _n: "/usr/bin/forge")
        monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())

        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out",
        )
        # A build failure is not an invariant breach: nothing is fabricated.
        assert result.testRuns == []
        assert result.violations == []

    def test_no_campaign_without_foundry_project(self, tmp_path, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import invariant_harness as ih

        # Suite present but the target is NOT a Foundry project (no foundry.toml)
        # → the gate is False and forge is never invoked.
        suite = tmp_path / "test" / "audit-core"
        suite.mkdir(parents=True)
        (suite / "Invariants.t.sol").write_text("// generated suite")

        called = {"forge": False}

        def _boom(*a, **k):
            called["forge"] = True
            raise AssertionError("forge must not run without a Foundry project")

        monkeypatch.setattr(ih, "which", lambda _n: "/usr/bin/forge")
        monkeypatch.setattr(ih, "run", _boom)

        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out",
        )
        assert called["forge"] is False
        assert result.testRuns == []

    def test_skip_tools_disables_campaign(self, tmp_path, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import invariant_harness as ih

        self._foundry_project(tmp_path)

        def _boom(*a, **k):
            raise AssertionError("forge must not run under skip_tools")

        monkeypatch.setattr(ih, "which", lambda _n: "/usr/bin/forge")
        monkeypatch.setattr(ih, "run", _boom)

        result = run_manual_dynamic_analysis(
            tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
        )
        assert result.testRuns == []


# ── #1805 Phase 5 code-review defect regressions ──────────────────────────


class TestEchidnaSolvedIsFail1805:
    def test_solved_status_recorded_as_fail(self):
        # High: Echidna TestState `Solved` == a counterexample was found, i.e. the
        # property is BROKEN. It must map to fail (and create a Violation), never
        # pass — otherwise a fuzzer-found bug is marked "tested clean".
        raw = json.dumps([
            {"name": "prop_broken", "status": "solved",
             "counterexample": [{"call": "drain()", "sender": "0x1"}]},
        ])
        runs, viols = parse_echidna_results(raw)
        assert runs[0].result == "fail"
        assert len(viols) == 1
        assert viols[0].property == "prop_broken"

    def test_falsified_still_fail(self):
        raw = json.dumps([{"name": "p", "status": "falsified"}])
        runs, viols = parse_echidna_results(raw)
        assert runs[0].result == "fail"
        assert len(viols) == 1


class TestSkipOwnArtifact1805:
    def test_test_results_json_not_reingested(self, tmp_path):
        # Medium: the aggregator's own artefact must be skipped so it is not
        # re-detected as `generic` and double-counted on re-run.
        (tmp_path / "test-results.json").write_text(GENERIC_JSON)
        (tmp_path / "test-results-summary.json").write_text(GENERIC_JSON)
        (tmp_path / "echidna.json").write_text(ECHIDNA_JSON)
        found = scan_result_files(tmp_path)
        names = {p.name for p, _ in found}
        assert "test-results.json" not in names
        assert "test-results-summary.json" not in names
        assert "echidna.json" in names  # a real result file is still ingested


class TestInProgressInconclusive1805:
    def test_echidna_fuzzing_is_inconclusive(self):
        # Medium: an in-progress `fuzzing` status is budget-limited, not a verdict.
        raw = json.dumps([{"name": "prop_pending", "status": "fuzzing"}])
        runs, viols = parse_echidna_results(raw)
        assert runs[0].result == "inconclusive"
        assert viols == []

    def test_medusa_fuzzing_is_inconclusive(self):
        raw = json.dumps({"propertyTests": [
            {"name": "inv_pending", "status": "fuzzing"},
        ]})
        runs, viols = parse_medusa_results(raw)
        assert runs[0].result == "inconclusive"
        assert viols == []

    def test_inconclusive_property_not_dropped_from_untested(self, tmp_path):
        # An inconclusive property must NOT be counted as tested and dropped from
        # untested-invariants.json, while a genuinely passed one still is.
        scan_dir = tmp_path / "results"
        scan_dir.mkdir()
        (scan_dir / "echidna.json").write_text(json.dumps([
            {"name": "prop_verified", "status": "passed"},
            {"name": "prop_pending", "status": "fuzzing"},
        ]))
        p4_dir = tmp_path / "out" / "p4_manual_review"
        p4_dir.mkdir(parents=True)
        untested = {"invariants": [
            {"property": "prop_verified"},
            {"property": "prop_pending"},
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
        assert "prop_pending" in props       # inconclusive → kept
        assert "prop_verified" not in props   # passed → removed


class TestForgeDurationObject1805:
    def test_secs_nanos_rendered_as_ms(self):
        # Low: forge per-test `duration` is a {secs,nanos} object; it must render
        # as a real "<n>ms" string, not "{'secs':…}ms".
        raw = json.dumps({"t/A.t.sol:A": {"test_results": {
            "test_x()": {"status": "Success",
                         "duration": {"secs": 1, "nanos": 500000000}},
        }}})
        runs = parse_forge_test_results(raw)
        assert runs[0].duration == "1500ms"
        assert "{" not in runs[0].duration

    def test_fractional_ms(self):
        raw = json.dumps({"t/A.t.sol:A": {"test_results": {
            "test_y()": {"status": "Success",
                         "duration": {"secs": 0, "nanos": 1500000}},
        }}})
        runs = parse_forge_test_results(raw)
        assert runs[0].duration == "1.5ms"

    def test_missing_duration_is_empty(self):
        raw = json.dumps({"t/A.t.sol:A": {"test_results": {
            "test_z()": {"status": "Success"},
        }}})
        runs = parse_forge_test_results(raw)
        assert runs[0].duration == ""


class TestDynIdFromMax1805:
    def test_orphan_id_derived_from_max_existing(self):
        # Low: a new DYN-* orphan id must come from max(existing DYN-NNN)+1, not
        # len(items)+1, so it does not collide with / leave gaps around existing.
        findings = {"findings": [{"id": "DYN-005", "title": "old dyn"}]}
        viols = [Violation(property="fresh bug")]
        result = update_findings_with_violations(findings, viols)
        assert result["findings"][-1]["id"] == "DYN-006"

    def test_sequential_orphans_still_start_at_001(self):
        findings = {"findings": []}
        viols = [Violation(property="a"), Violation(property="b")]
        result = update_findings_with_violations(findings, viols)
        assert [it["id"] for it in result["findings"]] == ["DYN-001", "DYN-002"]


class TestMalformedContainerGracefulDegradation1805:
    def test_empty_non_list_findings_coerced(self):
        # #1805: a malformed non-list "findings" must degrade gracefully, not
        # raise AttributeError on items.append(...). An *empty* one carries no
        # content, so coercing it loses nothing.
        findings = {"findings": {}}
        viols = [Violation(property="bug")]
        result = update_findings_with_violations(findings, viols)
        assert isinstance(result["findings"], list)
        assert result["findings"][0]["title"] == "bug"

    def test_non_empty_non_list_findings_are_never_overwritten(self):
        """#2361: coercing a NON-EMPTY non-list to [] and then writing the
        violation rows over it destroyed every manual finding — and the p5
        write-back persisted that with a plain write_text, bypassing Phase 4's
        atomic replace and its _refuse_to_overwrite backup, exiting 0 with no
        warning. Real content in an unrecognised shape is left for a human."""
        findings = {
            "meta": {"id": "findings"},
            "findings": {
                "F-001": {"title": "Reentrancy", "severity": "critical"},
                "F-002": {"title": "Rounding"},
            },
            "notes": "reviewer notes",
        }
        result = update_findings_with_violations(findings, [Violation(property="bug")])
        assert result["findings"] == {
            "F-001": {"title": "Reentrancy", "severity": "critical"},
            "F-002": {"title": "Rounding"},
        }
        assert result["notes"] == "reviewer notes"

    def test_bare_list_findings_json_does_not_crash(self):
        """#2359: `mcp_server._load_findings` documents and supports a bare-list
        findings.json, but both entrypoints passed it straight in and `.get` on
        a list raised — aborting the whole Phase-5 collection with no artifact
        written."""
        result = update_findings_with_violations(
            [{"id": "F-001", "title": "Reentrancy", "severity": "critical"}],
            [Violation(property="bug")],
        )
        assert isinstance(result["findings"], list)
        assert any(r.get("id") == "F-001" for r in result["findings"])

    def test_wholly_unparseable_findings_degrade(self):
        assert update_findings_with_violations("not-json", [Violation(property="b")]) == {
            "findings": [],
        }

    def test_invariants_non_list_coerced(self):
        untested = {"invariants": {"bad": 1}}
        result = update_untested_invariants(untested, {"x"}, [])
        assert isinstance(result["invariants"], list)


class TestScaffoldDedupPerInvariant1805:
    def test_multi_invariant_scaffold_dedups_per_invariant(self):
        # Low: a multi-invariant scaffold must dedup per-invariant and emit one
        # run per (untested) invariant, not a comma-joined blob that never matches.
        ws = {"handlerScaffolds": [
            {"contract": "Vault", "invariants": ["inv_a", "inv_b", "inv_c"],
             "scaffoldPath": "test/V.t.sol", "status": "generated"},
        ]}
        scanned = [SuiteRun(tool="forge", property="inv_b", result="pass")]
        runs, _ = carry_forward_workspace(ws, scanned)
        props = {r.property for r in runs}
        assert props == {"inv_a", "inv_c"}          # inv_b already tested → excluded
        assert all("," not in r.property for r in runs)  # no blob property

    def test_fully_tested_scaffold_not_emitted(self):
        ws = {"handlerScaffolds": [
            {"contract": "V", "invariants": ["inv_a", "inv_b"],
             "scaffoldPath": "test/V.t.sol", "status": "generated"},
        ]}
        scanned = [
            SuiteRun(tool="forge", property="inv_a", result="pass"),
            SuiteRun(tool="forge", property="inv_b", result="pass"),
        ]
        runs, _ = carry_forward_workspace(ws, scanned)
        assert [r for r in runs if r.tool == "foundry-invariant"] == []


class TestDetectFormatSequenceSubstring1805:
    def test_echidna_ce_containing_sequence_string_stays_echidna(self):
        # Low: an Echidna counterexample that merely CONTAINS the string
        # "sequence" (a call/arg value) must not be misrouted to medusa.
        data = [
            {"name": "prop_ordering", "status": "failed",
             "counterexample": [{"call": "commit", "arg": "sequence"}]},
        ]
        assert _detect_format(data) == "echidna"

    def test_real_medusa_sequence_object_still_medusa(self):
        data = [
            {"name": "inv_ok", "status": "passed"},
            {"name": "inv_broken", "status": "failed",
             "counterexample": {"sequence": ["flashLoan", "swap"]}},
        ]
        assert _detect_format(data) == "medusa"


class TestSkipOwnMedusaConfig1810:
    def test_medusa_config_skipped_but_results_still_detected(self, tmp_path):
        # #1810: 5B.2's own generated `medusa.json` config is structurally a
        # medusa "result" to _detect_format, so scan_result_files misdetected it
        # as a medusa result in the 5C path. It must be skipped by EXACT basename
        # — while a legitimately-named result file such as `medusa-results.json`
        # is still detected (a substring "medusa" skip would wrongly drop it).
        (tmp_path / "medusa.json").write_text(json.dumps(
            {"fuzzing": {"testLimit": 50000, "callSequenceLength": 100,
                         "corpusDirectory": "medusa-corpus"}}
        ))
        (tmp_path / "medusa-results.json").write_text(MEDUSA_JSON)
        found = scan_result_files(tmp_path)
        names = {p.name for p, _ in found}
        assert "medusa.json" not in names          # own config skipped
        assert "medusa-results.json" in names       # real result still detected


# ── Phase 5 review: 5C result-collection regressions ─────────────────────


class TestUndecidedRunsStayUntested2240:
    def test_timeout_and_error_are_not_counted_as_tested(self, tmp_path):
        # The "tested" set excluded only `inconclusive`, so a run the parsers
        # deliberately classified as `timeout` (budget exhausted) or `error`
        # (Medusa `not_started`, forge `Skipped`) still counted as tested and
        # its property was deleted from untested-invariants.json — the report
        # then showed 0 untested invariants when several were never decided.
        # (#2240)
        out = tmp_path / "out"
        (out / "p4_manual_review").mkdir(parents=True)
        (out / "p5_dynamic_analysis").mkdir(parents=True)
        (tmp_path / "echidna-run.json").write_text(json.dumps([
            {"name": "prop_totalSupplySolvent", "status": "timeout"},
            {"name": "prop_neverInsolvent", "status": "not_started"},
            {"name": "prop_decided", "status": "passed"},
        ]))
        untested = {"invariants": [
            {"property": "prop_totalSupplySolvent"},
            {"property": "prop_neverInsolvent"},
            {"property": "prop_decided"},
        ]}
        run_manual_dynamic_analysis(
            tmp_path, {}, untested_invariants=untested,
            output_dir=out / "p5_dynamic_analysis", scan_dirs=[tmp_path],
        )
        left = {i["property"] for i in untested["invariants"]}
        assert left == {"prop_totalSupplySolvent", "prop_neverInsolvent"}


class TestEchidnaCounterexample2291:
    def test_transactions_are_read_as_the_counterexample(self):
        # Echidna's `--format json` carries the failing call sequence under
        # `transactions`; only counterexample/reproducer were read, so a solved
        # property shipped a Violation with no reproduction sequence — precisely
        # the evidence a p6 PoC needs. (#2291)
        raw = json.dumps({"tests": [{
            "contract": "Vault",
            "name": "echidna_solvency",
            "status": "solved",
            "transactions": [{"call": "deposit(1000)"}, {"call": "withdraw(1001)"}],
        }]})
        runs, violations = parse_echidna_results(raw)
        assert len(violations) == 1
        assert "deposit(1000)" in violations[0].counterexample
        assert "withdraw(1001)" in violations[0].counterexample
        assert runs[0].counterexample == violations[0].counterexample

    def test_explicit_counterexample_still_wins(self):
        raw = json.dumps({"tests": [{
            "name": "echidna_x", "status": "solved",
            "counterexample": ["preferred"],
            "transactions": [{"call": "ignored()"}],
        }]})
        _, violations = parse_echidna_results(raw)
        assert "preferred" in violations[0].counterexample
        assert "ignored" not in violations[0].counterexample


class TestOutputDirConvention2290:
    def test_p4_feedback_resolves_from_either_convention(self, tmp_path):
        # Phase 5 split the convention: some tools get the audit-output root,
        # others the p5 directory. A caller following the "wrong" one resolved
        # the p4 feedback path from the wrong parent, and the write was then
        # silently skipped by the `if …parent.is_dir()` guard — the feedback
        # never landed and no error surfaced. (#2290)
        from audit_core.phase_inputs import audit_root, phase_output_dir

        root = tmp_path / "audit-output"
        p5 = root / "p5_dynamic_analysis"
        assert audit_root(root) == root
        assert audit_root(p5) == root
        assert phase_output_dir(root, "p4_manual_review") == root / "p4_manual_review"
        assert phase_output_dir(p5, "p4_manual_review") == root / "p4_manual_review"
        # and never double-nests its own phase directory
        assert phase_output_dir(p5, "p5_dynamic_analysis") == p5

    def test_findings_feedback_lands_when_given_the_root(self, tmp_path):
        out = tmp_path / "out"
        (out / "p4_manual_review").mkdir(parents=True)
        (out / "p5_dynamic_analysis").mkdir(parents=True)
        (tmp_path / "echidna-run.json").write_text(json.dumps(
            [{"name": "prop_solvent", "status": "solved"}]))
        run_manual_dynamic_analysis(
            tmp_path, {}, findings={"findings": []},
            output_dir=out, scan_dirs=[tmp_path],
        )
        written = json.loads(
            (out / "p4_manual_review" / "findings.json").read_text())
        assert [f["title"] for f in written["findings"]] == ["prop_solvent"]


class TestUntestedInvariantDescriptionKey2411:
    def test_p4_recorded_invariant_is_removed_once_phase_5_tests_it(self, tmp_path):
        # Phase 4's `add_untested_invariant` writes the invariant text into
        # `description` (UntestedInvariant has no `property` field), but the
        # removal predicate discriminated on `property or id` — so it fell
        # through to the synthetic `UI-00N` id and a Phase-4-recorded invariant
        # that Phase 5 went on to test was never removed, leaving the report
        # claiming untested coverage that had in fact been checked. (#2411)
        from audit_core.phases.p4_manual_review.manual_findings import (
            add_untested_invariant,
        )

        add_untested_invariant(
            tmp_path,
            description="totalSupply == sum(balances)",
            category="accounting",
        )
        untested = json.loads((tmp_path / "untested-invariants.json").read_text())
        assert untested["invariants"][0]["description"] == "totalSupply == sum(balances)"

        result = update_untested_invariants(
            untested, {"totalSupply == sum(balances)"}, [],
        )
        assert result["invariants"] == []

    def test_untested_description_survives_an_unrelated_run(self, tmp_path):
        # The converse guard: matching on `description` must not remove an
        # invariant Phase 5 never decided. (#2411)
        from audit_core.phases.p4_manual_review.manual_findings import (
            add_untested_invariant,
        )

        add_untested_invariant(tmp_path, description="fee <= 100")
        untested = json.loads((tmp_path / "untested-invariants.json").read_text())
        result = update_untested_invariants(untested, {"balance >= 0"}, [])
        assert [it["description"] for it in result["invariants"]] == ["fee <= 100"]

    def test_explicit_id_still_matches(self):
        # `id` stays an explicit-id match rather than a text fallback, so a run
        # keyed by the invariant id still clears its row. (#2411)
        untested = {"invariants": [{"id": "UI-001", "description": "no overflow"}]}
        result = update_untested_invariants(untested, {"ui-001"}, [])
        assert result["invariants"] == []

    def test_blank_text_and_blank_id_are_not_matched_by_a_blank_tested_entry(self):
        # An empty tested-property string must not sweep away every invariant
        # whose text/id happen to be blank — empty is not a verdict. (#2411)
        untested = {"invariants": [{"description": ""}, {"description": "x"}]}
        result = update_untested_invariants(untested, {"  "}, [])
        assert len(result["invariants"]) == 2


# ── generated invariant stubs are not property violations ──────────────────

class TestUnimplementedStubClassification:
    """`gen_invariants` emits `revert("invariant_<id> not implemented")` for any
    invariant it cannot encode. The revert is deliberate (an empty body would
    pass vacuously and be counted as *tested*), but it is not a property break —
    counting it as one produced fabricated high-severity violations."""

    @staticmethod
    def _raw(reason: str, status: str = "Failure") -> str:
        return json.dumps({"test/A.t.sol:Inv": {"test_results": {
            "invariant_x()": {
                "status": status, "reason": reason,
                "duration": {"secs": 0, "nanos": 1},
            }}}})

    def test_stub_revert_is_demoted_from_fail(self):
        runs = parse_forge_test_results(
            self._raw("invariant_econ_fee_bound not implemented"))
        assert runs[0].result == "unimplemented"

    def test_dash_suffixed_placeholder_also_matched(self):
        runs = parse_forge_test_results(
            self._raw("invariant acc-custody not implemented - encode the expression above"))
        assert runs[0].result == "unimplemented"

    def test_real_assertion_failure_still_fails(self):
        runs = parse_forge_test_results(self._raw("assertion failed: 1 != 2"))
        assert runs[0].result == "fail"

    def test_pass_unaffected(self):
        runs = parse_forge_test_results(self._raw("", status="Success"))
        assert runs[0].result == "pass"

    def test_unimplemented_counts_as_undecided(self):
        """So the invariant stays listed in untested-invariants.json rather than
        being dropped as if it had been verified."""
        from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
            _UNDECIDED_RESULTS,
        )
        assert "unimplemented" in _UNDECIDED_RESULTS


# ── #3425: the shared artefact is merged, not reset ─────────────────────────


class TestSiblingSummariesSurvive:
    """`gas_dos_test`, `fork_test`, `mutation_test` and `test_results` all write
    the same test-results.json, and `test_results` is the natural LAST call in
    the phase — so the default ordering guaranteed the loss. A reader of the
    final artefact saw `gasDosSummary: null` and concluded gas/DoS never ran.
    """

    def _merge(self, existing, result):
        from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
            preserve_sibling_summaries,
        )

        return preserve_sibling_summaries(existing, result)

    def test_a_computed_summary_is_kept(self):
        existing = {"gasDosSummary": {"hotspots": 3}, "forkSummary": {"n": 1}}
        merged = self._merge(existing, {"gasDosSummary": None, "testRuns": []})
        assert merged["gasDosSummary"] == {"hotspots": 3}
        assert merged["forkSummary"] == {"n": 1}
        assert merged["testRuns"] == []

    def test_a_fresh_value_wins_over_the_stale_one(self):
        merged = self._merge(
            {"mutationSummary": {"score": 0.0}},
            {"mutationSummary": {"score": 0.49}})
        assert merged["mutationSummary"] == {"score": 0.49}

    def test_no_prior_artefact_is_a_no_op(self):
        assert self._merge(None, {"testRuns": []}) == {"testRuns": []}
        assert self._merge("not a dict", {"a": 1}) == {"a": 1}

    def test_an_empty_prior_value_does_not_overwrite(self):
        merged = self._merge({"forkSummary": {}}, {"forkSummary": None})
        assert merged["forkSummary"] is None
