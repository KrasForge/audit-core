"""Cross-phase regressions from the audit-targets defect ledgers."""

import asyncio
import json
import os

import pytest

from audit_core import artifact_provenance as provenance
from audit_core.artifact_io import atomic_write_text
from audit_core.build_roots import compiler_allowed_paths, foundry_root_for_paths
from audit_core.phases.p3_automated_triage.dos_scan import find_dos_issues
from audit_core.phases.p3_automated_triage.effect_scan import find_effect_violations
from audit_core.phases.p3_automated_triage.proxy_scan import find_proxy_issues
from audit_core.phases.p4_manual_review.lane_convergence import build_convergence
from audit_core.phases.p5_dynamic_analysis.halmos_harness import run_halmos
from audit_core.phases.p6_exploit_development.economic_modeling import (
    calculate_attack_profitability,
)
from audit_core.phases.p8_reporting.report_proposals import apply_report_writeups
from audit_core.sol_scope import review_scope_reason
from audit_core.solidity_references import storage_references


@pytest.mark.parametrize("gap", ["__gap", "______gap", "__gap_Base"])
def test_proxy_gap_names_are_storage_reservations(gap):
    src = f"contract C is Initializable {{\n uint256 x;\n uint256[49] private {gap};\n }}"
    assert "missing-storage-gap" not in {i.shape for i in find_proxy_issues([("C.sol", src)])}


def test_local_gap_does_not_reserve_storage():
    src = "contract C is Initializable {\n uint256 x;\n function f() public { uint256 __gap; }\n }"
    assert "missing-storage-gap" in {i.shape for i in find_proxy_issues([("C.sol", src)])}


@pytest.mark.parametrize("bound", ["refs.length", "count"])
def test_storage_alias_loop_tracks_backing_array(bound):
    src = f"""contract C {{
        address[] holders;
        uint total;
        function f() external {{
            address[] storage refs = holders;
            uint count = refs.length;
            for (uint i; i < {bound}; i++) {{ total += 1; }}
        }}
    }}"""
    assert "unbounded-loop" in {i.shape for i in find_dos_issues([("C.sol", src)])}


def test_storage_resolution_preserves_scope_location_and_alias_chains():
    body = "T storage a = positions[id]; T storage b = a; T memory copy = a;"
    assert storage_references(body) == {"a": "positions[id]", "b": "positions[id]"}
    body = "{ T storage a = positions[id]; } loop(); T storage later = positions[0];"
    assert storage_references(body, body.index("loop")) == {}
    assert storage_references("T storage a = positions[id]; a = other;") == {}
    assert storage_references("T storage a = lookup();") == {}


@pytest.mark.parametrize("mutability,expected", [("view", False), ("pure", False), ("", True)])
def test_effects_use_interface_callee_mutability(mutability, expected):
    source = f"""interface IOracle {{ function peek() external {mutability} returns(uint); }}
    contract C {{
        IOracle oracle;
        uint value;
        function f() external {{
            value = oracle.peek();
        }}
    }}"""
    assert bool(find_effect_violations([("C.sol", source)])) is expected


def test_local_address_function_call_has_interaction_effect():
    source = """contract C { uint done;
        function f(address proxyAddress, bytes memory data) external {
            proxyAddress.functionCall(data);
            done = 1;
        }
    }"""
    assert find_effect_violations([("C.sol", source)])


@pytest.mark.parametrize("key", ["file", "path", "sourcePath", "entryPoint", "target"])
def test_every_queue_path_field_obeys_scope(key):
    scope = {"inScope": ["src/"], "outOfScope": ["src/excluded/"]}
    assert review_scope_reason({key: "src/excluded/C.sol:42::f()"}, scope)
    assert not review_scope_reason({key: "src/C.sol:42::f()"}, scope)
    assert not review_scope_reason({key: "semantic entry point"}, scope)


def test_planning_filters_entry_points_and_late_dos_intake(tmp_path, monkeypatch):
    from audit_core.models import ReviewQueueEntry
    from audit_core.phases.p2_threat_modeling import review_planning as planning

    monkeypatch.setattr(planning, "_detect_dos_vectors", lambda *args: [
        ReviewQueueEntry(entryPoint="vendor/D.sol::batch", priority=1)])
    surface = {"attackSurface": [
        {"target": "withdraw", "file": "vendor/V.sol"},
        {"target": "deposit", "file": "src/C.sol"}]}
    result = planning.run_review_planning(
        tmp_path, {}, {}, surface, {}, scope={"inScope": ["src/"]}, skip_tools=True)
    assert [entry.entryPoint for entry in result.reviewQueue] == ["deposit"]
    assert "excluded" in result.notes


def test_allocator_filters_scope_before_spending_the_budget():
    from audit_core.phases.p2_threat_modeling.review_allocation import build_allocation

    model = {"reviewQueue": [
        {"entryPoint": "vendor/V.sol::withdraw", "priority": 1},
        {"entryPoint": "src/C.sol::deposit", "priority": 2}]}
    result = build_allocation(model, budget_hours=40, scope={"inScope": ["src/"]})
    assert [entry.entryPoint for entry in result.allocations] == ["src/C.sol::deposit"]


def test_cli_receipt_records_scope_consumed_by_allocation(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
    output = tmp_path / "output"
    scope = output / "p0_scoping/scope.json"
    scope.parent.mkdir(parents=True)
    scope.write_text(json.dumps({"inScope": ["src/"]}))
    model = output / "p2_threat_modeling/threat-model.json"
    model.parent.mkdir()
    model.write_text(json.dumps({"reviewQueue": [
        {"entryPoint": "src/C.sol::deposit", "priority": 1}]}))
    monkeypatch.setattr(sys, "argv", ["audit-core", "review-allocation", str(repo),
                                     "--output-dir", str(output)])
    main()
    receipt = provenance.load_receipts(output)["p2_threat_modeling/review-allocation.json"]
    assert {str(scope), str(model)} <= receipt["inputs"].keys()
    assert provenance.stale_receipts(output) == {}


@pytest.mark.parametrize("origin", ["missing", "shared-discovery", "shared-brief", "separate"])
def test_lane_labels_do_not_manufacture_corroboration(origin):
    rows = [{"id": f"F-{i}", "lane": f"lane-{i}", "file": "C.sol", "line": 10,
             "title": "Wrong asset payout", "severity": "High"} for i in range(3)]
    for i, row in enumerate(rows):
        if origin != "missing":
            row["discoveryId"] = "same" if origin == "shared-discovery" else f"run-{i}"
        if origin == "shared-brief":
            row["briefId"] = "same preliminary finding"
    result = build_convergence(rows)
    assert result["summary"]["independentLanes"] is (origin == "separate")
    assert result["queue"][0]["action"] == ("promote" if origin == "separate" else "refute")


def test_non_eth_chain_requires_its_own_price_and_uses_measured_gas():
    prep = {"candidates": [{"id": "C-1", "suggestedClassification": "theft",
                             "privilegeFlag": "untrusted", "gasUsed": 100000}]}
    scope = {"chains": [{"chainId": 43114, "nativeCurrency": {"symbol": "AVAX"}}],
             "economics": {"custodiedValueUsd": 10000000}}
    row = calculate_attack_profitability(prep, {}, scope).results[0]
    assert row.costs.gasCostUsd == "unknown"
    assert row.economicSeverity == "undetermined"
    scope["chains"][0]["nativeTokenPriceUsd"] = 20
    row = calculate_attack_profitability(prep, {}, scope).results[0]
    assert row.costs.gasCostUsd == "$0.05"
    assert row.economicSeverity != "undetermined"
    assert "100000 (candidate measurement)" in row.notes


def test_multi_chain_cost_requires_candidate_chain_attribution():
    from audit_core.phases.p6_exploit_development.economic_modeling import _native_price

    scope = {"chains": [{"chainId": 1}, {"chainId": 43114, "nativeToken": "AVAX",
                                        "nativeTokenPriceUsd": 20}]}
    assert _native_price(scope, {}, {})[0] is None
    assert _native_price(scope, {"chainId": 43114}, {}) == (20, "AVAX")


def test_stale_report_task_cannot_follow_a_renumbered_finding(tmp_path):
    (tmp_path / "report-writeup-tasks.json").write_text(json.dumps({"tasks": [
        {"id": "H-01", "context": {"sourceId": "F-old"}}]}))
    report = {"findings": [{"id": "H-01", "sourceId": "F-new", "description": ""}]}
    result = apply_report_writeups(report, [{"id": "H-01", "description": "old prose"}],
                                   output_dir=tmp_path)
    assert result["report"]["findings"][0]["description"] == ""
    assert "source identity changed" in result["apply"]["skipped"][0]["reason"]


def test_nested_foundry_root_is_resolved_from_harness_paths(tmp_path):
    for name in ("accounts", "lending"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "foundry.toml").touch()
    root, why = foundry_root_for_paths(tmp_path, ["lending/test/Invariant.t.sol"])
    assert root == tmp_path / "lending" and not why
    root, why = foundry_root_for_paths(tmp_path, [])
    assert root is None and "one Foundry build root" in why


def test_compiler_allows_real_symlink_destination(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    package = tmp_path / "store" / "pkg"
    package.mkdir(parents=True)
    (root / "dependency").symlink_to(package, target_is_directory=True)
    assert package in compiler_allowed_paths(root, ["context:@pkg/=dependency/"])


def test_skipped_halmos_never_writes_harness(tmp_path):
    (tmp_path / "foundry.toml").touch()
    before = set(tmp_path.rglob("*"))
    result = run_halmos(tmp_path, skip_tools=True)
    assert result["skippedReason"]
    assert set(tmp_path.rglob("*")) == before


def _produce(root, output, inputs):
    provenance.begin_run("test-producer")
    try:
        for path in inputs:
            provenance.observe_read(path, path.read_text())
        atomic_write_text(root / output, "{}")
    finally:
        provenance.end_run()


def test_receipts_detect_content_changes_even_with_preserved_mtime(tmp_path):
    source = tmp_path / "p0_scoping/scope.json"
    source.parent.mkdir()
    source.write_text("{\"version\": 1}")
    first = "p1_fingerprinting/first.json"
    second = "p2_threat_modeling/second.json"
    _produce(tmp_path, first, [source])
    _produce(tmp_path, second, [tmp_path / first])
    assert provenance.stale_receipts(tmp_path) == {}
    stat = source.stat()
    source.write_text("{\"version\": 2}")
    os.utime(source, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    assert {first, second} <= provenance.stale_receipts(tmp_path).keys()
    _produce(tmp_path, first, [source])
    _produce(tmp_path, second, [tmp_path / first])
    assert provenance.stale_receipts(tmp_path) == {}


def test_invalidation_closure_is_transitive_and_cycle_safe():
    assert provenance.invalidation_closure(["a"], {"a": {"b"}, "b": {"a", "c"}}) == {"a", "b", "c"}


def test_concurrent_producers_keep_separate_input_receipts(tmp_path):
    async def producer(i):
        source = tmp_path / f"input-{i}.json"
        source.write_text("{}")
        provenance.begin_run(str(i))
        try:
            provenance.observe_read(source, source.read_text())
            await asyncio.sleep(0)
            atomic_write_text(tmp_path / f"p1_fingerprinting/output-{i}.json", "{}")
        finally:
            provenance.end_run()

    async def main():
        await asyncio.gather(producer(1), producer(2))

    asyncio.run(main())
    receipts = provenance.load_receipts(tmp_path)
    for i in (1, 2):
        assert set(receipts[f"p1_fingerprinting/output-{i}.json"]["inputs"]) == {
            str(tmp_path / f"input-{i}.json")}


def test_corrupt_provenance_cannot_be_read_as_fresh(tmp_path):
    (tmp_path / provenance.MANIFEST).write_text("{corrupt")
    assert "cannot verify" in provenance.stale_receipts(tmp_path)[provenance.MANIFEST]


def test_errored_tool_is_attempted_but_does_not_close_phase():
    from audit_core.phase_closure import _phase_closure

    result = _phase_closure({"runs": {"scope_recon": {"status": "errored"}}}, "p0")
    row = result.to_dict()
    assert row["attempted"] == 1
    assert row["errored"] == ["scope_recon"]
    assert "scope_recon" not in row["neverRun"]
    assert "scope_recon" in result.open_tools
    assert result.started


def test_deferred_framework_defect_remains_visible_without_a_fake_fix(tmp_path):
    from audit_core.tool_defects import ToolDefect, record_defect, update_rerun, validation_issues

    record_defect(tmp_path, ToolDefect(tool="smtcheck", symptom="wrong output",
                                     diagnosis="reproduced", repairStatus="deferred"))
    issues = validation_issues(tmp_path)
    assert not any(severity == "error" for severity, _ in issues)
    assert any("deferred" in message for _, message in issues)
    updated = update_rerun(tmp_path, 0, rerun="clean", rerun_via="cli",
                           files_changed=["smtchecker.py"], regression_test="test_smt")
    assert updated["repairStatus"] == "fixed"
    assert validation_issues(tmp_path) == []


def test_invalidated_artifact_existence_does_not_prove_regeneration(tmp_path):
    from audit_core.tool_defects import ToolDefect, record_defect, validation_issues

    output = tmp_path / "p1_fingerprinting/first.json"
    output.parent.mkdir()
    output.write_text("{}")
    os.utime(output, (1, 1))
    record_defect(tmp_path, ToolDefect(
        tool="surface_scan", filesChanged=["scan.py"], regressionTest="test_scan",
        rerun="clean", rerunVia="cli", at="2026-01-01T00:00:00Z",
        artifactsInvalidated=[str(output.relative_to(tmp_path))]))
    assert any(severity == "error" and "is stale" in message
               for severity, message in validation_issues(tmp_path))


def test_solc_uses_bounded_runner_and_real_import_paths(tmp_path, monkeypatch):
    import subprocess

    from audit_core.phases.p5_dynamic_analysis.smtchecker import _run_solc

    calls = []

    def run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, "{}", "")

    monkeypatch.setattr("audit_core.runner.run", run)
    payload = json.dumps({"settings": {"remappings": ["pkg/=../store/"]}})
    _run_solc("solc", payload, tmp_path, 10)
    cmd, options = calls[0]
    assert str((tmp_path / "../store").resolve()) in cmd[-1]
    assert options["input_text"] == payload
    assert options["memory_mb"] == 2048 and options["timeout"] == 10


def test_onchain_list_context_cannot_cross_arbitrary_prose_to_unmask_a_key():
    from audit_core.redact import redact

    public_hash, secret = "0x" + "12ab" * 16, "0x" + "98cd" * 16
    text = f"transactions `{public_hash}` (operator secret) and `{secret}`"
    redacted = str(redact(text))
    assert public_hash in redacted
    assert secret not in redacted
    assert "[REDACTED]" in redacted
