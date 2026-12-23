"""The handler revert-rate gate (AUDIT-211, AUDIT-INV-05)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import phase_closure
from audit_core.phases.p5_dynamic_analysis import handler_coverage as hc
from audit_core.phases.p5_dynamic_analysis import invariant_harness as ih
from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
    parse_forge_test_results,
    preserve_sibling_summaries,
    run_manual_dynamic_analysis,
)
from audit_core.render import render
from audit_core.runner import which

SUITE = "test/I.t.sol:Inv"


def forge_json(metrics: dict, logs: list[str] | None = None, status: str = "Success") -> str:
    return json.dumps({SUITE: {"test_results": {
        "invariant_x()": {
            "status": status, "reason": None, "counterexample": None,
            "decoded_logs": logs or [],
            "kind": {"Invariant": {
                "runs": 4, "calls": 80, "reverts": 0,
                "metrics": {f"test/I.t.sol:{k}": {"calls": c, "reverts": r, "discards": 0}
                            for k, (c, r) in metrics.items()}}}},
        "test_unit()": {"status": "Success", "kind": {"Unit": {"gas": 1}}},
    }}})


def graded(*args, **kw) -> dict:
    return hc.grade(hc.from_forge_json(forge_json(*args, **kw)))


class TestGrade:
    def test_a_handler_that_always_reverts_fails_the_campaign(self) -> None:
        out = graded({"H.a": (100, 100)})
        assert out["status"] == "fail"
        assert out["handlers"][0]["flag"] == "LOW_COVERAGE_HANDLER"
        assert out["vacuousCampaigns"] == [SUITE]

    @pytest.mark.parametrize(("reverts", "flag"), [(95, ""), (96, "LOW_COVERAGE_HANDLER")])
    def test_the_floor_is_five_percent(self, reverts: int, flag: str) -> None:
        assert graded({"H.a": (100, reverts)})["handlers"][0]["flag"] == flag

    def test_one_dead_handler_among_live_ones_is_partial(self) -> None:
        out = graded({"H.a": (100, 100), "H.b": (100, 0)})
        assert out["status"] == "partial"
        assert out["lowCoverage"] == [f"{SUITE}:H.a"]

    def test_a_swallowed_revert_is_counted_from_the_handlers_own_log(self) -> None:
        """forge reports 0 reverts for a handler with a try/catch."""
        out = graded({"H.a": (100, 0)}, [
            "audit-core:calls:H.a: 20", "audit-core:reverts:H.a: 20"])
        assert out["status"] == "fail"
        assert "handler-counters" in out["handlers"][0]["basis"]

    def test_nothing_measured_is_not_a_pass(self) -> None:
        assert hc.grade(hc.Coverage())["status"] == "not-measured"
        assert hc.grade(hc.from_forge_json("nonsense"))["status"] == "not-measured"

    def test_the_same_campaign_run_twice_is_counted_once(self) -> None:
        cov = hc.from_forge_json(forge_json({"H.a": (100, 0)}))
        cov.merge_missing(hc.from_forge_json(forge_json({"H.a": (100, 0)})))
        assert hc.grade(cov)["handlers"][0]["calls"] == 100


class TestResults:
    def _run(self, tmp_path: Path, raw: str) -> dict:
        (tmp_path / "scan").mkdir(exist_ok=True)
        (tmp_path / "scan" / "campaign.json").write_text(raw)
        return run_manual_dynamic_analysis(
            tmp_path, {}, scan_dirs=[tmp_path / "scan"], skip_tools=True).to_dict()

    def test_a_vacuous_pass_is_inconclusive_and_the_unit_test_is_not(
        self, tmp_path: Path,
    ) -> None:
        d = self._run(tmp_path, forge_json({"H.a": (50, 50)}))
        by = {r["property"]: r["result"] for r in d["testRuns"]}
        assert by == {"invariant_x()": "inconclusive", "test_unit()": "pass"}
        assert d["degraded"] and "COVERAGE GATE FAILED" in d["notes"]
        assert "LOW_COVERAGE_HANDLER" in render("test-results.json", d)

    def test_a_violation_from_a_vacuous_campaign_stays(self, tmp_path: Path) -> None:
        d = self._run(tmp_path, forge_json({"H.a": (50, 50)}, status="Failure"))
        assert len(d["violations"]) == 1

    def test_the_failed_gate_keeps_the_phase_open(self, tmp_path: Path) -> None:
        p5 = tmp_path / "p5_dynamic_analysis"
        p5.mkdir()
        for metrics, status in (({"H.a": (50, 50)}, "errored"), ({"H.a": (50, 0)}, "ran")):
            (p5 / "test-results.json").write_text(
                json.dumps({"handlerCoverage": graded(metrics)}))
            assert phase_closure.status_after_run("test_results", tmp_path) == status

    def test_a_rerun_that_passes_clears_only_its_own_degradation(self) -> None:
        old = {"degraded": True, "handlerCoverage": {"causedDegraded": True}}
        assert not preserve_sibling_summaries(old, {"degraded": False})["degraded"]
        old["undecidedLanes"] = [{"tool": "halmos", "reason": "absent"}]
        assert preserve_sibling_summaries(old, {"degraded": False})["degraded"]

    def test_logs_of_a_passing_test_are_not_a_counterexample(self) -> None:
        run = parse_forge_test_results(forge_json({"H.a": (1, 0)}, ["hello"]))[0]
        assert run.counterexample == ""


TARGET = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Vault {
    uint256 public total;
    bool public open;
    constructor(bool o) { open = o; }
    function deposit(uint256 amount) external { require(open, "closed"); total += amount; }
}
"""
#: The slice of forge-std the generated files use, so the test needs no checkout.
STD = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface Vm { function prank(address) external; function deal(address, uint256) external; }
contract Test {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    bool public IS_TEST = true;
    struct FuzzSelector { address addr; bytes4[] selectors; }
    address[] private _t; FuzzSelector[] private _s;
    event log_named_uint(string key, uint256 val);
    function targetContract(address a) internal { _t.push(a); }
    function targetSelector(FuzzSelector memory s) internal { _s.push(s); }
    function targetContracts() public view returns (address[] memory) { return _t; }
    function targetSelectors() public view returns (FuzzSelector[] memory) { return _s; }
    function bound(uint256 x, uint256 a, uint256 b) internal pure returns (uint256) {
        return a + (x % (b - a + 1));
    }
    function assertTrue(bool ok, string memory why) internal pure { require(ok, why); }
}
"""


@pytest.mark.skipif(not which("forge"), reason="needs forge")
@pytest.mark.parametrize(("ctor", "status"), [("true", "pass"), ("false", "fail")])
def test_the_generated_handler_reports_through_real_forge(
    tmp_path: Path, ctor: str, status: str,
) -> None:
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc="src"\ntest="test"\nlibs=["lib"]\n'
        "[invariant]\nruns=4\ndepth=16\n")
    for rel, text in (("src/Vault.sol", TARGET), ("lib/forge-std/src/Test.sol", STD)):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    ih.write_harness(
        tmp_path, "Vault", "../../src/Vault.sol",
        [ih.EntryPoint(name="deposit", param_types=("uint256",))],
        [ih.Invariant("sane", "target.total() >= 0", "always true")],
        constructor_params=("bool",), source_text=TARGET)
    suite = tmp_path / "test/audit-core/Invariants.t.sol"
    generated = suite.read_text()
    assert "new Vault(true)" in generated
    suite.write_text(generated.replace("new Vault(true)", f"new Vault({ctor})"))
    out = tmp_path / "audit-output" / "p5_dynamic_analysis"
    out.mkdir(parents=True)
    d = run_manual_dynamic_analysis(tmp_path, {}, output_dir=out).to_dict()
    gate = d["handlerCoverage"]
    assert gate["status"] == status, d
    assert [h["handler"] for h in gate["handlers"]] == ["Handler.h_deposit"]
    passes = {r["result"] for r in d["testRuns"] if "sane" in r["property"]}
    assert passes == {"pass" if status == "pass" else "inconclusive"}
