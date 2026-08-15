"""Tests for the Phase 5.11 dynamic gas & DoS testing pass."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from audit_core.phases.p5_dynamic_analysis import gas_dos_testing as gdt
from audit_core.phases.p5_dynamic_analysis.gas_dos_testing import run_gas_dos_testing
from audit_core.render import render

_EXTERNAL_CALL_IN_LOOP = """\
pragma solidity ^0.8.0;
contract Payouts {
    address[] public recipients;
    function addRecipient(address r) external { recipients.push(r); }
    function payAll() external {
        for (uint256 i = 0; i < recipients.length; i++) {
            payable(recipients[i]).transfer(1 ether);
        }
    }
}
"""


def _repo(tmp_path: Path, body: str = _EXTERNAL_CALL_IN_LOOP, rel: str = "src/P.sol") -> Path:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body)
    return tmp_path


def _no_tools(monkeypatch) -> None:
    monkeypatch.setattr(gdt.runner, "which", lambda name: False)


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj))


def test_a_scope_miss_that_excludes_everything_is_loud(tmp_path, monkeypatch):
    """Regression for #3698: the second copy of the silent-zero shape.

    `mutation_testing` and this pass share one scope selector, so a
    `scope.inScope` that names a layout the tree does not have zeroes BOTH of
    them, and a 0-hotspot result reads as a clean tree rather than as "I could
    not see any of your files".
    """
    _no_tools(monkeypatch)
    repo = _repo(tmp_path)
    res = run_gas_dos_testing(
        repo, scope={"inScope": ["contracts/P.sol"]}, skip_tools=True)
    assert res["filesAnalyzed"] == 0
    assert res["hotspots"] == []
    assert "SAW NO IN-SCOPE SOLIDITY" in res["notes"]

    # The same tree, in scope, still reports its hotspots and says nothing of
    # the kind.
    seen = run_gas_dos_testing(
        repo, scope={"inScope": ["src/P.sol"]}, skip_tools=True)
    assert seen["hotspots"]
    assert "SAW NO IN-SCOPE SOLIDITY" not in seen["notes"]


def test_external_call_in_loop_is_high(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    res = run_gas_dos_testing(_repo(tmp_path), skip_tools=True)
    kinds = {h["kind"] for h in res["hotspots"]}
    assert "external-call-in-loop" in kinds
    call_hot = next(h for h in res["hotspots"] if h["kind"] == "external-call-in-loop")
    assert call_hot["severity"] == "high"
    assert call_hot["growthClass"] == "O(n)-user"  # recipients is caller-growable
    assert call_hot["function"] == "payAll"


def test_uncapped_growth_flagged(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    res = run_gas_dos_testing(_repo(tmp_path), skip_tools=True)
    assert any(h["kind"] == "unbounded-growth" for h in res["hotspots"])


def test_storage_write_in_loop_medium(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    body = (
        "pragma solidity ^0.8.0;\n"
        "contract S {\n"
        "    uint256[] public data;\n"
        "    function fill(uint256 n) external {\n"
        "        for (uint256 i = 0; i < n; i++) {\n"
        "            data[i] = i;\n"
        "        }\n"
        "    }\n}\n"
    )
    res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
    kinds = {h["kind"] for h in res["hotspots"]}
    assert "storage-write-in-loop" in kinds


def test_bounded_loop_not_flagged(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    body = (
        "pragma solidity ^0.8.0;\n"
        "contract B {\n"
        "    function sum() external pure returns (uint256 s) {\n"
        "        for (uint256 i = 0; i < 8; i++) { s += i; }\n"
        "    }\n}\n"
    )
    res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
    # A constant-bound loop with no external call / storage write is not a hotspot.
    assert res["hotspots"] == []
    assert res["status"] == "planned"


def test_caller_supplied_array_is_batch_array_dos(tmp_path, monkeypatch):
    # A loop bounded by a caller-supplied array's .length is the classic
    # batch-array griefing DoS even with no external call / storage write.
    _no_tools(monkeypatch)
    body = (
        "pragma solidity ^0.8.0;\n"
        "contract Batch {\n"
        "    function process(uint256[] calldata users) external pure returns (uint256 t) {\n"
        "        for (uint256 i = 0; i < users.length; i++) { t += users[i]; }\n"
        "    }\n}\n"
    )
    res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
    hot = next(
        (h for h in res["hotspots"] if h["function"] == "process"), None
    )
    assert hot is not None, "caller-supplied array loop must be flagged"
    assert hot["kind"] == "unbounded-loop"
    assert hot["growthClass"] == "O(n)-user"


def test_fixed_size_array_param_not_over_flagged(tmp_path, monkeypatch):
    # A fixed-size array param (`uint256[8]`) has a constant .length — not a
    # caller-controlled bound, so it must not be flagged.
    _no_tools(monkeypatch)
    body = (
        "pragma solidity ^0.8.0;\n"
        "contract Fixed {\n"
        "    function sum(uint256[8] calldata xs) external pure returns (uint256 t) {\n"
        "        for (uint256 i = 0; i < xs.length; i++) { t += xs[i]; }\n"
        "    }\n}\n"
    )
    res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
    assert res["hotspots"] == []


def test_harness_scaffold_written(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    out = tmp_path / "out"
    res = run_gas_dos_testing(_repo(tmp_path), output_dir=out, skip_tools=True)
    # Relative to the audit-output root, not an absolute local path: the fully
    # resolved path leaked the auditor's directory layout (and the client name
    # in it) into an artefact p8 assembles into client-facing output. (#2339)
    rel = res["harnessScaffoldPath"]
    assert not Path(rel).is_absolute()
    assert rel == "p5_dynamic_analysis/gas-harness/GasScaling.t.sol"
    path = out / rel
    assert path.is_file()
    code = path.read_text()
    assert "GasScaling" in code and "gasleft()" in code


def test_curve_fold_projects_threshold(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    out = tmp_path / "out"
    p5 = out / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    (p5 / "gas-curves.json").write_text(json.dumps({
        "curves": [{
            "hotspotId": "G0001", "function": "payAll",
            "points": [
                {"inputSize": 1, "gasUsed": 40000},
                {"inputSize": 256, "gasUsed": 9000000},
                {"inputSize": 1024, "gasUsed": 20000000},
            ],
        }]
    }))
    res = run_gas_dos_testing(
        _repo(tmp_path), output_dir=out, skip_tools=True, block_gas_limit=30_000_000,
    )
    assert res["status"] == "run"
    sr = res["scalingResults"][0]
    # gate = 15M; first point >= 15M is inputSize 1024.
    assert sr["crossesLimitAt"] == 1024


def test_gas_regression_flags_increase_not_equal_or_decrease(tmp_path, monkeypatch):
    # Lock-in for doc 5.11 §11.2 (test-type #1): a current per-function gas
    # figure above the committed baseline (beyond tolerance) is a regression;
    # equal or lower gas is not.
    _no_tools(monkeypatch)
    out = tmp_path / "out"
    p5 = out / "p5_dynamic_analysis"
    _write_json(p5 / "gas-snapshot.json", {"functions": {
        "up": 50000, "flat": 40000, "down": 30000,
    }})
    _write_json(p5 / "gas-baseline.json", {"functions": {
        "up": 40000, "flat": 40000, "down": 40000,
    }})
    res = run_gas_dos_testing(_repo(tmp_path), output_dir=out, skip_tools=True)
    reg = res["gasRegression"]
    assert reg["status"] == "compared"
    by_fn = {e["function"]: e for e in reg["entries"]}
    assert by_fn["up"]["regressed"], "gas increase over tolerance must be flagged"
    assert not by_fn["flat"]["regressed"], "equal gas is not a regression"
    assert not by_fn["down"]["regressed"], "lower gas is not a regression"
    assert reg["regressions"] == 1
    assert by_fn["up"]["deltaGas"] == 10000


def test_gas_regression_no_baseline_records_without_false_positive(tmp_path, monkeypatch):
    # No committed baseline: the first run records current gas and flags nothing.
    _no_tools(monkeypatch)
    out = tmp_path / "out"
    _write_json(
        out / "p5_dynamic_analysis" / "gas-snapshot.json",
        {"functions": {"settle": 999999}},
    )
    res = run_gas_dos_testing(_repo(tmp_path), output_dir=out, skip_tools=True)
    reg = res["gasRegression"]
    assert reg["status"] == "recorded"
    assert reg["regressions"] == 0
    assert all(not e["regressed"] for e in reg["entries"])


def test_gas_regression_none_when_no_snapshot(tmp_path, monkeypatch):
    # No current snapshot at all: nothing to record or compare.
    _no_tools(monkeypatch)
    res = run_gas_dos_testing(_repo(tmp_path), skip_tools=True)
    assert res["gasRegression"]["status"] == "none"
    assert res["gasRegression"]["entries"] == []


def test_gas_regression_reads_native_gas_snapshot_baseline(tmp_path, monkeypatch):
    # The committed baseline can be Foundry's native `.gas-snapshot` at repo root.
    _no_tools(monkeypatch)
    repo = _repo(tmp_path)
    (repo / ".gas-snapshot").write_text("PayoutsTest:test_pay() (gas: 40000)\n")
    out = tmp_path / "out"
    _write_json(
        out / "p5_dynamic_analysis" / "gas-snapshot.json",
        {"functions": {"PayoutsTest:test_pay()": 60000}},
    )
    reg = run_gas_dos_testing(repo, output_dir=out, skip_tools=True)["gasRegression"]
    assert reg["status"] == "compared"
    assert reg["regressions"] == 1


def test_skip_tools_never_invokes_forge(tmp_path, monkeypatch):
    calls: list = []
    monkeypatch.setattr(gdt.runner, "which", lambda name: True)
    monkeypatch.setattr(gdt.runner, "run", lambda *a, **k: calls.append(a))
    res = run_gas_dos_testing(_repo(tmp_path), skip_tools=True)
    assert calls == []
    assert res["toolInvoked"] is False


def test_render_markdown(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    res = run_gas_dos_testing(_repo(tmp_path), skip_tools=True)
    md = render("gas-dos.json", res)
    assert "# Dynamic Gas & DoS Testing" in md
    assert "Hotspots" in md


def test_cli_gas_dos_test(tmp_path, monkeypatch):
    from audit_core.cli import main

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(gdt.runner, "which", lambda name: False)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "gas-dos-test", str(repo), "--output-dir", str(out),
         "--skip-tools", "--markdown"],
    )
    main()
    artefact = out / "p5_dynamic_analysis" / "gas-dos.json"
    assert artefact.is_file()
    data = json.loads(artefact.read_text())
    assert any(h["kind"] == "external-call-in-loop" for h in data["hotspots"])
    assert (out / "p5_dynamic_analysis" / "gas-dos.md").is_file()


def test_artefact_passes_validate(tmp_path, monkeypatch):
    from audit_core.validate import validate_audit_output

    _no_tools(monkeypatch)
    out = tmp_path / "out"
    p5 = out / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    res = run_gas_dos_testing(_repo(tmp_path), output_dir=out, skip_tools=True)
    (p5 / "gas-dos.json").write_text(json.dumps(res, indent=2))
    report = validate_audit_output(out)
    bad = [
        i for i in report["issues"]
        if i["artefact"].endswith("gas-dos.json") and i["severity"] == "error"
    ]
    assert bad == []


# ── heuristic-precision regressions (#1829) ──────────────────────────────


def test_braceless_loop_body_finds_external_call(tmp_path, monkeypatch):
    # #1829 Low-Medium: a braceless loop body (`for (...) call();`) must be
    # scanned up to the next `;`, not the next `{` (an unrelated later block).
    # The external call in the real single-statement body must be detected.
    _no_tools(monkeypatch)
    body = (
        "pragma solidity ^0.8.0;\n"
        "contract P {\n"
        "    address[] public recipients;\n"
        "    function addR(address r) external { recipients.push(r); }\n"
        "    function payAll() external {\n"
        "        for (uint256 i = 0; i < recipients.length; i++)\n"
        "            payable(recipients[i]).transfer(1 ether);\n"
        "    }\n"
        "    function noop() external { uint256 x = 1; }\n"
        "}\n"
    )
    res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
    call_hot = next(
        (h for h in res["hotspots"] if h["kind"] == "external-call-in-loop"), None
    )
    assert call_hot is not None, "braceless external-call-in-loop must be flagged"
    assert call_hot["severity"] == "high"
    assert call_hot["function"] == "payAll"
    assert call_hot["growthClass"] == "O(n)-user"


def test_numeric_cap_beats_length_heuristic(tmp_path, monkeypatch):
    # #1829 Low: a loop `i < arr.length && i < 100` is capped at 100 — a
    # constant upper bound — and must not be flagged as an unbounded loop.
    _no_tools(monkeypatch)
    assert gdt._growth_class(
        "uint256 i = 0; i < data.length && i < 100; i++", {"data"}
    ) == "O(1)"
    body = (
        "pragma solidity ^0.8.0;\n"
        "contract Capped {\n"
        "    uint256[] public data;\n"
        "    function sum() external view returns (uint256 s) {\n"
        "        for (uint256 i = 0; i < data.length && i < 100; i++) {\n"
        "            s += data[i];\n"
        "        }\n"
        "    }\n}\n"
    )
    res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
    assert not any(h["kind"] == "unbounded-loop" for h in res["hotspots"])
    # A decreasing `.length` loop (`i > 0`) still scales with input.
    assert gdt._growth_class(
        "uint256 i = data.length; i > 0; i--", {"data"}
    ) == "O(n)-user"


def test_length_cap_is_scoped_per_array(tmp_path, monkeypatch):
    # #1829 Low: a `require(capped.length ...)` must not suppress the
    # unbounded-growth hotspot for a *different*, genuinely uncapped array.
    _no_tools(monkeypatch)
    body = (
        "pragma solidity ^0.8.0;\n"
        "contract Two {\n"
        "    uint256[] public capped;\n"
        "    uint256[] public loose;\n"
        "    function addCapped(uint256 x) external {\n"
        "        require(capped.length < 10, \"full\");\n"
        "        capped.push(x);\n"
        "    }\n"
        "    function addLoose(uint256 x) external { loose.push(x); }\n"
        "}\n"
    )
    res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
    growth = [h for h in res["hotspots"] if h["kind"] == "unbounded-growth"]
    funcs = {h["function"] for h in growth}
    assert "addLoose" in funcs, "uncapped array must still be flagged"
    assert "addCapped" not in funcs, "array with its own length cap is suppressed"


def test_load_curves_uses_minimal_crossing_input(tmp_path, monkeypatch):
    # #1829 Low: `crossesLimitAt` must be the smallest input size that crosses
    # the gate, even when the interchange file lists points out of order.
    _no_tools(monkeypatch)
    out = tmp_path / "out"
    p5 = out / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    (p5 / "gas-curves.json").write_text(json.dumps({
        "curves": [{
            "hotspotId": "G0001", "function": "payAll",
            "points": [
                {"inputSize": 1024, "gasUsed": 20000000},
                {"inputSize": 1, "gasUsed": 40000},
                {"inputSize": 256, "gasUsed": 16000000},
            ],
        }]
    }))
    res = run_gas_dos_testing(
        _repo(tmp_path), output_dir=out, skip_tools=True, block_gas_limit=30_000_000,
    )
    sr = res["scalingResults"][0]
    # gate = 15M; sorted, the first point >= 15M is inputSize 256, not 1024.
    assert sr["crossesLimitAt"] == 256


# ── fold into test-results (#1277) ───────────────────────────────────────


def test_fold_into_test_results_sets_gas_dos_summary(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    res = run_gas_dos_testing(_repo(tmp_path), skip_tools=True)
    folded = gdt.fold_into_test_results(None, res)
    summary = folded["gasDosSummary"]
    assert summary is not None
    assert summary["hotspotCount"] == len(res["hotspots"])
    assert any(
        h["kind"] == "external-call-in-loop" for h in summary["topHotspots"])


def test_fold_into_test_results_absent_is_noop():
    existing = {"testRuns": [], "gasDosSummary": None}
    assert gdt.fold_into_test_results(existing, {}) == existing


def test_cli_gas_dos_test_folds_into_test_results(tmp_path, monkeypatch):
    from audit_core.cli import main

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(gdt.runner, "which", lambda name: False)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "gas-dos-test", str(repo), "--output-dir", str(out),
         "--skip-tools"],
    )
    main()
    tr = json.loads(
        (out / "p5_dynamic_analysis" / "test-results.json").read_text())
    assert tr["gasDosSummary"]["hotspotCount"] >= 1


# ── Phase 5 review: gas/DoS regressions ──────────────────────────────────


class TestScannerFalsePositives:
    def test_commented_out_loop_is_not_a_hotspot(self, tmp_path):
        # `_scan_file` ran the loop / external-call / storage-write patterns over
        # raw source, so a commented-out design note produced a high-severity
        # external-call-in-loop hotspot with the push-payment-DoS rationale,
        # ranked first in gas-dos.json — and `_enclosing_function` attributed it
        # to whatever function last appeared, possibly a `view`. (#2263)
        body = (
            "contract C {\n"
            "    address[] public queue;\n"
            "    // for (uint256 i = 0; i < queue.length; i++) "
            "{ payable(queue[i]).transfer(1); }\n"
            "    /* while (true) { msg.sender.call(\"\"); } */\n"
            "    function len() external view returns (uint256) "
            "{ return queue.length; }\n"
            "}\n"
        )
        res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
        assert res["hotspots"] == []

    def test_memory_array_write_is_not_a_storage_write(self, tmp_path):
        # `_STORAGE_WRITE` matched any indexed assignment, so the idiomatic
        # map-over-calldata over a locally allocated `memory` array was reported
        # as "storage write per iteration" — and, because that branch sits ahead
        # of the unbounded-loop one, it masked the real concern. (#2304)
        body = (
            "contract C {\n"
            "    function double(uint256[] calldata xs) external pure "
            "returns (uint256[] memory) {\n"
            "        uint256[] memory out = new uint256[](xs.length);\n"
            "        for (uint256 i = 0; i < xs.length; i++) "
            "{ out[i] = xs[i] * 2; }\n"
            "        return out;\n"
            "    }\n"
            "}\n"
        )
        res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
        kinds = [h["kind"] for h in res["hotspots"]]
        assert "storage-write-in-loop" not in kinds
        # the real (caller-growable) concern is reported instead
        assert kinds == ["unbounded-loop"]

    def test_real_storage_write_in_loop_is_still_flagged(self, tmp_path):
        body = (
            "contract C {\n"
            "    mapping(uint256 => uint256) public bal;\n"
            "    function pay(uint256[] calldata xs) external {\n"
            "        for (uint256 i = 0; i < xs.length; i++) { bal[i] = xs[i]; }\n"
            "    }\n"
            "}\n"
        )
        res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
        assert [h["kind"] for h in res["hotspots"]] == ["storage-write-in-loop"]

    def test_internal_only_push_is_not_attacker_growable(self, tmp_path):
        # `has_public` was true if the FILE contained any public/external
        # function — not the one performing the push — while the rationale
        # asserted "grown by a public/external function … an attacker can
        # inflate it". (#2307)
        body = (
            "contract C {\n"
            "    address[] public queue;\n"
            "    function view1() external view returns (uint256) "
            "{ return queue.length; }\n"
            "    function _enqueue(address u) internal { queue.push(u); }\n"
            "}\n"
        )
        res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
        assert [h["kind"] for h in res["hotspots"]] == []

    def test_externally_reachable_push_is_still_flagged(self, tmp_path):
        body = (
            "contract C {\n"
            "    address[] public queue;\n"
            "    function enqueue(address u) external { queue.push(u); }\n"
            "}\n"
        )
        res = run_gas_dos_testing(_repo(tmp_path, body=body), skip_tools=True)
        assert [h["kind"] for h in res["hotspots"]] == ["unbounded-growth"]


class TestHarnessNamesAreUnique2305:
    def test_same_function_and_line_in_two_files(self, tmp_path):
        # `test_gasScaling_{function}_{line}` omitted the file, so two hotspots
        # in different files sharing a function name and line number produced
        # two identically-named functions in one contract and the harness failed
        # to compile. (#2305)
        from audit_core.models import GasHotspot

        code = gdt._harness([
            GasHotspot(file="src/A.sol", line=42, function="distribute",
                       kind="unbounded-loop", growthClass="O(n)-user"),
            GasHotspot(file="src/B.sol", line=42, function="distribute",
                       kind="unbounded-loop", growthClass="O(n)-user"),
        ])
        names = re.findall(r"function (test_gasScaling_\w+)\(", code)
        assert len(names) == len(set(names)) == 2


class TestCurveLoading:
    def _curves(self, tmp_path, payload):
        out = tmp_path / "out"
        (out / "p5_dynamic_analysis").mkdir(parents=True)
        (out / "p5_dynamic_analysis" / "gas-curves.json").write_text(
            json.dumps(payload))
        return run_gas_dos_testing(_repo(tmp_path), output_dir=out, skip_tools=True)

    def test_null_point_degrades_instead_of_crashing(self, tmp_path):
        # The int() coercions sat outside the json.loads try/except, so a null
        # field raised straight out of run_gas_dos_testing and aborted the whole
        # gas-DoS tool. (#2303)
        res = self._curves(tmp_path, {"curves": [{
            "function": "f",
            "points": [{"inputSize": None, "gasUsed": 1},
                       {"inputSize": 8, "gasUsed": 100}],
        }]})
        curve = res["scalingResults"][0]["curve"]
        assert [p["inputSize"] for p in curve] == [8]

    def test_crossing_at_input_size_zero_is_reported(self, tmp_path):
        # `crossesLimitAt` was initialised to 0 and 0 also meant "never", so a
        # function already burning 29M gas at its smallest measured point — the
        # worst possible DoS result — was dropped by the truthiness filter and
        # the notes read "0 hotspot(s) cross the gas gate". (#2308)
        res = self._curves(tmp_path, {"curves": [{
            "function": "distributeAll",
            "points": [{"inputSize": 0, "gasUsed": 29_000_000}],
        }]})
        scaling = res["scalingResults"][0]
        assert scaling["crossesLimit"] is True
        assert scaling["crossesLimitAt"] == 0
        assert "1 hotspot(s) cross the gas gate" in res["notes"]

    def test_curve_below_the_gate_does_not_cross(self, tmp_path):
        res = self._curves(tmp_path, {"curves": [{
            "function": "cheap",
            "points": [{"inputSize": 0, "gasUsed": 21000},
                       {"inputSize": 64, "gasUsed": 50000}],
        }]})
        assert res["scalingResults"][0]["crossesLimit"] is False
        assert "0 hotspot(s) cross the gas gate" in res["notes"]


class TestGasRegressionJoin2262:
    def _run(self, tmp_path, snapshot: str, current: dict):
        repo = _repo(tmp_path)
        (repo / ".gas-snapshot").write_text(snapshot)
        out = tmp_path / "out"
        (out / "p5_dynamic_analysis").mkdir(parents=True)
        (out / "p5_dynamic_analysis" / "gas-snapshot.json").write_text(
            json.dumps({"functions": current}))
        return run_gas_dos_testing(repo, output_dir=out, skip_tools=True)

    def test_foundry_label_joins_the_bare_name(self, tmp_path):
        # `.gas-snapshot` keys as `VaultTest:test_deposit()` while the
        # interchange file uses `test_deposit`; joining on the exact key meant
        # the two key spaces never intersected, and every non-matching function
        # is treated as a *new measurement* (delta 0, never a regression) — so a
        # +75% regression was reported as "0 gas regression(s)". (#2262)
        res = self._run(
            tmp_path,
            "VaultTest:test_deposit() (gas: 51234)\n",
            {"test_deposit": 90000},
        )
        reg = res["gasRegression"]
        assert reg["status"] == "compared"
        assert reg["regressions"] == 1
        entry = reg["entries"][0]
        assert entry["baselineGas"] == 51234
        assert entry["currentGas"] == 90000

    def test_zero_overlap_is_not_a_clean_comparison(self, tmp_path):
        res = self._run(
            tmp_path,
            "VaultTest:test_deposit() (gas: 51234)\n",
            {"somethingElse": 90000},
        )
        reg = res["gasRegression"]
        assert reg["status"] == "no-overlap"
        assert "nothing was compared" in reg["notes"]
        assert "not compared" in res["notes"]


class TestStatusRunRequiresMeasurement2306:
    def test_recorded_baseline_alone_is_not_a_run(self, tmp_path):
        # `regression.status != "none"` treated "recorded" — the first-run case
        # that explicitly makes NO comparison — as a completed run, so the DoS
        # lane read as executed with nothing measured. (#2306)
        out = tmp_path / "out"
        (out / "p5_dynamic_analysis").mkdir(parents=True)
        (out / "p5_dynamic_analysis" / "gas-snapshot.json").write_text(
            json.dumps({"functions": {"test_deposit": 1000}}))
        res = run_gas_dos_testing(_repo(tmp_path), output_dir=out, skip_tools=True)
        assert res["gasRegression"]["status"] == "recorded"
        assert res["status"] == "planned"
        assert "nothing compared" in res["notes"]


class TestScopeFilterSegments2318:
    def test_real_dirs_containing_excluded_words_are_kept(self, tmp_path):
        # The exclusion list was an unanchored, case-sensitive substring test
        # over the whole relative path, so `src/latest/`, `src/mylib/` and
        # `src/protest/` were silently dropped while `src/Mocks/` was kept —
        # and the drop was never recorded. (#2318)
        from audit_core.sol_scope import select_sol_sources

        repo = tmp_path / "repo"
        for rel in ("src/latest/Vault.sol", "src/mylib/Math.sol",
                    "src/protest/Governor.sol", "src/Mocks/Bad.sol",
                    "test/Vault.t.sol", "lib/forge-std/Test.sol"):
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("contract X {}\n")
        sel = select_sol_sources(repo, None)
        assert sel.files == [
            "src/latest/Vault.sol", "src/mylib/Math.sol", "src/protest/Governor.sol",
        ]
        # capitalised mocks and the real test/lib dirs are excluded, and recorded
        assert set(sel.excluded) == {
            "src/Mocks/Bad.sol", "test/Vault.t.sol", "lib/forge-std/Test.sol"}

    def test_exclusions_are_surfaced_in_the_artefact(self, tmp_path):
        repo = tmp_path / "repo"
        for rel in ("src/Vault.sol", "test/Vault.t.sol"):
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("contract X {}\n")
        res = run_gas_dos_testing(repo, skip_tools=True)
        assert res["filesAnalyzed"] == 1
        assert any("test/Vault.t.sol" in e for e in res["excludedFiles"])


# ── #3656: two uncapped loops and a caller-growable array, 0 hotspots ───────


def test_state_counter_loop_bound_is_a_hotspot():
    """A loop bounded by a mutable state counter was classified
    `O(n)-bounded`, and that class emits NO hotspot unless the body also writes
    storage or makes an external call. On a staking target the two
    `for (i = 0; i < validatorsN; ++i)` read paths -- the protocol's only read
    paths, over a counter `addValidator` increments with no cap -- produced
    silence, because their bodies only fill memory arrays. (#3656)"""
    from audit_core.phases.p5_dynamic_analysis.gas_dos_testing import _scan_file

    src = ("contract C { uint128 n; "
           "function add() public { unchecked { n += 1; } } "
           "function read() public view returns (uint128) "
           "{ uint128 s; for (uint128 i = 0; i < n; ++i) { s += i; } return s; } }")
    hs = _scan_file("C.sol", src)
    assert [h.growthClass for h in hs] == ["O(n)-state"]


def test_a_capped_counter_is_not_a_hotspot():
    """The class must not fire on a counter something bounds -- otherwise every
    loop over a state variable becomes a finding."""
    from audit_core.phases.p5_dynamic_analysis.gas_dos_testing import _scan_file

    src = ("contract C { uint128 n; "
           "function add() public { require(n < 100); unchecked { n += 1; } } "
           "function read() public view returns (uint128) "
           "{ uint128 s; for (uint128 i = 0; i < n; ++i) { s += i; } return s; } }")
    assert _scan_file("C.sol", src) == []


def test_a_never_incremented_bound_is_not_a_hotspot():
    from audit_core.phases.p5_dynamic_analysis.gas_dos_testing import _scan_file

    src = ("contract C { uint128 immutable n; "
           "function read() public view returns (uint128) "
           "{ uint128 s; for (uint128 i = 0; i < n; ++i) { s += i; } return s; } }")
    assert _scan_file("C.sol", src) == []


def test_push_through_a_mapping_key_keeps_its_hotspot():
    """Growth was attributed with an index-TOLERANT pattern (#3306) and the
    push site was then located with an index-INtolerant one, so every per-key
    collection was detected as attacker-growable and silently dropped for want
    of a line number. The tool decided the array was uncapped and threw the
    decision away. (#3656)"""
    from audit_core.phases.p5_dynamic_analysis.gas_dos_testing import _scan_file

    src = """contract C {
    struct V {
        mapping(address => uint256[]) q;
    }
    mapping(uint256 => V) vs;
    function push(uint256 id) public {
        vs[id].q[msg.sender].push(1);
    }
}"""
    assert any(h.kind == "unbounded-growth" for h in _scan_file("C.sol", src))
