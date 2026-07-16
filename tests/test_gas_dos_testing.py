"""Tests for the Phase 5.11 dynamic gas & DoS testing pass."""

from __future__ import annotations

import json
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
    path = Path(res["harnessScaffoldPath"])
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
