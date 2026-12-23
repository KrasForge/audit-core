"""Data dependencies read from the source, and the taint scan that runs on them."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from audit_core.logic.fact_extraction import dependency_facts
from audit_core.phases.p3_automated_triage import taint_datalog

SOURCE = """pragma solidity ^0.8.0;
interface IToken { function name() external; }
contract Base { mapping(address => mapping(address => uint256)) public balances; }
contract Vault is Base {
    struct Row { uint256 amount; }
    mapping(uint256 => Row) public rows;
    uint256[] public queue;
    uint256 public total;
    uint256 public fee;

    function deposit(address token, uint256 amount) external {
        if (amount == 0 || amount >= 10 ** 30) revert();
        uint256 net = amount - fee;
        balances[token][msg.sender] += net;
        _count(net);
    }
    function _count(uint256 value) internal { total = total + value; }
    function edit(uint256 id, uint256 value) external {
        Row storage row = rows[id];
        row.amount = value;
    }
    function add(uint256 value) external { queue.push(value); }
    function split(uint256 value) external { (uint256 a, uint256 b) = (value, 1); fee = b; }
    function shadow(uint256 total) external { total = total + 1; }
    function pick(uint256 id) external { fee = rows[id].amount; }
}
"""


def _edges(function: str) -> dict[str, list[str]]:
    return {f.variable: f.dependsOn for f in dependency_facts([("Vault.sol", SOURCE)])
            if (f.contract, f.function) == ("Vault", function)}


def test_a_compound_write_to_an_inherited_nested_mapping():
    assert _edges("deposit") == {"net": ["Vault.fee", "amount"], "Base.balances": ["net"]}


def test_a_write_through_a_storage_pointer_reaches_the_state():
    assert _edges("edit")["Vault.rows"] == ["value"]


def test_push_and_tuple_and_shadowed_names():
    assert _edges("add") == {"Vault.queue": ["value"]}
    assert _edges("split") == {"a": ["value"], "b": ["value"], "Vault.fee": ["b"]}
    assert _edges("shadow") == {"total": ["total"]}


def test_a_key_is_not_a_dependency():
    assert _edges("pick") == {"Vault.fee": ["Vault.rows"]}


def test_the_scan_finds_flows_with_no_slither_and_no_spec(tmp_path):
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts/Vault.sol").write_text(SOURCE)
    with patch.object(taint_datalog, "which", return_value=None):
        scan = taint_datalog.run_taint_scan(tmp_path)
    assert scan.status == "run"
    found = {f.variable for f in scan.flows}
    assert "Vault.deposit:Base.balances" in found
    assert "Vault._count:Vault.total" in found, "through the internal call"
    assert {f.sink for f in scan.flows} == {taint_datalog.DEFAULT_SINK_LABEL}
    assert "read from the source" in scan.coverageLimitation


def test_the_source_adds_what_slither_leaves_out(tmp_path):
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts/Vault.sol").write_text(SOURCE)
    with patch.object(taint_datalog, "which", return_value="slither"), \
            patch.object(taint_datalog, "slither_dependency_graph",
                         return_value=taint_datalog.DependencyGraph([], "")):
        flows = taint_datalog.run_taint_scan(tmp_path).flows
    assert "Vault.deposit:Base.balances" in {f.variable for f in flows}


def test_nothing_to_read_is_still_a_skip(tmp_path):
    with patch.object(taint_datalog, "which", return_value=None):
        scan = taint_datalog.run_taint_scan(tmp_path)
    assert scan.status == "skipped" and "slither not found" in scan.skippedReason


def _two_roots(tmp_path: Path, second: str) -> Path:
    for name, body in (("a", SOURCE), ("b", second)):
        (tmp_path / name / "src").mkdir(parents=True)
        (tmp_path / name / "foundry.toml").write_text("[profile.default]\n")
        (tmp_path / name / "src" / f"{name}.sol").write_text(body)
    return tmp_path


def _coverage(repo: Path) -> dict:
    graph = taint_datalog.DependencyGraph([], "", ("a", "b"), ("a",))
    with patch.object(taint_datalog, "which", return_value="/usr/bin/slither"), \
            patch.object(taint_datalog, "slither_dependency_graph", return_value=graph):
        return taint_datalog.run_taint_analysis(repo, sources=[("x",)], sinks=[("y", "s")])


def test_a_root_slither_missed_counts_when_its_source_was_read(tmp_path: Path) -> None:
    out = _coverage(_two_roots(tmp_path, SOURCE.replace("Vault", "Other")))
    assert out["rootCoverage"] == {"total": 2, "analysed": ["a", "b"], "uncovered": []}
    assert "only the source was read there" in out["coverageLimitation"]


def test_a_root_that_gave_nothing_at_all_stays_uncovered(tmp_path: Path) -> None:
    out = _coverage(_two_roots(tmp_path, "pragma solidity ^0.8.0;\ninterface I { function f() external; }\n"))
    assert out["rootCoverage"]["uncovered"] == ["b"]
