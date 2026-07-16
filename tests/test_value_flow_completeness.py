"""Tests for the Phase-1 value-flow completeness (negative-space) producer. (#1980)"""

from __future__ import annotations

import json

from audit_core.phases.p1_fingerprinting.value_flow_completeness import (
    run_value_flow_completeness,
)

_LEND = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Lend {
    mapping(address => uint256) public protocolReward;   // credited, never drained
    mapping(address => uint256) public userReward;        // credited AND drained -> OK
    mapping(bytes32 => uint256) private _ledgerFee;        // written, never read
    bool private locked;                                   // set true, never cleared
    uint256 public burnReserve;                            // no drain, but intentional

    function accrue(address u, uint256 a) external {
        protocolReward[u] += a;
        userReward[u] += a;
        burnReserve += a;
        _ledgerFee[keccak256(abi.encode(u))] = a;
    }

    function claim(address u, uint256 a) external {
        userReward[u] -= a;
        payable(u).transfer(a);
    }

    function enter() external {
        require(!locked, "reentrant");
        locked = true;
    }
}
"""

# A clean contract: every credited node is drained, the lock is released, the
# mapping is read. Must stay completely quiet (zero-false-positive discipline).
_CLEAN = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Clean {
    mapping(address => uint256) public pendingReward;
    bool private locked;

    function credit(address u, uint256 a) external {
        pendingReward[u] += a;
    }

    function claim(uint256 a) external {
        require(!locked, "x");
        locked = true;
        pendingReward[msg.sender] -= a;
        payable(msg.sender).transfer(a);
        locked = false;
    }
}
"""


def _write(tmp_path, name, body):
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / name).write_text(body)
    return tmp_path


class TestNegativeSpace:
    def test_sink_no_drain_flagged(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Lend.sol", _LEND))
        sinks = [f for f in r["findings"] if f["template"] == "sink-no-drain"]
        nodes = {f["node"] for f in sinks}
        assert "protocolReward" in nodes
        # a drained node is NOT a sink
        assert "userReward" not in nodes

    def test_sink_records_inflow_function(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Lend.sol", _LEND))
        pr = next(f for f in r["findings"] if f["node"] == "protocolReward")
        assert any("accrue" in i for i in pr["inflows"])
        assert pr["outflows"] == []
        assert pr["severity"] == "high"

    def test_lock_never_cleared_flagged(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Lend.sol", _LEND))
        locks = [f for f in r["findings"] if f["template"] == "lock-never-cleared"]
        assert {f["node"] for f in locks} == {"locked"}

    def test_write_only_mapping_flagged(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Lend.sol", _LEND))
        wo = [f for f in r["findings"] if f["template"] == "write-only-mapping"]
        assert {f["node"] for f in wo} == {"_ledgerFee"}

    def test_clean_contract_is_quiet(self, tmp_path):
        # Every mechanism present -> no negative-space gaps at all.
        r = run_value_flow_completeness(_write(tmp_path, "Clean.sol", _CLEAN))
        assert r["findingCount"] == 0
        assert r["findings"] == []


class TestIntentSuppression:
    def test_policy_suppresses_intentional_sink(self, tmp_path):
        ep = {"policies": [{
            "statement": "burnReserve accumulates burned fees and is a permanent "
                         "one-way sink, never paid out.",
        }]}
        r = run_value_flow_completeness(
            _write(tmp_path, "Lend.sol", _LEND), expected_policies=ep,
        )
        assert all(f["node"] != "burnReserve" for f in r["findings"])
        supp = {f["node"] for f in r["suppressed"]}
        assert "burnReserve" in supp
        assert next(f for f in r["suppressed"]
                    if f["node"] == "burnReserve")["intentSuppressed"] is True

    def test_without_policy_intentional_sink_is_flagged(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Lend.sol", _LEND))
        assert any(f["node"] == "burnReserve" for f in r["findings"])
        assert r["suppressed"] == []


class TestCrossContract:
    def test_drain_in_sibling_contract_clears_sink(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Vault.sol").write_text(
            "contract Vault { mapping(address=>uint256) public pendingReward;\n"
            "  function add(address u, uint256 a) external { pendingReward[u] += a; } }"
        )
        # a different file drains the same-named node
        (tmp_path / "src" / "Payer.sol").write_text(
            "contract Payer { mapping(address=>uint256) public pendingReward;\n"
            "  function pay(address u, uint256 a) external { pendingReward[u] -= a; "
            "payable(u).transfer(a); } }"
        )
        r = run_value_flow_completeness(tmp_path)
        # cross-contract egress on the same node name clears the sink
        assert all(f["template"] != "sink-no-drain" for f in r["findings"])


def test_writes_artifact(tmp_path):
    out = tmp_path / "out"
    run_value_flow_completeness(
        _write(tmp_path, "Lend.sol", _LEND), output_dir=out,
    )
    data = json.loads((out / "value-flow-completeness.json").read_text())
    assert data["status"] == "run"
    assert data["findingCount"] >= 3
