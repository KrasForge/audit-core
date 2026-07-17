"""Tests for the Phase-4 surface-sweep consequence enumeration. (#1968)"""

from __future__ import annotations

import json

from audit_core.phases.p4_manual_review.surface_sweep import run_surface_sweep

_VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Vault {
    mapping(address => uint256) public balance;
    address public owner;

    // attacker-controlled entrypoint with TWO consequences of the same input
    function deposit(bytes calldata extraData, address token) external {
        (address target, uint256 amt) = abi.decode(extraData, (address, uint256));
        balance[msg.sender] += amt;
        IERC20(token).transferFrom(msg.sender, address(this), amt);
        (bool ok,) = target.call(extraData);
        require(ok);
    }

    function setOwner(address newOwner) external onlyOwner {
        owner = newOwner;
    }

    function ping() external {}
}
"""


def _write(tmp_path, body=_VAULT):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(body)
    return tmp_path


class TestSurfaceSweep:
    def test_enumerates_all_consequences_of_one_input(self, tmp_path):
        r = run_surface_sweep(_write(tmp_path))
        dep = next(e for e in r["entrypoints"] if e["function"] == "deposit")
        kinds = {c["kind"] for c in dep["consequences"]}
        # the SAME attacker input reaches a state write AND an external call AND a
        # value transfer — the under-enumeration gap (#1968) is exactly missing
        # the 2nd/3rd of these.
        assert {"state-write", "external-call"} <= kinds
        assert dep["multiConsequence"] is True

    def test_attacker_controlled_flagged(self, tmp_path):
        r = run_surface_sweep(_write(tmp_path))
        dep = next(e for e in r["entrypoints"] if e["function"] == "deposit")
        assert dep["attackerControlled"] is True
        assert dep["privileged"] is False
        assert "extraData" in dep["params"]

    def test_privileged_entrypoint_flagged(self, tmp_path):
        r = run_surface_sweep(_write(tmp_path))
        so = next(e for e in r["entrypoints"] if e["function"] == "setOwner")
        assert so["privileged"] is True
        assert so["attackerControlled"] is False

    def test_consequenceless_entrypoint_skipped(self, tmp_path):
        r = run_surface_sweep(_write(tmp_path))
        assert all(e["function"] != "ping" for e in r["entrypoints"])

    def test_internal_functions_not_entrypoints(self, tmp_path):
        body = (
            "contract C {\n"
            "  uint256 public fee;\n"
            "  function _credit(uint256 a) internal { fee += a; }\n"
            "}\n"
        )
        r = run_surface_sweep(_write(tmp_path, body))
        assert r["entrypointCount"] == 0

    def test_attacker_multi_ranked_first(self, tmp_path):
        r = run_surface_sweep(_write(tmp_path))
        # deposit (attacker-controlled + multi) must sort before setOwner
        fns = [e["function"] for e in r["entrypoints"]]
        assert fns.index("deposit") < fns.index("setOwner")

    def test_writes_artifact(self, tmp_path):
        out = tmp_path / "out"
        run_surface_sweep(_write(tmp_path), output_dir=out)
        data = json.loads((out / "surface-sweep.json").read_text())
        assert data["status"] == "run"
        assert data["multiConsequenceCount"] >= 1
