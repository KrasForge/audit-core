"""Rows 2.26 (#3858) and 2.27 (#3862): per-edge delivery semantics and the
cross-instance ledger binding."""

from __future__ import annotations

import json

from audit_core.phases.p2_threat_modeling import world_model as wm
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

# The shared fixtures, bound by assignment so each module collects them.
_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

GUARDED = """\
pragma solidity ^0.8.0;
contract BridgeA {
    mapping(bytes32 => bool) public usedNonce;
    function send(bytes calldata p) external { emit Sent(p); }
    function lzReceive(bytes32 n, bytes calldata p) external {
        require(!usedNonce[n]);
        usedNonce[n] = true;
    }
    event Sent(bytes p);
}
"""

UNGUARDED = """\
pragma solidity ^0.8.0;
contract BridgeB {
    function send(bytes calldata p) external { emit Sent(p); }
    function lzReceive(bytes32 n, bytes calldata p) external {
        p;
    }
    event Sent(bytes p);
}
"""


def _scan() -> dict:
    def hit(pattern, contract, fn, f, line):
        return {"pattern": pattern, "contract": contract, "function": fn,
                "file": f, "line": line, "snippet": ""}
    return {"messagePatterns": [
        hit("send", "BridgeA", "send", "src/A.sol", 4),
        hit("receive", "BridgeA", "lzReceive", "src/A.sol", 5),
        hit("nonce-check", "BridgeA", "lzReceive", "src/A.sol", 6),
        hit("send", "BridgeB", "send", "src/B.sol", 3),
        hit("receive", "BridgeB", "lzReceive", "src/B.sol", 4),
    ], "oappFeatures": [], "bugCandidates": []}


def _edge_rule(name, q, state):
    guarded = "usedNonce" in json.dumps(state.get("receive", {}))
    if name == "replayProtected":
        return 0.92 if guarded else 0.06
    if name == "failable":
        return 0.1 if guarded else 0.5
    return None


def test_catalog_keyless_unchanged(keyless, tmp_path):
    repo = write_repo(tmp_path, {"A.sol": GUARDED, "B.sol": UNGUARDED})
    res = wm.run_message_catalog(repo, code_scan=_scan(), output_dir=tmp_path / "o" / "p2_threat_modeling")
    assert "jev" not in json.dumps(res)
    assert {e["replayProtected"] for e in res["edges"]} == {True}  # the protocol-wide flag
    assert {e["failable"] for e in res["edges"]} == {True}


def test_replay_protection_differs_per_edge(keyed, tmp_path):
    keyed(_edge_rule)
    out = tmp_path / "o" / "p2_threat_modeling"
    repo = write_repo(tmp_path, {"A.sol": GUARDED, "B.sol": UNGUARDED})
    res = wm.run_message_catalog(repo, code_scan=_scan(), output_dir=out)
    edges = {e["srcContract"]: e for e in res["edges"]}
    assert edges["BridgeA"]["replayProtected"] is True
    assert edges["BridgeB"]["replayProtected"] is False
    assert edges["BridgeB"]["jev"]["replayProtected"]["heuristicValue"] is True
    # #2556: failable can be False, and an unsure answer stays conservative.
    assert edges["BridgeA"]["failable"] is False
    assert edges["BridgeB"]["failable"] is True
    assert edges["BridgeB"]["jev"]["failable"]["state"] == "unknown"
    # An unsure protection never reads True.
    assert edges["BridgeA"]["ordered"] is False
    _ids_resolve(res, out.parent)


LEDGER = """\
pragma solidity ^0.8.0;
contract Pool {
    mapping(address => uint256) public lastClaim;
    mapping(address => uint256) public debt;
    uint256 public totalCollateral;
    function borrow(uint256 a) external { debt[msg.sender] += a; }
    function post(uint256 a) external { totalCollateral += a; }
}
"""

CATALOG = {"edges": [{"id": "MSG-001"}]}


def _ledger_rule(name, q, state):
    if name == "ledger":
        return ("debt", 0.9)
    if name == "backing":
        return ("totalCollateral", 0.85)
    return None


def test_binding_keyless_is_positional(keyless, tmp_path):
    repo = write_repo(tmp_path, {"Pool.sol": LEDGER})
    res = wm.run_cross_instance_invariants(repo, message_catalog=CATALOG)
    cons = next(i for i in res["invariants"] if i["family"] == "conservation")
    assert "lastClaim" in cons["expression"] and "jev" not in json.dumps(res)


def test_ledger_declared_after_an_unrelated_mapping_binds(keyed, tmp_path):
    fake = keyed(_ledger_rule)
    out = tmp_path / "o" / "p2_threat_modeling"
    repo = write_repo(tmp_path, {"Pool.sol": LEDGER})
    res = wm.run_cross_instance_invariants(repo, message_catalog=CATALOG, output_dir=out)
    cons = next(i for i in res["invariants"] if i["family"] == "conservation")
    assert cons["expression"] == "Σ_i instance[i].debt <= Σ_i instance[i].totalCollateral"
    assert cons["jev"]["ledger"]["heuristicValue"] == "lastClaim"
    assert "borrow" in json.dumps(fake.calls[0][0]["writers"])
    _ids_resolve(res, out.parent)
