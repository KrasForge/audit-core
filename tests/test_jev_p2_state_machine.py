"""Row 2.28 (#3868): the state-machine signals the code withholds."""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.phases.p2_threat_modeling.state_machine_analysis import run_state_machine_analysis
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

# The shared fixtures, bound by assignment so each module collects them.
_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

# The #2549 shape: `Settled` is a designed terminal, and `reopen` walks the
# machine backwards.
AUCTION = """\
pragma solidity ^0.8.0;
contract Auction {
    enum Phase { Open, Closed, Settled }
    Phase public phase;
    address public owner;
    function close() external {
        require(phase == Phase.Open);
        phase = Phase.Closed;
    }
    function reopen() external {
        require(phase == Phase.Closed);
        phase = Phase.Open;
    }
    function settle() external {
        require(msg.sender == owner);
        require(phase == Phase.Closed);
        phase = Phase.Settled;
    }
}
"""


def _rule(name, q, state):
    if name.startswith("term_"):
        return 0.93
    if name.startswith("acl_"):
        return 0.9 if "settle" in q["instructions"] else 0.1
    if name.startswith("back_"):
        return 0.2
    return None


def _strip(d: dict) -> list[dict]:
    return sorted(({k: v for k, v in r.items() if k != "jev"} for r in d["risks"]),
                  key=json.dumps)


def test_signals_keyless_unchanged(keyless, tmp_path):
    repo = write_repo(tmp_path, {"Auction.sol": AUCTION})
    rep = run_state_machine_analysis(repo, output_dir=tmp_path / "o" / "p2_threat_modeling").to_dict()
    assert "jev" not in json.dumps(rep)


def test_terminal_signal_and_risk_order(keyed, tmp_path, monkeypatch):
    repo = write_repo(tmp_path, {"Auction.sol": AUCTION})
    monkeypatch.delenv(jev.API_KEY_ENV)
    jev.set_transport(None)
    plain = run_state_machine_analysis(repo).to_dict()
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")
    keyed(_rule)
    out = tmp_path / "o" / "p2_threat_modeling"
    rep = run_state_machine_analysis(repo, output_dir=out).to_dict()
    # The set of risks is identical; only modelSignal and the order differ.
    assert _strip(rep) == _strip(plain)
    machine = next(m for m in rep["machines"] if m["enumName"] == "Phase")
    assert machine["jev"]["terminal"]["Settled"]["probability"] > jev.NOUL_YES
    signalled = [r for r in rep["risks"] if r.get("jev")]
    assert signalled
    acl = {r["function"]: r for r in rep["risks"] if r["category"] == "no-access-control"}
    # `settle` checks msg.sender inline, which guard extraction cannot see.
    assert acl["settle"]["jev"]["modelSignal"]["state"] == "yes"
    order = [(r["category"], r["function"]) for r in rep["risks"]]
    assert order[-1] == ("no-access-control", "settle")  # the guarded one sinks
    _ids_resolve(rep, out.parent)
