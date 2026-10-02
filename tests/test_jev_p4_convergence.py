"""Phase 4 typed-decision consumer, row 4.22: lane-convergence mechanism, pairing, action (#3920).

Checked three ways: with no key the transport is never called and the payload
is the regex-and-window one; with a stubbed transport the mechanism Choice
replaces the regex tag, an agreed "same bug?" verdict decides each merge, and
the action Choice replaces the derived queue action, each with the regex tag,
window verdict or derived action beside it as ``heuristicValue``; and the
acceptance: one bug reported 30 lines apart converges, two bugs in one dense
function split, and no finding's status is touched.
"""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.phases.p4_manual_review.lane_convergence import (
    build_convergence,
    run_lane_convergence,
)
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

FILLER = "\n".join(f"        x{i} += 1;" for i in range(36))
VAULT = f"""\
pragma solidity ^0.8.0;
contract Vault {{
    mapping(address => uint256) public balances;
    uint256 x0; uint256 x1;
    function settle(address u, uint256 a) external {{
        balances[u] -= a;
        balances[msg.sender] += a;
    }}
    function claim(uint256 a) external {{
{FILLER}
        balances[msg.sender] -= a;
    }}
}}
"""

FINDINGS = [
    # Two different bugs in one function, both read as "accounting" by the regex.
    {"id": "F-001", "lane": "accounting", "severity": "High", "file": "src/Vault.sol",
     "line": 6, "title": "settle debits the wrong balance",
     "description": "the balance debit uses u instead of the caller"},
    {"id": "F-002", "lane": "access-control", "severity": "Medium", "file": "src/Vault.sol",
     "line": 7, "title": "settle balance credit is permissionless",
     "description": "anyone receives a credit to their balance"},
    # One bug, cited 30+ lines apart by two lanes in two functions.
    {"id": "F-003", "lane": "accounting", "severity": "High", "file": "src/Vault.sol",
     "line": 6, "title": "claim underflow drains the ledger",
     "description": "unchecked debit in claim"},
    {"id": "F-004", "lane": "business-logic", "severity": "High", "file": "src/Vault.sol",
     "line": 46, "title": "claim lets users withdraw more than deposited",
     "description": "claim does not cap the amount"},
]


def _rule(name, q, state):
    if name.startswith("m_"):
        title = state["findings"][name[2:]]["title"]
        return ("access-control", 0.9) if "permissionless" in title else ("accounting", 0.9)
    if name.startswith("s_"):
        a, b = name[2:].split("_")
        titles = {state["findings"][a]["title"], state["findings"][b]["title"]}
        claim = {t for t in titles if t.startswith("claim")}
        return 0.93 if len(claim) == 2 else 0.05
    if name == "action":
        return ("review", 0.9)
    return None


def _setup(tmp_path):
    repo = write_repo(tmp_path, {"Vault.sol": VAULT})
    out = tmp_path / "out" / "p4_manual_review"
    out.mkdir(parents=True)
    (out / "findings.json").write_text(json.dumps({"findings": FINDINGS}))
    return repo, out


def _cluster_of(res, fid):
    return next(c for c in res["clusters"] if fid in c["findingIds"])


def test_keyless_is_the_regex_and_window_convergence(keyless, tmp_path):
    repo, out = _setup(tmp_path)
    res = run_lane_convergence(out, repo=repo, annotate=False)
    from audit_core.phases.p4_manual_review.lane_convergence import resolve_functions

    expect = build_convergence(FINDINGS, function_of=resolve_functions(repo, FINDINGS))
    assert json.dumps(res, sort_keys=True) == json.dumps(expect, sort_keys=True)
    assert "jev" not in json.dumps(res)
    assert not (out.parent / jev.DECISIONS_FILE).exists()
    # Today's window merges the two settle bugs and splits the claim pair.
    assert _cluster_of(res, "F-001") is _cluster_of(res, "F-002")
    assert _cluster_of(res, "F-003") is not _cluster_of(res, "F-004")


def test_typed_pairing_converges_and_splits(keyed, tmp_path):
    fake = keyed(_rule)
    repo, out = _setup(tmp_path)
    res = run_lane_convergence(out, repo=repo)
    file_calls = [s for s, q in fake.calls if "file" in s]
    assert len(file_calls) == 1  # every finding and pair of the file, one request
    # #3420: two bugs in one dense function no longer converge.
    assert _cluster_of(res, "F-001") is not _cluster_of(res, "F-002")
    # #3689 / #3756: the same bug cited 40 lines apart now does.
    c = _cluster_of(res, "F-003")
    assert set(c["findingIds"]) >= {"F-003", "F-004"} and c["convergence"] == 2
    # The typed tag replaces the regex signature, kept beside it.
    mech = res["jev"]["mechanisms"]
    assert mech["F-002"]["answer"] == "access-control"
    assert "heuristicValue" in mech["F-002"]
    pair = next(p for p in res["jev"]["pairs"] if p["findings"] == ["F-003", "F-004"])
    assert pair["state"] == "yes" and pair["heuristicValue"] is False
    # The action Choice is a queue signal, with the derived action beside it.
    for item in res["queue"]:
        assert item["action"] == "review"
        assert item["jev"]["action"]["heuristicValue"] in ("promote", "review", "refute")
    # No finding's status is set from an answer.
    rows = json.loads((out / "findings.json").read_text())["findings"]
    assert all("status" not in r for r in rows)
    _ids_resolve(res, out.parent)


def test_unsure_answers_keep_the_window_clustering(keyed, tmp_path):
    keyed()  # every Noul at 0.5 and every Choice at 0.5 confidence: unknown
    repo, out = _setup(tmp_path)
    res = run_lane_convergence(out, repo=repo, annotate=False)
    assert _cluster_of(res, "F-001") is _cluster_of(res, "F-002")
    assert _cluster_of(res, "F-003") is not _cluster_of(res, "F-004")
