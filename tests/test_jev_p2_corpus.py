"""Row 2.22 (#3836): corpus-pattern relevance and preconditions per site."""

from __future__ import annotations

import copy
import json

from audit_core import jev
from audit_core.phases.p2_threat_modeling.findings_corpus import jev_rank_checklist
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

# The shared fixtures, bound by assignment so each module collects them.
_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

POOL = """\
pragma solidity ^0.8.0;
contract Pool {
    uint256 public reserve;
    function swapA(uint256 a) external {
        uint256 p = reserve / a;
        reserve -= p;
    }
    function swapB(uint256 a) external {
        require(a > 0, "zero");
        uint256 p = reserve / a;
        reserve -= p;
    }
}
"""


def _checklist() -> dict:
    return {"items": [
        {"id": "C-1", "title": "division by a caller-controlled zero", "severity": "high",
         "category": "amm", "erc": "", "pattern": "", "example": "", "reason": "both",
         "preconditions": ["the divisor can be zero"],
         "sites": [{"file": "src/Pool.sol", "line": 5, "snippet": "reserve / a"},
                   {"file": "src/Pool.sol", "line": 10, "snippet": "reserve / a"}]},
        {"id": "C-2", "title": "guarded division", "severity": "high",
         "category": "amm", "erc": "", "pattern": "", "example": "", "reason": "both",
         "preconditions": ["the divisor can be zero"],
         "sites": [{"file": "src/Pool.sol", "line": 10, "snippet": "reserve / a"}]},
    ], "counts": {"high": 2, "medium": 0, "low": 0, "info": 0}}


def _rule(name, q, state):
    if name.startswith("rel_"):
        return 0.9
    # The precondition is contradicted where the body requires a > 0.
    return 0.05 if "require(a > 0" in state.get("function", "") else 0.85


def test_corpus_keyless_unchanged(keyless, tmp_path):
    data = _checklist()
    out = jev_rank_checklist(copy.deepcopy(data), {}, write_repo(tmp_path, {"Pool.sol": POOL}), tmp_path)
    assert out == data


def test_contradicted_precondition_is_below_threshold(keyed, tmp_path):
    fake = keyed(_rule)
    repo = write_repo(tmp_path, {"Pool.sol": POOL})
    out = jev_rank_checklist(_checklist(), {"category": "amm"}, repo, tmp_path)
    # preconditions[] is read: one request per site, carrying each precondition.
    site_calls = [c for c in fake.calls if any(k.startswith("pre_") for k in c[1])]
    assert len(site_calls) == 2
    assert "the divisor can be zero" in json.dumps(site_calls[0][1])
    kept = {i["id"]: i for i in out["items"]}
    low = {i["id"]: i for i in out["lowProbability"]}
    assert "C-1" in kept and kept["C-1"]["jev"]["rank"] > 0.7
    assert "C-2" in low and low["C-2"]["jev"]["rank"] <= jev.NOUL_NO
    s10 = next(s for s in kept["C-1"]["sites"] if s["line"] == 10)
    assert s10["jev"]["probability"] <= jev.NOUL_NO
    assert out["counts"]["high"] == 1
    _ids_resolve(out, tmp_path)
