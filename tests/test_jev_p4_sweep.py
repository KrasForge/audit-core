"""Phase 4 typed-decision consumers, rows 4.13 and 4.14: the surface sweep (#3907, #3908).

Checked three ways: with no key the transport is never called and the sweep is
the regex sweep (no ``jev`` anywhere, bucket order); with a stubbed transport
the labels come from the body, the regex labels ride beside them as
``heuristicValue``, and the exposure Score orders the sweep; and the issues'
acceptance: a guard the regex cannot spell, a per-record check, and a critical
write to a neutrally named variable each label correctly.
"""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.phases.p4_manual_review.surface_sweep import (
    _rank,
    render_markdown,
    run_surface_sweep,
)
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

POOL = """\
pragma solidity ^0.8.0;
interface IERC20 { function transfer(address to, uint256 a) external returns (bool); }
contract Pool {
    IERC20 public token;
    address public governance;
    uint256 public multiplier;
    mapping(uint256 => address) public ownerOf;
    function _onlyGovernance() internal view { require(msg.sender == governance); }
    function setMultiplier(uint256 m) external {
        _onlyGovernance();
        multiplier = m;
    }
    function bump(uint256 m) external {
        multiplier = m;
    }
    function close(uint256 id, address to) external {
        require(msg.sender == ownerOf[id]);
        token.transfer(to, 1);
    }
    function sweep(address to, uint256 a) external {
        token.transfer(to, a);
        multiplier = 0;
    }
}
"""


def _rule(name, q, state):
    rows = {r["key"]: r for r in state.get("entrypoints", [])}
    key = name.split("_", 1)[0]
    fn = rows.get(key, {}).get("function", "")
    field = name.split("_", 1)[1]
    if field == "privileged":
        return 0.95 if fn == "setMultiplier" else 0.05
    if field == "attackerControlled":
        return 0.05 if fn == "setMultiplier" else 0.9
    if field == "rank":
        return {"bump": 3.6, "sweep": 3.9, "close": 1.0}.get(fn, 0.5)
    if field.endswith("_critical"):
        return 0.92  # `multiplier` scales payouts: critical, whatever its name
    if field.endswith("_kind"):
        return None  # unsure: the regex label stays
    return None


def _sweep(tmp_path, sub="a"):
    repo = write_repo(tmp_path / sub, {"Pool.sol": POOL})
    out = tmp_path / sub / "out" / "p4_manual_review"
    return run_surface_sweep(repo, output_dir=out), out


def test_keyless_sweep_is_the_regex_sweep(keyless, tmp_path):
    res, out = _sweep(tmp_path)
    assert "jev" not in json.dumps(res)
    assert not (out.parent / jev.DECISIONS_FILE).exists()
    # The order is the bucket order the sweep always used.
    buckets = [_rank(e)[1] for e in res["entrypoints"]]
    assert buckets == sorted(buckets)
    # The neutral write `multiplier = m` is not labelled critical by the regex.
    bump = next(e for e in res["entrypoints"] if e["function"] == "bump")
    assert not any(c["kind"] == "state-write" for c in bump["consequences"])


def test_one_request_per_file_with_every_entrypoint(keyed, tmp_path):
    fake = keyed(_rule)
    _sweep(tmp_path)
    assert len(fake.calls) == 1
    state, questions = fake.calls[0]
    fns = {r["function"] for r in state["entrypoints"]}
    assert {"setMultiplier", "bump", "close", "sweep"} <= fns
    # The guard helper's body travels with its caller (callees to _CALLEE_DEPTH).
    sm = next(r for r in state["entrypoints"] if r["function"] == "setMultiplier")
    assert "_onlyGovernance" in sm["callees"]


def test_labels_come_from_the_body_with_the_regex_beside(keyed, tmp_path):
    keyed(_rule)
    res, out = _sweep(tmp_path)
    eps = {e["function"]: e for e in res["entrypoints"]}
    # #2459/#2460: a guard spelled as an internal helper call is privilege the
    # regex could not see.
    sm = eps["setMultiplier"]
    assert sm["privileged"] is True and sm["attackerControlled"] is False
    assert sm["jev"]["privileged"]["heuristicValue"] is False
    # #2459: a per-record owner check is not protocol-level privilege.
    close = eps["close"]
    assert close["privileged"] is False and close["attackerControlled"] is True
    # A critical write to a neutrally named variable is labelled critical.
    bump = eps["bump"]
    crit = [c for c in bump["consequences"] if c["kind"] == "state-write"]
    assert crit and crit[0]["jev"]["critical"]["heuristicValue"] is False
    # Unsure sink-kind answers keep the regex kind, recorded beside it.
    sweep = eps["sweep"]
    vt = next(c for c in sweep["consequences"] if c["kind"] == "value-transfer")
    assert vt["jev"]["kind"]["heuristicValue"] == "value-transfer"
    _ids_resolve(res, out.parent)


def test_exposure_score_orders_the_sweep(keyed, tmp_path):
    keyed(_rule)
    res, _ = _sweep(tmp_path)
    order = [e["function"] for e in res["entrypoints"]]
    assert order.index("sweep") < order.index("bump") < order.index("close")
    for e in res["entrypoints"]:
        assert isinstance(e["jev"]["rank"]["heuristicValue"], int)  # the bucket
    # The renderer re-applies the same order from the artifact.
    md = render_markdown(res)
    assert md.index("`Pool.sweep`") < md.index("`Pool.close`")
    # And the briefing reads the sweep in artifact order.
    from audit_core.phases.p4_manual_review.lane_briefing import surface_sweep_leads

    leads = [lead["leadId"] for lead in surface_sweep_leads(res)]
    assert leads and leads[0] == "L-sweep-sweep"
