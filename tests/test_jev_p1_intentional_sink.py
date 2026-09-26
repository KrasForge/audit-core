"""Phase 1 Jev consumer, row 1.15: the intentional-sink suppression. (#3875)"""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p1_fingerprinting.value_flow_completeness import (
    run_value_flow_completeness,
)
from tests.test_jev_p1 import _decision_ids, _stub, _walk_ids
from tests.test_value_flow_completeness import _LEND
from tests.test_value_flow_completeness import _write as _vfc_write

_BURN = {"policies": [{"statement": "burnReserve accumulates burned fees and is a "
                                    "permanent one-way sink, never paid out."}]}
# #1979 shape: a sink word in the sentence, but the value is meant to be recoverable.
_NOT_REALLY = {"policies": [{"statement": "protocolReward is a sink for fees until the "
                                          "owner withdraws it to the treasury."}]}


def _run(tmp_path: Path, ep: dict):
    root = tmp_path / "audit-output"
    (tmp_path / "repo").mkdir()
    repo = _vfc_write(tmp_path / "repo", "Lend.sol", _LEND)
    return run_value_flow_completeness(repo, expected_policies=ep,
                                       output_dir=root / "p1_fingerprinting"), root


def test_no_key_is_unchanged(tmp_path):
    r, _root = _run(tmp_path, _NOT_REALLY)
    assert any(f["node"] == "protocolReward" for f in r["suppressed"])
    assert all("jev" not in f for f in r["findings"] + r["suppressed"])


def test_keyword_suppression_released_below_high_threshold(tmp_path):
    with _stub(lambda n, q, s: 0.6):  # probable, but not past the high bar
        r, root = _run(tmp_path, _NOT_REALLY)
    f = next(x for x in r["findings"] if x["node"] == "protocolReward")
    assert f["intentSuppressed"] is False
    assert f["jev"]["intentSuppressed"]["heuristicValue"] is True
    assert f["jev"]["intentSuppressed"]["value"] is False
    assert all(x["node"] != "protocolReward" for x in r["suppressed"])
    assert set(_walk_ids(r)) <= _decision_ids(root)


def test_explicit_burn_policy_stays_suppressed_with_decision_id(tmp_path):
    def ans(name, q, state):
        assert state["policyStatements"] and state["node"] == "burnreserve"
        return 0.95

    with _stub(ans):
        r, _root = _run(tmp_path, _BURN)
    s = next(x for x in r["suppressed"] if x["node"] == "burnReserve")
    assert s["intentSuppressed"] is True
    assert s["jev"]["intentSuppressed"]["jevDecisionId"]
    assert s["jev"]["intentSuppressed"]["heuristicValue"] is True


def test_model_never_creates_a_suppression(tmp_path):
    with _stub(lambda n, q, s: 0.99):
        r, _root = _run(tmp_path, {"policies": []})
    assert r["suppressed"] == []
