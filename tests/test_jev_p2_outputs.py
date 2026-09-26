"""Jev rows 2.22-2.29: corpus preconditions, privilege matrix, hypotheses,
post-triage joins, message catalog, cross-instance ledger binding, state
machine signals and the assumption ledger. (#3836, #3844, #3848, #3853,
#3858, #3862, #3868, #3871)"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport


def _exploding_transport(*_a, **_k):
    raise AssertionError("no Jev request may be attempted without the key")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr(jev, "_sdk_transport", _exploding_transport)
    from audit_core import jev_state
    jev_state.reset_memo()


def _ids(root: Path) -> set[str]:
    return {r["id"] for r in jev.load_decisions(root)}


def _dump(x) -> str:
    return json.dumps(x, sort_keys=True, default=str)


# ── 2.22: findings corpus ───────────────────────────────────────────────────

POOL = """pragma solidity ^0.8.0;
contract Pool {
    uint256 public reserve;
    function donate(uint256 a) external {
        reserve += a; // SMELL
    }
    function sync() external {
        reserve = 0; // SMELL
    }
}
"""


@pytest.fixture
def corpus_repo(tmp_path, monkeypatch):
    from audit_core.phases.p2_threat_modeling import findings_corpus as fc

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Pool.sol").write_text(POOL)
    pattern = fc.CorpusPattern(
        id="T-1", category="amm", title="donation inflates reserve", smell=r"SMELL",
        severity_prior="high", preconditions=("reserve is read from balanceOf",))
    monkeypatch.setattr(fc, "load_corpus", lambda: (pattern,))
    return repo


def test_checklist_no_key_is_byte_identical(corpus_repo, tmp_path):
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p2_threat_modeling.findings_corpus import build_checklist

    src = gather_sources(corpus_repo)
    a = build_checklist({}, src, repo=corpus_repo, jev_root=tmp_path)
    assert _dump(a) == _dump(build_checklist({}, src))
    assert "lowProbability" not in a


def test_checklist_precondition_contradicted_is_below_threshold(corpus_repo, tmp_path):
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p2_threat_modeling.findings_corpus import build_checklist

    def answers(name, q, state):
        if name.startswith("precondition"):
            # the questions read the corpus preconditions
            assert "balanceOf" in q["instructions"]
            return 0.9 if state["name"] == "donate" else 0.1
        return 0.8

    with jev.override_transport(StubTransport(answers)):
        out = build_checklist({}, gather_sources(corpus_repo), repo=corpus_repo,
                              jev_root=tmp_path)
    item = out["items"][0]
    assert [s["line"] for s in item["sites"]] == [5]
    assert item["lowProbabilitySites"][0]["jevPreconditionProbability"] == 0.1
    assert item["rank"] == 0.9
    assert item["sites"][0]["jev"]["precondition"]["jevDecisionId"] in _ids(tmp_path)
    assert item["jev"]["relevant"]["heuristicValue"] is False  # smell-only match

    with jev.override_transport(StubTransport(lambda n, q, s: 0.05)):
        out = build_checklist({}, gather_sources(corpus_repo), repo=corpus_repo,
                              jev_root=tmp_path / "second")
    assert out["items"] == [] and out["lowProbability"][0]["id"] == "T-1"
