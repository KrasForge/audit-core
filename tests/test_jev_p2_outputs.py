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


# ── 2.23 / 2.24: threat outputs ─────────────────────────────────────────────

ENGINE = """pragma solidity ^0.8.0;
interface ICSSR { function getPrice(address) external view returns (uint256); }
contract MochiEngine {
    ICSSR public cssr;
    address public governance;
    modifier onlyGov() { require(msg.sender == governance, "gov"); _; }
    function changeCSSR(ICSSR c) external onlyGov { cssr = c; }
    function changeNothing(uint256 x) external onlyGov { x; }
}
"""
ACTORS = {"actors": [{"name": "governance", "instant": True,
                      "powers": ["changeCSSR (src/MochiEngine.sol)",
                                 "changeNothing (src/MochiEngine.sol)"]}]}


@pytest.fixture
def engine_repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "MochiEngine.sol").write_text(ENGINE)
    return repo


def _threat_outputs(repo, out):
    from audit_core.phases.p2_threat_modeling.threat_outputs import run_threat_outputs

    tm = {"riskClusters": [{"name": "governance-takeover", "risks": ["seize admin"]},
                           {"name": "bridge-replay", "risks": ["replay a message"]}]}
    return run_threat_outputs(repo, ACTORS, tm, output_dir=out, invariants={}).to_dict()


def test_threat_outputs_no_key_is_byte_identical(engine_repo, tmp_path):
    out = tmp_path / "a" / "p2_threat_modeling"
    a = _threat_outputs(engine_repo, out)
    b = _threat_outputs(engine_repo, None)
    assert _dump(a) == _dump(b)
    assert all("jev" not in e for e in a["privilegeMatrix"])
    assert all("applicability" not in h for h in a["hypotheses"])
    assert not (tmp_path / "a" / jev.DECISIONS_FILE).exists()


def _outputs_answers(name, q, state):
    if name in ("canSteal", "canFreeze", "canBrick"):
        return 0.92 if (name == "canSteal" and state.get("name") == "changeCSSR") else 0.05
    if name.startswith("applies"):
        text = state["hypotheses"][int(name[7:])]["hypothesis"]
        return 0.9 if "replay" in text else 0.1
    return None


def test_privilege_matrix_flags_from_the_body(engine_repo, tmp_path):
    root = tmp_path / "out"
    with jev.override_transport(StubTransport(_outputs_answers)):
        tm = _threat_outputs(engine_repo, root / "p2_threat_modeling")
    pm = {e["function"].split(" ")[0]: e for e in tm["privilegeMatrix"]}
    cssr = pm["changeCSSR"]
    # the keyword table already catches "cssr"; the flag now comes from the Noul
    assert cssr["canSteal"] is True
    assert cssr["jev"]["canSteal"]["heuristicValue"] is True
    assert cssr["jev"]["canSteal"]["jevDecisionId"] in _ids(root)
    assert pm["changeNothing"]["canSteal"] is False
    assert pm["changeNothing"]["jev"]["canBrick"]["jevProbability"] == 0.05


def test_privilege_matrix_model_flags_a_keyword_miss():
    from audit_core.jev import Noul
    from audit_core.phases.p2_threat_modeling.threat_outputs import _build_privilege_matrix

    actors = {"actors": [{"name": "gov", "powers": ["swapTheFeed"]}]}
    assert _build_privilege_matrix(actors)[0].canSteal is False
    with jev.override_transport(StubTransport(lambda n, q, s: 0.9 if n == "canSteal" else 0.1)):
        res = jev.session(None).ask({"f": "swapTheFeed"},
                                    {k: Noul(k) for k in ("canSteal", "canFreeze", "canBrick")})
    entry = _build_privilege_matrix(actors, {("gov", "swapTheFeed"): res.answers})[0]
    assert entry.canSteal is True and entry.jev["canSteal"]["heuristicValue"] is False


def test_hypotheses_are_ordered_by_applicability(engine_repo, tmp_path):
    root = tmp_path / "out"
    with jev.override_transport(StubTransport(_outputs_answers)):
        tm = _threat_outputs(engine_repo, root / "p2_threat_modeling")
    hyps = tm["hypotheses"]
    assert "replay" in hyps[0]["hypothesis"]
    takeover = [i for i, h in enumerate(hyps) if "governance-takeover" in h["hypothesis"]]
    assert takeover and all(i > 0 for i in takeover)
    assert all("applicability" in h and h["jev"]["applicability"]["jevDecisionId"]
               for h in hyps)


# ── 2.25: post-triage violated assumptions ──────────────────────────────────


def test_violation_join_uses_the_model_when_tokens_miss(tmp_path):
    from audit_core.phases.p2_threat_modeling.threat_outputs import (
        ask_violation_answers,
        find_violated_environment_assumptions,
    )

    tm = {"environmentAssumptions": [
        {"assumption": "Rebasing balances are never held", "enforcedInCode": False,
         "breakageConsequence": "loss of funds"},
    ]}
    triage = {"confirmedLeads": [
        {"detector": "unchecked-transfer", "file": "src/X.sol", "line": 3,
         "reason": "return value ignored"},
    ]}
    assert find_violated_environment_assumptions(tm, triage) == []
    with jev.override_transport(StubTransport(lambda n, q, s: 0.8)):
        answers = ask_violation_answers(tm, triage, None, tmp_path)
        joined = find_violated_environment_assumptions(tm, triage, answers=answers)
    assert len(joined) == 1
    prov = joined[0]["matchingFindings"][0]["jev"]["violation"]
    assert prov["heuristicValue"] is False and prov["jevDecisionId"] in _ids(tmp_path)
