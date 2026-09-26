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


# ── 2.26 / 2.27: world model ────────────────────────────────────────────────

BRIDGES = """pragma solidity ^0.8.0;
contract BridgeA {
    mapping(uint64 => bool) public usedNonce;
    mapping(address => uint256) public unrelated;
    mapping(address => uint256) public credit;
    function sendA(bytes calldata p) external { emit Sent(p); }
    function receiveA(uint64 nonce, bytes calldata p) external {
        require(!usedNonce[nonce], "replay");
        usedNonce[nonce] = true;
    }
    event Sent(bytes p);
}
contract BridgeB {
    function sendB(bytes calldata p) external { emit Sent(p); }
    function receiveB(uint64 nonce, bytes calldata p) external { p; nonce; }
    event Sent(bytes p);
}
"""


@pytest.fixture
def bridge_repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Bridges.sol").write_text(BRIDGES)
    return repo


def _code_scan():
    f = "src/Bridges.sol"
    return {"messagePatterns": [
        {"pattern": "send", "contract": "BridgeA", "function": "sendA", "file": f, "line": 6},
        {"pattern": "receive", "contract": "BridgeA", "function": "receiveA", "file": f,
         "line": 7},
        {"pattern": "nonce-check", "contract": "BridgeA", "function": "receiveA", "file": f,
         "line": 8, "snippet": "require(!usedNonce[nonce])"},
        {"pattern": "send", "contract": "BridgeB", "function": "sendB", "file": f, "line": 14},
        {"pattern": "receive", "contract": "BridgeB", "function": "receiveB", "file": f,
         "line": 15},
    ], "oappFeatures": [], "bugCandidates": []}


def _catalog(repo, out):
    from audit_core.phases.p2_threat_modeling.world_model import run_message_catalog

    return run_message_catalog(repo, code_scan=_code_scan(), output_dir=out)


def test_message_catalog_no_key_is_byte_identical(bridge_repo, tmp_path):
    a = _catalog(bridge_repo, tmp_path / "a" / "p2_threat_modeling")
    assert _dump(a) == _dump(_catalog(bridge_repo, None))
    assert all("jev" not in e and "pairedHandler" not in e for e in a["edges"])
    assert {e["replayProtected"] for e in a["edges"]} == {True}  # protocol-wide
    assert not (tmp_path / "a" / jev.DECISIONS_FILE).exists()


def _edge_answers(name, q, state):
    recv = (state.get("receive") or {}).get("function") or ""
    if name == "replayProtected":
        return 0.95 if "usedNonce" in recv else 0.05
    if name == "failable":
        return 0.5  # not confident: must land as unknown, never True
    if name == "handler":
        return "BridgeA.receiveA" if "sendA" in state["send"]["function"] else "none"
    return 0.9


def test_message_catalog_per_edge_semantics(bridge_repo, tmp_path):
    root = tmp_path / "out"
    with jev.override_transport(StubTransport(_edge_answers)):
        cat = _catalog(bridge_repo, root / "p2_threat_modeling")
    by = {e["srcFunction"]: e for e in cat["edges"]}
    assert by["sendA"]["replayProtected"] is True
    assert by["sendB"]["replayProtected"] is False
    assert by["sendB"]["jev"]["replayProtected"]["heuristicValue"] is True
    assert by["sendA"]["failable"] == "unknown"  # #2556: no longer hard True
    assert by["sendA"]["pairedHandler"] == "BridgeA.receiveA"
    assert "pairedHandler" not in by["sendB"]
    assert by["sendA"]["jev"]["ordered"]["jevDecisionId"] in _ids(root)


def test_cross_instance_binds_the_chosen_ledger(bridge_repo, tmp_path):
    from audit_core.phases.p2_threat_modeling.world_model import (
        _value_holding_state,
        run_cross_instance_invariants,
    )

    ledgers = _value_holding_state(bridge_repo)
    assert ledgers[0] != "credit" and "credit" in ledgers
    catalog = {"edges": [{"id": "MSG-001"}]}
    plain = run_cross_instance_invariants(bridge_repo, message_catalog=catalog)
    assert "jev" not in plain["invariants"][0]

    def answers(name, q, state):
        return "credit" if name == "ledger" else "none"

    root = tmp_path / "out"
    with jev.override_transport(StubTransport(answers)):
        out = run_cross_instance_invariants(bridge_repo, message_catalog=catalog,
                                            output_dir=root / "p2_threat_modeling")
    cons = next(i for i in out["invariants"] if i["family"] == "conservation")
    assert "credit" in cons["expression"] and "backingOf(credit)" in cons["expression"]
    assert cons["jev"]["ledger"]["heuristicValue"] == ledgers[0]
    assert cons["jev"]["ledger"]["jevDecisionId"] in _ids(root)


# ── 2.28: state machine signals ─────────────────────────────────────────────

AUCTION = """pragma solidity ^0.8.0;
contract Auction {
    enum Status { Created, Active, Paused, Closed }
    Status public status;
    address owner;
    modifier onlyOwner() { require(msg.sender == owner, "o"); _; }
    function start() external onlyOwner {
        require(status == Status.Created, "s");
        status = Status.Active;
    }
    function pause() external onlyOwner {
        require(status == Status.Active, "a");
        status = Status.Paused;
    }
    function resume() external {
        require(status == Status.Paused, "p");
        status = Status.Active;
    }
    function close() external {
        require(status == Status.Active, "a");
        status = Status.Closed;
    }
}
"""


@pytest.fixture
def auction_repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "contracts").mkdir(parents=True)
    (repo / "contracts" / "Auction.sol").write_text(AUCTION)
    return repo


def _sm(repo, out):
    from audit_core.phases.p2_threat_modeling.state_machine_analysis import (
        run_state_machine_analysis,
    )

    return run_state_machine_analysis(repo, output_dir=out).to_dict()


def _risk_key(r):
    return (r["category"], r["contract"], r["function"], r["fromState"], r["toState"],
            r["description"])


def test_state_machine_signals(auction_repo, tmp_path):
    plain = _sm(auction_repo, None)
    assert all("modelSignal" not in r for r in plain["risks"])
    assert all("terminalSignals" not in m for m in plain["machines"])

    def answers(name, q, state):
        if name.startswith("terminal:"):
            return 0.95
        if name.startswith("reversal:"):
            return 0.9  # resume() is an intended reversal
        if name.startswith("access:"):
            n = int(name.split(":")[1])
            fn = state["transitions"][n]["function"]
            return 0.5 if fn == "close" else 0.05  # close: not confident
        return None

    root = tmp_path / "out"
    with jev.override_transport(StubTransport(answers)):
        signed = _sm(auction_repo, root / "p2_threat_modeling")
    # the set of risks is identical; only modelSignal and the order differ
    strip = [{k: v for k, v in r.items() if k != "modelSignal"} for r in signed["risks"]]
    assert sorted(map(_risk_key, strip)) == sorted(map(_risk_key, plain["risks"]))
    m = signed["machines"][0]
    assert m["terminalSignals"]["Closed"]["reading"] == "true"
    assert m["terminalSignals"]["Closed"]["jevDecisionId"] in _ids(root)
    back = next(r for r in signed["risks"] if r["category"] == "backward-transition")
    assert back["modelSignal"]["signal"] == "intendedReversal"
    assert signed["risks"][-1] is not None and signed["risks"][-1]["category"] == \
        "backward-transition"  # the benign reading sinks it
    close = next(r for r in signed["risks"]
                 if r["category"] == "no-access-control" and r["function"] == "close")
    assert close["modelSignal"]["reading"] == "unknown"


# ── 2.29: assumption ledger ─────────────────────────────────────────────────

LEDGER_STMTS = [
    # #2521: a benign vote-escrow lock, which older ladders called liveness
    "Users lock tokens for 4 years and the owner sets the multiplier",
    # #1834-style: "deadline" is timing, not a dead channel
    "The keeper calls settle before the deadline",
]


def _ledger(out):
    from audit_core.models import AssumptionLivenessInput
    from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
        analyze_assumption_liveness,
    )

    inp = AssumptionLivenessInput(manualAssumptions=list(LEDGER_STMTS))
    return analyze_assumption_liveness(inp, output_dir=out).to_dict()


def test_ledger_no_key_is_byte_identical(tmp_path):
    a = _ledger(tmp_path / "a" / "p2_threat_modeling")
    b = _ledger(None)
    assert _dump(a) == _dump(b)
    assert all("jev" not in r for r in a["ledger"])
    assert not (tmp_path / "a" / jev.DECISIONS_FILE).exists()


def test_ledger_columns_from_choices(tmp_path):
    plain = {r["statement"]: r for r in _ledger(None)["ledger"]}

    def answers(name, q, state):
        stmt = state["assumption"]
        table = {
            "dependencyType": "config" if "lock" in stmt else "external-actor",
            "impactClass": "operational-friction" if "lock" in stmt else "liveness-failure",
            "detectability": "observable",
            "recoverability": "privileged-recovery" if "lock" in stmt else "permissionless-recovery",
            "owner": "protocol-operator" if "lock" in stmt else "infrastructure-provider",
            "whatBreaksIfFalse": "config-drift" if "lock" in stmt else "stuck-operations",
            "whoPaysRecoveryCost": "protocol-operator" if "lock" in stmt else "anyone",
        }
        return table[name]

    root = tmp_path / "out"
    with jev.override_transport(StubTransport(answers)):
        rep = _ledger(root / "p2_threat_modeling")
    rows = {r["statement"]: r for r in rep["ledger"]}
    keeper = rows[LEDGER_STMTS[1]]
    assert keeper["dependencyType"] == "external-actor"
    assert keeper["recoverability"] == "permissionless-recovery"
    assert keeper["permissionlessRecovery"] is True
    assert keeper["whatBreaksIfFalse"] == "Pending operations never executed; messages stuck"
    assert keeper["whoPaysRecoveryCost"] == "anyone (permissionless)"
    assert keeper["status"] == "unverified"  # never model-set
    for col, prov in keeper["jev"].items():
        assert prov["heuristicValue"] == plain[LEDGER_STMTS[1]][col]
        assert prov["jevDecisionId"] in _ids(root)
