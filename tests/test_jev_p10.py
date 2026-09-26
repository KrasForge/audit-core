"""Phase 10 Jev consumers: 10.1-10.13 (#3722). The no-key path is unchanged;
with a stub each answer fills its field beside the heuristic value and a
decision id, and the offline-testable acceptance bullets hold."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.phases.p10_monitoring import jev_signals as js10
from audit_core.phases.p10_monitoring.automated_monitoring import run_monitoring_setup
from audit_core.phases.p10_monitoring.bounty_dedup import run_bounty_dedup
from audit_core.phases.p10_monitoring.manual_monitoring import (
    _DEFAULT_THRESHOLDS,
    _THRESHOLD_TIERS,
    run_manual_monitoring,
)
from audit_core.phases.p10_monitoring.monitor_lowering import run_exploit_monitors
from audit_core.phases.p10_monitoring.monitor_placement import run_monitor_placement
from audit_core.phases.p10_monitoring.semi_automated_monitoring import (
    run_semi_automated_monitoring,
)
from audit_core.reaudit_delta import run_reaudit_delta

VAULT = """pragma solidity ^0.8.0;
contract Vault {
    event Withdrawn(address indexed who, uint256 amt);
    mapping(address => uint256) balances;
    function setFee(uint256 f) external { fee = f; }
    function withdrawTreasury(address to) external { payable(to).transfer(address(this).balance); }
    function withdraw(uint256 amt) external {
        balances[msg.sender] -= amt;
        emit Withdrawn(msg.sender, amt);
    }
}
"""
PROXY = """pragma solidity ^0.8.0;
contract Proxy {
    function upgradeTo(address impl) external { _impl = impl; }
}
"""
POOL = """pragma solidity ^0.8.0;
contract Pool {
    function drain(uint256 a) external { x = a; }
}
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "Vault.sol").write_text(VAULT)
    (r / "src" / "Proxy.sol").write_text(PROXY)
    (r / "src" / "Pool.sol").write_text(POOL)
    return r


@pytest.fixture
def out(tmp_path: Path) -> Path:
    p = tmp_path / "out" / "p10_monitoring"
    p.mkdir(parents=True)
    return p


def _stub(fn):
    return jev.override_transport(StubTransport(fn))


def _s(state) -> str:
    return json.dumps(state)


def _ids_resolve(root: Path, data) -> None:
    known = {r["id"] for r in jev.load_decisions(root)}
    found = set(re.findall(jev.DECISION_ID_RE_SRC, json.dumps(data)))
    assert found, "expected at least one decision id"
    assert found <= known


def _no_jev(data) -> None:
    blob = json.dumps(data)
    assert '"jev"' not in blob and "jevDecisionId" not in blob


ACTORS = {"actors": [
    {"name": "owner", "trustLevel": "privileged", "powers": ["setFee (src/Vault.sol)"]},
    {"name": "treasurer", "trustLevel": "privileged",
     "powers": ["withdrawTreasury (src/Vault.sol)"]},
]}


def _invs(n=6):
    return {"accounting": [
        {"id": f"INV-{i}", "description": f"total supply must equal sum of balances case {i}"}
        for i in range(1, n + 1)]}


def _report(n=11):
    return {"findings": [
        {"id": f"F-{i}", "title": f"bug {i}", "severity": "high", "rootCause": f"cause {i}"}
        for i in range(1, n + 1)]}


REMEDIATION = {"operationalReadiness": {"monitoring": ["AddrChanged", "Withdrawn"]}}


def _setup(repo, out, **kw):
    args = {"actors": ACTORS, "invariants": _invs(), "report": _report(),
            "remediation": REMEDIATION, "value_flow": {"valueCustody": {"direct": True}},
            "scope": {"target": {"tvl": "$10M"}}}
    args.update(kw)
    return run_monitoring_setup(repo, output_dir=out, **args).to_dict()


# ── no key: byte-identical, nothing asked ───────────────────────────────────


def test_no_key_setup_is_unchanged_and_asks_nothing(repo, out, monkeypatch):
    monkeypatch.setattr(js10.SourceIndex, "__init__",
                        lambda *a, **k: pytest.fail("state built without a key"))
    data = _setup(repo, out)
    _no_jev(data)
    assert not (out.parent / jev.DECISIONS_FILE).exists()
    mons = data["monitoringPlan"]["monitors"]
    # today's plan: both privileged monitors `high`, the first five invariants,
    # every event, the first ten findings in report order
    assert [m["severity"] for m in mons if m["type"] == "privileged-action"] == ["high", "high"]
    inv = [m for m in mons if m["trigger"].startswith("invariant broken")]
    assert [m["trigger"][-6:] for m in inv] == [f"case {i}" for i in range(1, 6)]
    assert {m["trigger"] for m in mons if m["threshold"] == ""} == {"AddrChanged", "Withdrawn"}
    kf = [m for m in mons if m["type"] == "known-finding"]
    assert len(kf) == 10 and "F-11" not in json.dumps(kf)


def test_no_key_other_producers_unchanged(repo, out):
    placement = run_monitor_placement(
        {"valueCustody": {"ledgers": ["balances"]}},
        {"monitoringPlan": {"monitors": [{"id": "M1", "type": "invariant",
                                          "trigger": "withdraw() called"}]}},
        None, repo=repo, audit_output=out.parent).to_dict()
    _no_jev(placement)
    assert placement["uncovered"][0]["flow"] == "balances"
    pats = run_exploit_monitors(None, {"findings": [{"id": "F-1", "callSequence": ["withdraw(uint256)"]}]},
                                repo=repo, audit_output=out.parent).to_dict()
    _no_jev(pats)
    assert pats["patterns"][0]["events"] == ["Withdraw"]
    delta = run_reaudit_delta([{"id": "F-1", "status": "open"}], [{"id": "F-9", "status": "open"}],
                              changes=[{"kind": "upgrade", "target": "Vault"}], in_scope=["src/Vault.sol"],
                              repo=repo, audit_output=out.parent)
    _no_jev(delta)
    assert delta["new"] == ["F-9"] and delta["newlyFixed"] == ["F-1"]
    assert "pairedByIdentity" not in delta and delta["changeDecisions"][0]["action"] == "re-scope"
    assert not (out.parent / jev.DECISIONS_FILE).exists()


# ── 10.1 monitor severity ───────────────────────────────────────────────────


def _fn_default(name, q, state):
    return 0.9 if q["type"] == "noul" else None


def test_10_1_severity_scored_per_actor(repo, out):
    def fn(name, q, state):
        if name == "severity":
            return 3 if "withdrawTreasury" in _s(state) else 1
        return _fn_default(name, q, state)

    with _stub(fn):
        data = _setup(repo, out)
    priv = [m for m in data["monitoringPlan"]["monitors"] if m["type"] == "privileged-action"]
    by_owner = {m["owner"]: m for m in priv}
    assert by_owner["owner"]["severity"] == "medium"
    assert by_owner["treasurer"]["severity"] == "critical"
    for m in data["monitoringPlan"]["monitors"]:
        assert m.get("jev"), m  # every emitted monitor carries a decision or heuristicValue
    assert by_owner["owner"]["jev"]["severity"]["heuristicValue"] == "high"
    _ids_resolve(out.parent, data)


# ── 10.2 invariant selection ────────────────────────────────────────────────


def test_10_2_top_n_by_importance_and_coverage_agrees(repo, out):
    def fn(name, q, state):
        desc = _s(state)
        if name == "importance":
            return 0 if "case 1\"" in desc else 4 if "case 6\"" in desc else 2
        if name == "observability":
            return "per-block-state"
        return _fn_default(name, q, state)

    with _stub(fn):
        data = _setup(repo, out)
    inv_mons = [m for m in data["monitoringPlan"]["monitors"]
                if m["trigger"].startswith("invariant broken")]
    assert inv_mons[0]["trigger"].endswith("case 6")
    assert not any(m["trigger"].endswith("case 1") for m in inv_mons)
    assert all("importance" in m["jev"] for m in inv_mons)
    cov = {e["invariantId"]: e for e in data["invariantCoverage"]["entries"]}
    assert cov["INV-1"]["status"] == "unmonitored"
    assert cov["INV-6"]["status"] == "monitored"
    assert cov["INV-6"]["monitorId"] == inv_mons[0]["id"]
    assert cov["INV-6"]["jev"]["observability"]["heuristicValue"].startswith("monitorable")


def test_10_2_offchain_choice_drives_both(repo, out):
    def fn(name, q, state):
        if name == "observability":
            return "off-chain" if "case 2\"" in _s(state) else "per-block-state"
        return _fn_default(name, q, state)

    with _stub(fn):
        data = _setup(repo, out)
    cov = {e["invariantId"]: e for e in data["invariantCoverage"]["entries"]}
    assert cov["INV-2"]["status"] == "unmonitorable-offchain"
    assert cov["INV-2"]["jev"]["observability"]["applied"] is True
    assert not any(m["trigger"].endswith("case 2") for m in data["monitoringPlan"]["monitors"])
    assert data["invariantCoverage"]["monitored"] == 5


# ── 10.3 event relevance ────────────────────────────────────────────────────


def test_10_3_library_event_dropped_fund_event_kept(repo, out):
    def fn(name, q, state):
        if name == "securityRelevant":
            return 0.9 if state.get("event") == "Withdrawn" else 0.1
        return _fn_default(name, q, state)

    stub = StubTransport(fn)
    with jev.override_transport(stub):
        data = _setup(repo, out)
    triggers = [m["trigger"] for m in data["monitoringPlan"]["monitors"]]
    assert "Withdrawn" in triggers and "AddrChanged" not in triggers
    skipped = data["monitoringPlan"]["jev"]["skippedEvents"]
    assert skipped[0]["event"] == "AddrChanged" and skipped[0]["jevProbability"] == 0.1
    ev_state = next(c["state"] for c in stub.calls if c["state"].get("event") == "Withdrawn")
    assert "emit Withdrawn" in _s(ev_state["emitters"])


# ── 10.4 known findings ─────────────────────────────────────────────────────


def test_10_4_likelihood_orders_and_unobservable_dropped(repo, out):
    def fn(name, q, state):
        fid = state.get("finding", {}).get("id")
        if name == "likelihood":
            return 4 if fid == "F-11" else 1
        if name == "observable":
            return 0.1 if fid == "F-3" else 0.9
        return _fn_default(name, q, state)

    with _stub(fn):
        data = _setup(repo, out)
    kf = [m for m in data["monitoringPlan"]["monitors"] if m["type"] == "known-finding"]
    blob = json.dumps(kf)
    assert "F-11" in kf[0]["trigger"]
    assert "F-3 " not in blob
    assert len(kf) <= 10
    assert all(m["severity"] == "high" for m in kf)  # the finding's severity never moves
    assert data["monitoringPlan"]["jev"]["skippedFindings"][0]["finding"] == "F-3"


# ── 10.5 pause paths (shares 9.4) ───────────────────────────────────────────


def test_10_5_pause_covers_fund_paths(tmp_path, out):
    r = tmp_path / "prepo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "A.sol").write_text(
        "import './Pausable.sol';\ncontract A is Pausable {\n"
        "  function withdraw() external { x = 1; }\n}\n")
    (r / "src" / "B.sol").write_text(
        "contract B is Pausable {\n  function withdraw() external whenNotPaused { x = 1; }\n}\n")
    nm = r / "contracts" / "node_modules" / "oz"
    nm.mkdir(parents=True)
    (nm / "Pausable.sol").write_text("contract Pausable { function _pause() internal {} }\n")

    no_key = run_monitoring_setup(r, output_dir=out).to_dict()["incidentResponse"]
    assert "src/A.sol" in no_key["pausePaths"]

    stub = StubTransport(lambda n, q, st: (0.9 if "whenNotPaused" in _s(st) else 0.1)
                         if n == "emergencyStop" else 0.9 if q["type"] == "noul" else None)
    with jev.override_transport(stub):
        ir = run_monitoring_setup(r, output_dir=out).to_dict()["incidentResponse"]
    assert ir["pausePaths"] == ["src/B.sol"]
    assert "src/A.sol" in ir["jev"]["pausePaths"]["heuristicValue"]
    assert not any("node_modules" in _s(c["state"]) for c in stub.calls)
    # the shared 9.4 question, asked verbatim
    q = next(c["questions"] for c in stub.calls if "emergencyStop" in c["questions"])
    from audit_core.jev_questions import EMERGENCY_STOP
    assert q["emergencyStop"] == EMERGENCY_STOP.wire()


# ── 10.6 escalation ─────────────────────────────────────────────────────────


def test_10_6_escalation_from_powers(repo, out):
    actors = {"actors": [
        {"name": "guardian", "trustLevel": "privileged", "powers": []},
        {"name": "operator", "trustLevel": "privileged", "powers": ["upgradeTo (src/Proxy.sol)"]},
    ]}
    no_key = run_monitoring_setup(repo, actors=actors, output_dir=out).to_dict()
    tree = no_key["incidentResponse"]["escalationTree"]
    assert tree.index("guardian") > tree.index("operator")

    def fn(name, q, state):
        if name == "escalationClass":
            return "governance-or-multisig" if "upgradeTo" in _s(state) else "operator"
        return _fn_default(name, q, state)

    with _stub(fn):
        ir = run_monitoring_setup(repo, actors=actors, output_dir=out).to_dict()["incidentResponse"]
    tree = ir["escalationTree"]
    assert tree.index("guardian") < tree.index("operator")
    rows = {r["actor"]: r for r in ir["jev"]["escalationTree"]}
    assert rows["guardian"]["heuristicValue"] == "security-responder"
    assert rows["operator"]["answer"] == "governance-or-multisig"


def test_10_6_low_confidence_is_unknown(repo, out):
    actors = {"actors": [{"name": "guardian", "trustLevel": "privileged", "powers": []}]}

    def fn(name, q, state):
        if name == "escalationClass":
            return {"type": "choice", "choice": "operator", "confidence": 0.3,
                    "probabilities": {"operator": 0.3}}
        return _fn_default(name, q, state)

    with _stub(fn):
        ir = run_monitoring_setup(repo, actors=actors, output_dir=out).to_dict()["incidentResponse"]
    row = ir["jev"]["escalationTree"][0]
    assert row["answer"] == "unknown" and row["applied"] is False


# ── 10.7 per-change re-scope ────────────────────────────────────────────────


def test_10_7_changes_classified(repo, out):
    changes = [{"kind": "code-change", "files": ["src/Comment.sol"], "change": "comment only"},
               {"kind": "code-change", "files": ["src/Vault.sol"], "change": "withdraw body"}]

    def fn(name, q, state):
        comment = "comment only" in _s(state)
        if name == "action":
            return "no-op" if comment else "diff-aware-audit"
        if name == "reAuditPhase":
            return "3"
        return None

    with _stub(fn):
        d = run_reaudit_delta([], [], changes=changes, in_scope=["src"],
                              repo=repo, audit_output=out.parent)
    rows = d["changeDecisions"]
    assert rows[0]["action"] == "no-op" and rows[0]["reAuditPhase"] == ""
    assert rows[1]["action"] == "diff-aware-audit" and rows[1]["reAuditPhase"] == "3"
    assert rows[1]["jev"]["action"]["heuristicValue"] == "diff-aware-audit"
    _ids_resolve(out.parent, d)


def test_10_7_low_confidence_is_conservative(repo, out):
    def fn(name, q, state):
        return {"type": "choice", "choice": "no-op", "confidence": 0.2,
                "probabilities": {"no-op": 0.2}}

    with _stub(fn):
        d = run_reaudit_delta([], [], changes=[{"kind": "param-change", "target": "Vault"}],
                              in_scope=["src/Vault.sol"], repo=repo, audit_output=out.parent)
    row = d["changeDecisions"][0]
    assert row["action"] == "re-scope" and row["jev"]["action"]["answer"] == "unknown"


def test_10_7_hunk_and_function_in_state(repo, out):
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.email=a@b", "-c", "user.name=a", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "x"],
                   cwd=repo, check=True)
    (repo / "src" / "Vault.sol").write_text(VAULT.replace("-= amt;", "-= amt + 1;"))
    stub = StubTransport(lambda n, q, st: "diff-aware-audit" if n == "action" else "3")
    with jev.override_transport(stub):
        d = run_reaudit_delta([{"id": "F-1", "file": "src/Vault.sol", "status": "open"}],
                              [{"id": "F-1", "file": "src/Vault.sol", "status": "open"}],
                              changed_files=["src/Vault.sol"], in_scope=["src"], repo=repo,
                              audit_output=out.parent, diff_range=("HEAD", None))
    st = stub.calls[0]["state"]
    assert "amt + 1" in st["hunks"]["src/Vault.sol"]
    assert st["functions"][0]["name"] == "withdraw"
    assert st["baselineFindingLoci"][0]["id"] == "F-1"
    assert d["changeDecisions"][0]["action"] == "diff-aware-audit"


# ── 10.8 runbook applicability ──────────────────────────────────────────────


def _runbooks(repo, out, monitoring):
    scaffolds, _wf = run_semi_automated_monitoring(repo, monitoring, output_dir=out)
    return [s.id for s in scaffolds if s.type == "incident-runbook"]


def test_10_8_runbooks_gated(repo, out, tmp_path):
    base = {"incidentResponse": {"escalationTree": ["on-call"]}}
    no_key = _runbooks(repo, out, json.loads(json.dumps(base)))
    assert no_key == ["S-incident-pause", "S-incident-upgrade", "S-incident-rescue"]
    text = (out / "scaffolds" / "incident" / "pause_runbook.md").read_text()

    mon = json.loads(json.dumps(base))
    with _stub(lambda n, q, st: 0.05):
        assert _runbooks(repo, out, mon) == []
    rows = mon["incidentResponse"]["jev"]["runbooks"]
    assert set(rows) == {"pause", "upgrade", "rescue"}
    assert all(r["answer"] == "not-applicable" and r["reason"] for r in rows.values())

    out2 = tmp_path / "o2" / "p10_monitoring"
    out2.mkdir(parents=True)
    with _stub(lambda n, q, st: 0.95):
        assert len(_runbooks(repo, out2, json.loads(json.dumps(base)))) == 3
    assert (out2 / "scaffolds" / "incident" / "pause_runbook.md").read_text() == text


# ── 10.9 threshold tier ─────────────────────────────────────────────────────


def _vm_monitoring():
    return {"monitoringPlan": {"monitors": [
        {"id": "M1", "type": "value-movement", "threshold": "> configured per-tx and per-day cap",
         "severity": "critical"}]}}


def test_10_9_tier_by_tvl(repo, out):
    assert run_manual_monitoring(repo, _vm_monitoring()).monitoringPlan.monitors[0].threshold \
        == _DEFAULT_THRESHOLDS["value-movement"]

    def fn(name, q, state):
        return 0 if state.get("tvlUsd", 0) < 1e6 else 3

    got = {}
    with _stub(fn):
        for tvl in ("$200k", "$2B"):
            m = run_manual_monitoring(repo, _vm_monitoring(), output_dir=out,
                                      scope={"target": {"tvl": tvl}}).monitoringPlan.monitors[0]
            got[tvl] = m
    assert got["$200k"].threshold != got["$2B"].threshold
    for m in got.values():
        assert m.threshold in _THRESHOLD_TIERS["value-movement"]
        assert m.jev["threshold"]["heuristicValue"] == _DEFAULT_THRESHOLDS["value-movement"]


# ── 10.10 exploit-monitor event ─────────────────────────────────────────────


def test_10_10_declared_event_and_correlation(repo, out):
    validated = {"findings": [
        {"id": "F-1", "title": "drain via withdraw", "callSequence": ["withdraw(uint256)"]},
        {"id": "F-2", "title": "pool drain", "callSequence": ["drain(uint256)"]},
    ]}

    def fn(name, q, state):
        if name == "event":
            return "Withdrawn"
        if name == "correlation":
            return "Withdrawn.who"
        return None

    stub = StubTransport(fn)
    with jev.override_transport(stub):
        res = run_exploit_monitors(None, validated, repo=repo, audit_output=out.parent).to_dict()
    pat = res["patterns"][0]
    assert pat["events"] == ["Withdrawn"] and pat["sourceId"] == "F-1"
    step = pat["jev"]["steps"][0]
    assert step["event"]["heuristicValue"] == "Withdraw"
    assert step["correlationKey"]["answer"] == "who"
    flagged = res["skipped"][0]
    assert flagged["sourceId"] == "F-2"
    assert flagged["jev"]["steps"][0]["event"]["answer"] == "unknown"
    assert len(stub.calls) == 1  # Pool declares no event: nothing to choose, nothing asked


# ── 10.11 placement ─────────────────────────────────────────────────────────


def test_10_11_coverage_by_function(repo, out):
    vf = {"valueCustody": {"ledgers": ["balances"]}}
    mon = {"monitoringPlan": {"monitors": [
        {"id": "M1", "type": "invariant", "trigger": "withdraw() called"},
        {"id": "M2", "type": "failed-tx", "trigger": "reverts"}]}}

    def fn(name, q, state):
        if name.startswith("covers:"):
            return 0.9 if state["monitor"]["id"] == "M1" else 0.1
        return 2  # cost tier "3: an external feed poll"

    runs = []
    for _ in range(2):
        with _stub(fn):
            runs.append(run_monitor_placement(vf, mon, None, budget=5, repo=repo,
                                              audit_output=out.parent).to_dict())
    a, b = runs
    m1 = next(c for c in a["chosen"] + a["rejected"] if c["id"] == "M1")
    assert m1["covers"] == ["balances"] and m1["cost"] == 3
    assert m1["jev"]["covers"][0]["heuristicValue"] is False
    assert m1["costMeasured"] is False
    assert [c["id"] for c in a["chosen"]] == [c["id"] for c in b["chosen"]]
    assert a["covered"] == ["balances"]


# ── 10.12 re-audit pairing ──────────────────────────────────────────────────


def test_10_12_renumbered_pairs_and_missing_bucketed(repo, out):
    base = [{"id": "F-1", "title": "reentrancy in withdraw", "file": "src/Vault.sol",
             "status": "open", "severity": "high"},
            {"id": "F-2", "title": "fee rounding", "file": "src/Other.sol", "status": "open"}]
    cur = [{"id": "F-9", "title": "reentrancy in withdraw", "file": "src/Vault.sol",
            "status": "open", "severity": "high"}]

    def fn(name, q, state):
        bid = state["baseline"]["id"]
        if name.startswith("same:"):
            return 0.95 if bid == "F-1" else 0.05
        if name == "missing":
            return "out-of-rescanned-scope" if bid == "F-2" else "fixed"
        return None

    with _stub(fn):
        d = run_reaudit_delta(base, cur, changed_files=["src/Vault.sol"], in_scope=["src"],
                              repo=repo, audit_output=out.parent)
    assert "F-9" not in d["new"] and "F-1" not in d["newlyFixed"]
    assert d["stillOpen"] == ["F-9"]
    assert d["pairedByIdentity"][0]["baseline"] == "F-1"
    assert d["outOfRescannedScope"] == ["F-2"] and d["newlyFixed"] == []
    assert d["missingIdDecisions"][0]["heuristicValue"] == "newlyFixed"
    _ids_resolve(out.parent, d)


# ── 10.13 bounty dedup ──────────────────────────────────────────────────────

FINDINGS = {"findings": [
    {"id": "H-01", "title": "Reentrancy in withdraw drains the vault", "file": "src/Vault.sol",
     "rootCause": "external call before balance update in withdraw"},
    {"id": "M-01", "title": "Fee setter lacks bounds", "file": "src/Vault.sol",
     "rootCause": "setFee accepts any value"},
]}
SUBS = [
    {"id": "S-1", "title": "Vault can be emptied by re-entering withdraw",
     "description": "calling back into withdraw before the balance is written lets an "
                    "attacker take everything. key 0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
     "file": "src/Vault.sol"},
    {"id": "S-2", "title": "Pool drain rounding", "description": "Pool.drain rounds down",
     "file": "src/Pool.sol"},
]


def test_10_13_no_key_records_skip_and_no_record(repo, out):
    res = run_bounty_dedup(SUBS, FINDINGS, repo=repo, output_dir=out)
    assert res["records"] == [] and res["skippedReason"] == jev.SKIP_NO_KEY
    assert json.loads((out / "bounty-dedup.json").read_text())["records"] == []


def test_10_13_duplicate_ranked_and_redacted(repo, out):
    def fn(name, q, state):
        sub = state["submission"]["title"]
        return 0.93 if name == "dup:H-01" and "re-entering" in sub else 0.08

    stub = StubTransport(fn)
    with jev.override_transport(stub):
        res = run_bounty_dedup(SUBS, FINDINGS, repo=repo, output_dir=out)
    recs = {r["submission"]: r for r in res["records"]}
    assert recs["S-1"]["pairs"][0]["finding"] == "H-01"
    assert recs["S-1"]["pairs"][0]["jevDecisionId"] and recs["S-1"]["topMatch"] == "H-01"
    assert not any(p["probableDuplicate"] for p in recs["S-2"]["pairs"])
    assert "4c0883a6" not in json.dumps([c["state"] for c in stub.calls])
    assert all("status" not in r for r in res["records"])  # never sets a submission status


def test_10_13_wired_through_monitor_finalize(repo, out):
    with _stub(lambda n, q, st: 0.9):
        run_manual_monitoring(repo, {}, report=FINDINGS, output_dir=out, submissions=SUBS)
    assert json.loads((out / "bounty-dedup.json").read_text())["status"] == "run"
