"""Phase 10 typed-decision consumers (#3722, children #3883 to #3898).

Each test pins one of three things per issue: (a) without the key the
transport is never called and the artifact carries nothing new; (b) with a stub
transport the documented effect appears, and only that effect; (c) the issue's
own acceptance bullets. The stub decides every answer, so what is under test is
where an answer lands and what it may not touch, never whether a finding
appears.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.phases.p10_monitoring import automated_monitoring as am
from audit_core.phases.p10_monitoring import jev_p10
from audit_core.phases.p10_monitoring.semi_automated_monitoring import (
    run_semi_automated_monitoring,
)
from tests import jev_p2_stub as stub

# The shared fixtures, bound by assignment so each module collects them.
_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

VAULT = """\
pragma solidity ^0.8.0;
import "../lib/oz/Pausable.sol";

contract Vault is Pausable {
    event Withdrawn(address indexed user, uint256 amount);
    event FeeSet(uint256 fee);
    uint256 public fee;

    function withdraw(uint256 amount) external {
        emit Withdrawn(msg.sender, amount);
    }

    function setFee(uint256 f) external onlyOwner {
        fee = f;
        emit FeeSet(f);
    }

    function sweepTreasury(address to) external onlyOwner {
        payable(to).transfer(address(this).balance);
    }

    function upgradeTo(address impl) external onlyOwner {
        _impl = impl;
    }
}
"""

PAUSABLE = """\
pragma solidity ^0.8.0;
abstract contract Pausable {
    function _pause() internal { paused = true; }
    modifier whenNotPaused() { _; }
}
"""

ENS = """\
pragma solidity ^0.8.0;
contract Resolver {
    event AddrChanged(bytes32 indexed node, address a);
    function setAddr(bytes32 node, address a) external { emit AddrChanged(node, a); }
}
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "target"
    (r / "src").mkdir(parents=True)
    (r / "src" / "Vault.sol").write_text(VAULT)
    (r / "lib" / "oz").mkdir(parents=True)
    (r / "lib" / "oz" / "Pausable.sol").write_text(PAUSABLE)
    (r / "lib" / "ens").mkdir(parents=True)
    (r / "lib" / "ens" / "Resolver.sol").write_text(ENS)
    return r


ACTORS = {"actors": [
    {"name": "feeAdmin", "powers": ["setFee"]},
    {"name": "treasurer", "powers": ["sweepTreasury"]},
    {"name": "guardian", "trustLevel": "trusted"},
    {"name": "operator", "powers": ["upgradeTo"]},
]}
VALUE_FLOW = {"valueCustody": {"direct": True, "ledgers": ["balances"]},
              "feeExtractionPoints": ["fee"]}
INVARIANTS = {"accounting": [
    {"id": f"INV-{i}", "description": f"balance invariant number {i} must hold"}
    for i in range(1, 7)
]}
REMEDIATION = {"operationalReadiness": {"monitoring": ["AddrChanged", "Withdrawn"],
                                        "emergencyProcedures": ""}}
REPORT = {"findings": [
    {"id": f"F-{i}", "title": f"finding {i}", "severity": "high"} for i in range(1, 12)
]}


def _run(repo: Path, out: Path, **kw):
    args = {"remediation": REMEDIATION, "report": REPORT, "actors": ACTORS,
            "value_flow": VALUE_FLOW, "invariants": INVARIANTS,
            "fingerprint": {"upgradeModel": "none"}, "output_dir": out / "p10_monitoring"}
    args.update(kw)
    return am.run_monitoring_setup(repo, **args)


def _keys(obj) -> set[str]:
    out: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(k)
            out |= _keys(v)
    elif isinstance(obj, list):
        for v in obj:
            out |= _keys(v)
    return out


def _ids_resolve(artifact: dict, root: Path) -> None:
    ids = {d["id"] for d in jev.load_decisions(root)["decisions"]}
    carried = [i for _p, i in jev.decision_ids_in(artifact)]
    assert carried, "a keyed run must carry decision ids"
    assert set(carried) <= ids


# ── (a) keyless: nothing asked, nothing added ──────────────────────────────


def test_keyless_monitoring_setup_unchanged(keyless, repo, tmp_path):
    out = _run(repo, tmp_path / "out").to_dict()
    assert "jev" not in _keys(out)
    assert not (tmp_path / "out" / "jev-decisions.json").exists()
    mons = out["monitoringPlan"]["monitors"]
    # Today's selection: the first five invariants in bucket order, every event
    # name, the first ten findings in report order, per-type severities.
    inv = [m for m in mons if m["trigger"].startswith("invariant broken")]
    assert [m["trigger"][-18:] for m in inv] == [
        f"number {i} must hold" for i in range(1, 6)]
    assert {m["trigger"] for m in mons if m["severity"] == "medium"} == {"AddrChanged", "Withdrawn"}
    kf = [m for m in mons if m["type"] == "known-finding"]
    assert [m["trigger"].split(": ")[1].split(" ")[0] for m in kf] == [f"F-{i}" for i in range(1, 11)]
    assert {m["severity"] for m in mons if m["type"] == "privileged-action"} == {"high"}
    assert out["incidentResponse"]["escalationTree"][:3] == ["on-call", "security-lead", "treasurer"]


def test_keyless_runbooks_all_emitted(keyless, repo, tmp_path):
    mon = _run(repo, tmp_path / "out").to_dict()
    scaffolds, _ = run_semi_automated_monitoring(repo, mon)
    assert {s.id for s in scaffolds if s.type == "incident-runbook"} == {
        "S-incident-pause", "S-incident-upgrade", "S-incident-rescue"}


# ── 10.1 severity per actor and flow (#3883) ───────────────────────────────


def test_severity_scored_per_actor(keyed, repo, tmp_path):
    def rule(name, q, state):
        if name == "severity":
            actor = (state.get("actor") or {}).get("name")
            return {"feeAdmin": 1, "treasurer": 3}.get(actor, 2)
        return None

    keyed(rule)
    mon = _run(repo, tmp_path / "out")
    pa = {m.owner: m for m in mon.monitoringPlan.monitors if m.type == "privileged-action"}
    assert pa["feeAdmin"].severity == "medium"
    assert pa["treasurer"].severity == "critical"
    assert pa["feeAdmin"].severity != pa["treasurer"].severity
    for m in pa.values():
        assert m.jev["severity"]["heuristicValue"] == "high"
        assert m.jev["severity"]["decisionId"].startswith("JEV-")
    # The state carries the power's body, so the answer is about the code.
    _ids_resolve(mon.to_dict(), tmp_path / "out")


def test_severity_unconfident_keeps_literal(keyed, repo, tmp_path):
    fake = keyed()
    orig = fake.__call__

    def low_conf(state, questions, model):
        resp = orig(state, questions, model)
        for a in resp["answers"].values():
            if a["type"] == "score":
                a["confidence"] = 0.2
        return resp

    jev.set_transport(low_conf)
    mon = _run(repo, tmp_path / "out")
    for m in mon.monitoringPlan.monitors:
        if m.type == "privileged-action":
            assert m.severity == "high"
            assert m.jev["severity"]["label"] == "unknown"


# ── 10.2 invariants by observability and importance (#3884) ────────────────


def test_invariant_top_n_by_importance(keyed, repo, tmp_path):
    def rule(name, q, state):
        inv = (state.get("invariant") or {}).get("id")
        if name == "importance":
            return 3 if inv == "INV-6" else (0 if inv == "INV-1" else 1)
        if name == "observability":
            return ("per-block-state", 0.9)
        return None

    keyed(rule)
    mon = _run(repo, tmp_path / "out")
    d = mon.to_dict()
    inv_mons = [m for m in d["monitoringPlan"]["monitors"]
                if m["trigger"].startswith("invariant broken")]
    texts = [m["trigger"] for m in inv_mons]
    assert texts[0].endswith("number 6 must hold")     # sixth in bucket order, first by score
    assert not any(t.endswith("number 1 must hold") for t in texts)  # displaced
    assert all("importance" in m["jev"] for m in inv_mons)
    cov = {e["invariantId"]: e for e in d["invariantCoverage"]["entries"]}
    assert cov["INV-6"]["status"] == "monitored"
    assert cov["INV-1"]["status"] == "unmonitored"
    # Coverage and monitor loop read one selection: every monitored entry's
    # monitorId names the monitor whose trigger carries its description.
    by_id = {m["id"]: m for m in inv_mons}
    for e in cov.values():
        if e["status"] == "monitored":
            assert by_id[e["monitorId"]]["trigger"].endswith(e["description"])
    _ids_resolve(d, tmp_path / "out")


def test_invariant_offchain_choice_drives_both(keyed, repo, tmp_path):
    def rule(name, q, state):
        inv = (state.get("invariant") or {}).get("id")
        if name == "observability":
            return ("off-chain", 0.9) if inv == "INV-2" else ("per-block-state", 0.9)
        return None

    keyed(rule)
    d = _run(repo, tmp_path / "out").to_dict()
    cov = {e["invariantId"]: e for e in d["invariantCoverage"]["entries"]}
    assert cov["INV-2"]["status"] == "unmonitorable-offchain"
    assert cov["INV-2"]["jev"]["observability"]["heuristicValue"] == "on-chain"
    assert not any(m["trigger"].endswith("number 2 must hold")
                   for m in d["monitoringPlan"]["monitors"])


# ── 10.3 event relevance (#3903) ───────────────────────────────────────────


def test_event_monitor_gated(keyed, repo, tmp_path):
    seen = {}

    def rule(name, q, state):
        if name == "relevant":
            seen[state["event"]] = state
            return 0.95 if state["event"] == "Withdrawn" else 0.05
        return None

    keyed(rule)
    mon = _run(repo, tmp_path / "out")
    triggers = {m.trigger: m for m in mon.monitoringPlan.monitors}
    assert "Withdrawn" in triggers and "AddrChanged" not in triggers
    assert triggers["Withdrawn"].jev["event"]["decisionId"]
    assert "AddrChanged" in mon.monitoringPlan.jev["skippedEvents"]
    # The vendored ENS resolver is not in the state: only in-scope code is.
    assert seen["AddrChanged"]["declaredInScope"] is False
    assert seen["AddrChanged"]["emittedBy"] == {}
    assert seen["Withdrawn"]["declaredInScope"] is True
    assert any("withdraw" in k for k in seen["Withdrawn"]["emittedBy"])


# ── 10.4 known-finding selection (#3885) ───────────────────────────────────


def test_known_findings_filtered_and_ordered(keyed, repo, tmp_path):
    def rule(name, q, state):
        fid = (state.get("finding") or {}).get("id")
        if name == "observable":
            return 0.1 if fid == "F-2" else 0.9
        if name == "likelihood":
            return 3 if fid == "F-11" else 1
        return None

    keyed(rule)
    mon = _run(repo, tmp_path / "out")
    kf = [m for m in mon.monitoringPlan.monitors if m.type == "known-finding"]
    ids = [m.trigger.split(": ")[1].split(" ")[0] for m in kf]
    assert len(kf) <= am._FINDING_MONITOR_CAP
    assert ids[0] == "F-11"           # eleventh in report order, top by score
    assert "F-2" not in ids           # unobservable: no monitor
    assert all(m.severity == "high" for m in kf)   # finding severity untouched
    assert all(m.jev["likelihood"]["decisionId"] for m in kf)
    assert "F-2" in mon.monitoringPlan.jev["skippedFindings"]


# ── 10.5 pause coverage (#3886) ────────────────────────────────────────────


def test_pause_unguarded_withdraw_not_a_pause_path(keyed, repo, tmp_path):
    keyed(lambda n, q, s: 0.05 if n == "pauseCovers" else None)
    mon = _run(repo, tmp_path / "out")
    ir = mon.incidentResponse
    assert ir.pausePathExists is False and ir.pausePaths == []
    assert ir.jev["pausePaths"]["heuristicValue"] == ["src/Vault.sol"]
    assert "src/Vault.sol" in ir.jev["pausePaths"]["files"]


def test_pause_covered_and_vendored_never_counts(keyed, repo, tmp_path):
    keyed(lambda n, q, s: 0.95 if n == "pauseCovers" else None)
    mon = _run(repo, tmp_path / "out")
    assert mon.incidentResponse.pausePaths == ["src/Vault.sol"]
    # Only the in-scope file was asked; lib/ never reaches the question.
    assert set(mon.incidentResponse.jev["pausePaths"]["files"]) == {"src/Vault.sol"}


def test_pause_paths_pure_rules():
    def ans(p):
        return jev.Answer("x", "noul", p, p, abs(p - .5) * 2, {}, "m", "d", "JEV-1")

    exists, paths, _ = jev_p10.pause_paths(
        {"a.sol": ans(0.5), "b.sol": ans(0.9)}, ["a.sol", "lib/P.sol"], "note")
    assert exists and paths == ["a.sol", "b.sol"]       # unknown keeps regex, lib dropped
    exists, paths, _ = jev_p10.pause_paths({"a.sol": ans(0.1)}, ["a.sol", "note"], "note")
    assert not exists and paths == []                    # note never stands alone


# ── 10.6 escalation class (#3888) ──────────────────────────────────────────


def test_escalation_from_powers(keyed, repo, tmp_path):
    def rule(name, q, state):
        if name == "escalation":
            actor = state["actor"]["name"]
            return {"operator": ("governance", 0.9), "guardian": ("operational", 0.9)}.get(
                actor, ("operational", 0.4))
        return None

    keyed(rule)
    mon = _run(repo, tmp_path / "out")
    tree = mon.incidentResponse.escalationTree
    assert tree.index("guardian") < tree.index("operator")
    esc = mon.incidentResponse.jev["escalation"]
    assert esc["guardian"]["heuristicValue"] == 2 and esc["operator"]["heuristicValue"] == 1
    assert esc["feeAdmin"]["label"] == "unknown"   # unconfident: name rank stands
    assert set(esc) == {"feeAdmin", "treasurer", "guardian", "operator"}


# ── 10.8 runbook applicability (#3891) ─────────────────────────────────────


def test_runbooks_gated_on_support(keyed, repo, tmp_path):
    keyed(lambda n, q, s: 0.05 if n in ("pause", "upgrade", "rescue") else None)
    mon = _run(repo, tmp_path / "out").to_dict()
    recs = mon["incidentResponse"]["jev"]["runbooks"]
    assert {k: r["applicable"] for k, r in recs.items()} == {
        "pause": False, "upgrade": False, "rescue": False}
    assert all("not emitted" in r["reason"] for r in recs.values())
    scaffolds, _ = run_semi_automated_monitoring(repo, mon)
    assert not [s for s in scaffolds if s.type == "incident-runbook"]


def test_runbooks_supported_text_unchanged(keyed, repo, tmp_path):
    keyed(lambda n, q, s: 0.95 if n in ("pause", "upgrade", "rescue") else None)
    mon = _run(repo, tmp_path / "out").to_dict()
    a = tmp_path / "a"
    run_semi_automated_monitoring(repo, mon, output_dir=a)
    b = tmp_path / "b"
    plain = json.loads(json.dumps(mon))
    del plain["incidentResponse"]["jev"]
    run_semi_automated_monitoring(repo, plain, output_dir=b)
    for kind in ("pause", "upgrade", "rescue"):
        rel = f"scaffolds/incident/{kind}_runbook.md"
        assert (a / rel).read_bytes() == (b / rel).read_bytes()


# ── 10.7 per-change re-audit decision (#3890) ──────────────────────────────

COMMENT_HUNK = """\
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -1,3 +1,3 @@
-pragma solidity ^0.8.0;
+pragma solidity ^0.8.0; // tidy
"""
BODY_HUNK = """\
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -9,3 +9,3 @@
     function withdraw(uint256 amount) external {
-        emit Withdrawn(msg.sender, amount);
+        emit Withdrawn(msg.sender, amount * 2);
"""


def _delta(repo, out, hunk, changes=None, **kw):
    from audit_core.reaudit_delta import run_reaudit_delta

    return run_reaudit_delta(
        [{"id": "F-1", "status": "open", "file": "src/Vault.sol"}],
        [{"id": "F-1", "status": "open"}],
        changed_files=["src/Vault.sol"], sources={"src/Vault.sol": VAULT},
        changes=changes, in_scope=["src/Vault.sol"], repo=repo,
        hunks={"src/Vault.sol": hunk}, output_dir=out / "p10_monitoring", **kw)


def test_change_classifier_keyless_unchanged(keyless, repo, tmp_path):
    from audit_core.reaudit_delta import run_reaudit_delta

    plain = run_reaudit_delta([], [], changed_files=["src/Vault.sol"],
                              sources={"src/Vault.sol": VAULT}, in_scope=["src/Vault.sol"])
    with_inputs = _delta(repo, tmp_path / "o", BODY_HUNK)
    assert with_inputs["changeDecisions"] == plain["changeDecisions"]
    assert "jev" not in _keys(with_inputs)


def test_change_classifier_from_the_diff(keyed, repo, tmp_path):
    def rule(name, q, state):
        diff = state.get("diff", "")
        if name == "action":
            return ("no-op", 0.9) if "// tidy" in diff else ("diff-aware-audit", 0.9)
        if name == "reAuditPhase":
            return ("4", 0.9)
        return None

    keyed(rule)
    comment = _delta(repo, tmp_path / "a", COMMENT_HUNK)["changeDecisions"][0]
    assert comment["action"] == "no-op" and comment["reAuditPhase"] == ""
    assert comment["jev"]["action"]["heuristicValue"] == "diff-aware-audit"
    body = _delta(repo, tmp_path / "b", BODY_HUNK)["changeDecisions"][0]
    assert body["action"] in ("diff-aware-audit", "full-reaudit", "re-scope")
    assert body["reAuditPhase"] == "4"
    _ids_resolve({"d": [comment]}, tmp_path / "a")


def test_change_classifier_states_carry_the_code(keyed, repo, tmp_path):
    fake = keyed(lambda n, q, s: ("re-scope", 0.4) if n == "action" else None)
    d = _delta(repo, tmp_path / "o", BODY_HUNK,
               changes=[{"change": "upgrade", "kind": "upgrade", "contract": "Vault"}])
    state = next(c[0] for c in fake.calls if c[0].get("diff"))
    assert "withdraw" in state["functions"]
    assert state["baselineFindings"][0]["id"] == "F-1"
    # Unconfident: the rule's decision stands, the answer is on the record.
    assert [c["action"] for c in d["changeDecisions"]] == ["re-scope", "diff-aware-audit"]
    assert all(c["jev"]["action"]["label"] == "unknown" for c in d["changeDecisions"])


def test_out_of_scope_change_is_not_asked(keyed, repo, tmp_path):
    from audit_core.reaudit_delta import run_reaudit_delta

    fake = keyed()
    d = run_reaudit_delta([], [], changed_files=["src/Other.sol"], in_scope=["src/Vault.sol"],
                          repo=repo, output_dir=tmp_path / "o")
    assert d["changeDecisions"][0]["action"] == "no-op"
    assert fake.calls == []


# ── 10.12 re-audit delta pairing (#3895) ───────────────────────────────────

BASE = [{"id": "F-1", "title": "withdraw drains", "status": "open", "file": "src/Vault.sol",
         "line": 9},
        {"id": "F-2", "title": "fee rounding", "status": "open", "file": "src/Fee.sol"}]
CUR = [{"id": "F-7", "title": "withdraw can drain the vault", "status": "open",
        "file": "src/Vault.sol", "line": 9}]


def test_pairing_keyless_is_id_only(keyless, repo, tmp_path):
    from audit_core.reaudit_delta import diff_findings, run_reaudit_delta

    d = run_reaudit_delta(BASE, CUR, repo=repo, output_dir=tmp_path / "o")
    assert d["new"] == ["F-7"] and d["newlyFixed"] == ["F-1", "F-2"]
    assert "outOfRescannedScope" not in d and "jev" not in d
    rest = {k: v for k, v in d.items() if k not in ("scope", "changeDecisions")}
    assert rest == diff_findings(BASE, CUR)


def test_pairing_and_missing_classification(keyed, repo, tmp_path):
    from audit_core.reaudit_delta import run_reaudit_delta

    def rule(name, q, state):
        bid = state["baseline"]["id"]
        if name.startswith("same_"):
            return 0.95 if bid == "F-1" else 0.05
        if name == "missing":
            return ("out-of-rescanned-scope", 0.9)
        return None

    keyed(rule)
    d = run_reaudit_delta(BASE, CUR, changed_files=["src/Vault.sol"],
                          repo=repo, output_dir=tmp_path / "o")
    assert "F-7" not in d["new"] and "F-1" not in d["newlyFixed"]
    assert d["stillOpen"] == ["F-7"]
    assert d["paired"] == [{"currentId": "F-7", "baselineId": "F-1"}]
    assert d["outOfRescannedScope"] == ["F-2"] and d["newlyFixed"] == []
    assert d["jev"]["pairs"]["F-7"]["baselineId"] == "F-1"
    assert d["jev"]["missing"]["F-2"]["heuristicValue"] == "fixed"
    _ids_resolve(d, tmp_path / "o")


# ── 10.9 threshold tier (#3892) ────────────────────────────────────────────

PLAN = {"monitoringPlan": {"monitors": [
    {"id": "M001", "type": "value-movement", "trigger": "large custody outflow",
     "threshold": "> configured per-tx and per-day cap", "severity": "critical"},
    {"id": "M002", "type": "privileged-action", "trigger": "admin call",
     "threshold": "any invocation", "severity": "high"},
]}}


def _final(repo, out, **kw):
    from audit_core.phases.p10_monitoring.manual_monitoring import run_manual_monitoring

    return run_manual_monitoring(repo, json.loads(json.dumps(PLAN)), report=REPORT,
                                 output_dir=out / "p10_monitoring", **kw)


def test_threshold_keyless_static_default(keyless, repo, tmp_path):
    mon = _final(repo, tmp_path / "o", scope={"target": {"tvl": "$2B"}})
    vm = mon.monitoringPlan.monitors[0]
    assert vm.threshold == "> 50000 USD per tx or > 250000 USD per day"
    assert "jev" not in _keys(mon.to_dict())


def test_threshold_tier_by_tvl(keyed, repo, tmp_path):
    from audit_core.phases.p10_monitoring.manual_monitoring import _THRESHOLD_TIERS

    def rule(name, q, state):
        if name == "tier":
            return 0 if (state.get("tvlUsd") or 0) < 1e6 else 3
        return None

    keyed(rule)
    small = _final(repo, tmp_path / "a", scope={"target": {"tvl": "$200k"}})
    large = _final(repo, tmp_path / "b", scope={"target": {"tvl": "$2B"}})
    t_small = small.monitoringPlan.monitors[0].threshold
    t_large = large.monitoringPlan.monitors[0].threshold
    assert t_small != t_large
    assert {t_small, t_large} <= set(_THRESHOLD_TIERS["value-movement"])
    rec = small.monitoringPlan.monitors[0].jev["thresholdTier"]
    assert rec["heuristicValue"] == "> 50000 USD per tx or > 250000 USD per day"
    # A monitor with a concrete threshold is not asked about.
    assert "jev" not in small.to_dict()["monitoringPlan"]["monitors"][1]
    _ids_resolve(small.to_dict(), tmp_path / "a")


# ── 10.13 bounty submission dedup (#3898) ──────────────────────────────────

SUBMISSIONS = [
    {"id": "S-1", "description": "Calling withdraw lets anyone pull more than they "
                                 "deposited because the amount is never checked"},
    {"id": "S-2", "description": "The NFT marketplace lists expired orders"},
]


def test_dedup_keyless_records_skip(keyless, repo, tmp_path):
    mon = _final(repo, tmp_path / "o", submissions=SUBMISSIONS).to_dict()
    dedup = mon["bugBounty"]["jev"]["submissionDedup"]
    assert "TYPESAFE_API_KEY" in dedup["skippedReason"]
    assert "decisionId" not in json.dumps(dedup)
    # No submissions: nothing at all.
    assert "jev" not in _final(repo, tmp_path / "p").to_dict()["bugBounty"]


def test_dedup_ranks_restated_finding_first(keyed, repo, tmp_path):
    def rule(name, q, state):
        if not name.startswith("dup_"):
            return None
        sub = json.dumps(state["submission"])
        restates = "withdraw" in sub and "F-3" in q["instructions"]
        return 0.9 if restates else 0.1

    keyed(rule)
    mon = _final(repo, tmp_path / "o", submissions=SUBMISSIONS).to_dict()
    rows = {r["submission"]: r for r in mon["bugBounty"]["jev"]["submissionDedup"]}
    assert rows["S-1"]["pairs"][0]["findingId"] == "F-3"
    assert rows["S-1"]["pairs"][0]["jev"]["decisionId"]
    assert rows["S-1"]["likelyDuplicateOf"] == ["F-3"]
    assert rows["S-2"]["likelyDuplicateOf"] == []
    # Ranking only: submissionsTriaged is the report baseline, unchanged.
    assert all("known-reported" in s for s in mon["bugBounty"]["submissionsTriaged"])
    _ids_resolve(mon, tmp_path / "o")


# ── 10.10 exploit-monitor event and correlation key (#3893) ────────────────

BOX = """\
pragma solidity ^0.8.0;
contract Box {
    uint256 x;
    function poke() external { x += 1; }
}
"""
CHAINS = {"chains": [{"id": "C1", "title": "drain", "steps": [{"action": "withdraw"}]},
                     {"id": "C2", "title": "poke it", "steps": [{"action": "poke"}]}]}


def _lower(repo, out, **kw):
    from audit_core.phases.p10_monitoring.monitor_lowering import run_exploit_monitors

    return run_exploit_monitors(CHAINS, None, repo=repo,
                                jev_output_dir=out / "p10_monitoring", **kw).to_dict()


def test_exploit_keyless_guesses_name(keyless, repo, tmp_path):
    (repo / "src" / "Box.sol").write_text(BOX)
    from audit_core.phases.p10_monitoring.monitor_lowering import run_exploit_monitors

    d = _lower(repo, tmp_path / "o")
    assert d == run_exploit_monitors(CHAINS, None).to_dict()
    assert [p["events"] for p in d["patterns"]] == [["Withdraw"], ["Poke"]]


def test_exploit_event_from_declared_events(keyed, repo, tmp_path):
    (repo / "src" / "Box.sol").write_text(BOX)

    def rule(name, q, state):
        if name == "event":
            labels = list(q["criteria"])
            return ("Withdrawn", 0.9) if "Withdrawn" in labels else ("none", 0.9)
        if name == "correlationKey":
            labels = list(q["criteria"])
            return ("Withdrawn.user", 0.9) if "Withdrawn.user" in labels else ("none", 0.9)
        return None

    fake = keyed(rule)
    d = _lower(repo, tmp_path / "o")
    [pat] = d["patterns"]
    assert pat["sourceId"] == "C1" and pat["events"] == ["Withdrawn"]
    step = pat["jev"]["steps"]["0"]
    assert step["event"]["heuristicValue"] == "Withdraw"
    assert step["correlationKey"]["label"] == "user"
    # The contract with no event yields unknown and a flag, not an invented name.
    [flag] = [s for s in d["skipped"] if s["sourceId"] == "C2"]
    assert "Flagged for the agent" in flag["reason"]
    assert flag["jev"]["steps"]["0"]["event"]["label"] == "none"
    # The options offered were the contract's own declared events.
    offered = [set(c[1]["event"]["criteria"]) for c in fake.calls]
    assert {"Withdrawn", "FeeSet", "none"} in offered and {"none"} in offered
    _ids_resolve(d, tmp_path / "o")


# ── 10.11 monitor covers flow, cost tier (#3894) ───────────────────────────

MON_FOR_PLACEMENT = {"monitoringPlan": {"monitors": [
    {"id": "M001", "type": "value-movement", "trigger": "large outflow through withdraw()",
     "threshold": "any", "severity": "critical"},
    {"id": "M002", "type": "invariant", "trigger": "fee never above cap",
     "threshold": "invariant == false", "severity": "critical"},
]}}


def _place(repo, out):
    from audit_core.phases.p10_monitoring.monitor_placement import run_monitor_placement

    return run_monitor_placement(VALUE_FLOW, MON_FOR_PLACEMENT, None, budget=10, repo=repo,
                                 jev_output_dir=out / "p10_monitoring").to_dict()


def test_placement_keyless_name_match(keyless, repo, tmp_path):
    from audit_core.phases.p10_monitoring.monitor_placement import run_monitor_placement

    d = _place(repo, tmp_path / "o")
    assert d == run_monitor_placement(VALUE_FLOW, MON_FOR_PLACEMENT, None, budget=10).to_dict()
    m1 = next(c for c in d["chosen"] + d["rejected"] if c["id"] == "M001")
    assert m1["covers"] == []        # names no flow


def test_placement_covers_by_function_and_cost_tier(keyed, repo, tmp_path):
    def rule(name, q, state):
        if name.startswith("flow_"):
            mon = state["monitor"]
            if "'balances'" in q["instructions"]:
                return 0.9 if "withdraw" in mon.get("trigger", "") else 0.1
            if "'fee'" in q["instructions"]:
                return 0.9 if mon["id"] == "M002" else 0.1
        if name == "costTier":
            return 0
        return None

    fake = keyed(rule)
    d = _place(repo, tmp_path / "o")
    rows = {c["id"]: c for c in d["chosen"] + d["rejected"]}
    assert rows["M001"]["covers"] == ["balances"]
    assert rows["M001"]["jev"]["covers"]["balances"]["heuristicValue"] is False
    assert rows["M002"]["cost"] == 1 and rows["M002"]["jev"]["cost"]["heuristicValue"] == 5
    assert rows["M002"]["costMeasured"] is False
    # The function the flow passes through is in the state.
    m1_state = next(c[0] for c in fake.calls if c[0]["monitor"]["id"] == "M001")
    assert "withdraw" in m1_state["functions"]
    # The solver is deterministic on its inputs: same answers, same set.
    assert _place(repo, tmp_path / "p")["chosen"] == d["chosen"]
    _ids_resolve(d, tmp_path / "o")
