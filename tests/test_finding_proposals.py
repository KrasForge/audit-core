"""Tests for the Phase 4C finding-proposer prepare/apply MCP handshake (posture B)."""

from __future__ import annotations

import json

from audit_core.phases.p4_manual_review.finding_proposals import (
    _as_int,
    _normalise_proposals,
    apply_finding_proposals,
    prepare_finding_proposal_tasks,
)

_PREP = {"synthesisLeads": [
    {"entryPoint": "Vault.withdraw", "finalPriority": 90},
    {"entryPoint": "Vault.deposit", "finalPriority": 40},
]}
_WORKSPACE = {"attackChecklist": [
    {"contract": "Vault", "objective": 3, "objectiveLabel": "reentrancy", "relevant": True},
    {"contract": "Token", "objective": 5, "objectiveLabel": "fee-on-transfer", "relevant": False},
]}


# ── prepare ──────────────────────────────────────────────────────────────

def test_prepare_builds_tasks_from_leads_and_relevant_cells():
    res = prepare_finding_proposal_tasks(_PREP, _WORKSPACE)
    # 2 leads + 1 relevant checklist cell (the non-relevant one is skipped)
    assert res["taskCount"] == 3
    kinds = [t["kind"] for t in res["tasks"]]
    assert kinds.count("lead") == 2
    assert kinds.count("checklist") == 1


def test_prepare_orders_by_priority_descending():
    res = prepare_finding_proposal_tasks(_PREP, _WORKSPACE)
    prios = [t["priority"] for t in res["tasks"]]
    assert prios == sorted(prios, reverse=True)
    assert res["tasks"][0]["target"] == "Vault.withdraw"  # highest priority lead


def test_prepare_respects_max_tasks():
    prep = {"synthesisLeads": [{"entryPoint": f"f{i}", "finalPriority": i}
                               for i in range(50)]}
    res = prepare_finding_proposal_tasks(prep, {}, max_tasks=10)
    assert res["taskCount"] == 10
    assert "capped at 10" in res["notes"]


def test_prepare_empty_when_no_leads():
    res = prepare_finding_proposal_tasks({}, {})
    assert res["taskCount"] == 0
    assert "no review leads" in res["notes"]


def test_prepare_writes_artifact(tmp_path):
    prepare_finding_proposal_tasks(_PREP, _WORKSPACE, output_dir=tmp_path)
    assert (tmp_path / "finding-proposal-tasks.json").is_file()


# ── apply ────────────────────────────────────────────────────────────────

def test_apply_writes_proposed_findings(tmp_path):
    proposals = [{"title": "reentrancy", "file": "Vault.sol", "line": 42,
                  "description": "CEI missing", "hypothesis": "reenter to drain",
                  "severity": "High", "needsPoc": True}]
    res = apply_finding_proposals(proposals, output_dir=tmp_path)
    assert res["addedCount"] == 1
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert findings[0]["status"] == "proposed"
    assert findings[0]["title"] == "reentrancy"
    assert findings[0]["needsPoc"] is True


def test_apply_never_clobbers_confirmed_finding(tmp_path):
    (tmp_path / "findings.json").write_text(json.dumps({"findings": [
        {"id": "F-001", "title": "reentrancy", "file": "Vault.sol", "line": 42,
         "status": "open", "description": "human wrote this"}]}))
    proposals = [{"title": "reentrancy", "file": "Vault.sol", "line": 42,
                  "description": "AGENT SHOULD NOT CLOBBER"}]
    res = apply_finding_proposals(proposals, output_dir=tmp_path)
    assert res["addedCount"] == 0
    assert "confirmed finding exists" in res["skipped"][0]["reason"]
    f = json.loads((tmp_path / "findings.json").read_text())["findings"][0]
    assert f["status"] == "open"           # preserved
    assert f["description"] == "human wrote this"


def test_apply_updates_prior_proposed_in_place(tmp_path):
    # A prior *proposed* finding may be refreshed (it isn't confirmed).
    (tmp_path / "findings.json").write_text(json.dumps({"findings": [
        {"id": "F-001", "title": "reentrancy", "file": "Vault.sol", "line": 42,
         "status": "proposed", "description": "old draft"}]}))
    res = apply_finding_proposals(
        [{"title": "reentrancy", "file": "Vault.sol", "line": 42,
          "description": "new draft"}], output_dir=tmp_path)
    assert res["addedCount"] == 1
    f = json.loads((tmp_path / "findings.json").read_text())["findings"][0]
    assert f["id"] == "F-001"              # same record, updated in place
    assert f["description"] == "new draft"


def test_apply_routes_suspicious_site(tmp_path):
    proposals = [{"kind": "suspicious-site", "file": "Token.sol",
                  "function": "transfer", "reason": "fee-on-transfer not handled"}]
    res = apply_finding_proposals(proposals, output_dir=tmp_path)
    assert res["sitesAdded"] == [{"file": "Token.sol", "function": "transfer"}]
    sites = json.loads((tmp_path / "suspicious-sites.json").read_text())["sites"]
    assert sites[0]["reason"] == "fee-on-transfer not handled"


def test_apply_writes_audit_trail(tmp_path):
    apply_finding_proposals(
        [{"title": "x", "file": "A.sol", "line": 1}], output_dir=tmp_path)
    trail = json.loads((tmp_path / "finding-proposals-applied.json").read_text())
    assert trail["addedCount"] == 1
    assert "proposals" in trail  # provenance retained


def test_apply_tolerates_non_numeric_line_without_aborting_batch(tmp_path):
    # A non-numeric agent "line" (e.g. "L42") must not raise and abort the whole
    # apply — valid proposals still get written; the bad one degrades to line 0.
    proposals = [
        {"title": "good-a", "file": "A.sol", "line": 10, "description": "ok"},
        {"title": "bad-line", "file": "B.sol", "line": "L42",
         "attackObjective": "unknown", "description": "agent botched the line"},
        {"title": "good-b", "file": "C.sol", "line": 20, "description": "ok"},
    ]
    res = apply_finding_proposals(proposals, output_dir=tmp_path)
    # No raise, and all three proposals apply.
    assert res["addedCount"] == 3
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    by_title = {f["title"]: f for f in findings}
    assert by_title["good-a"]["line"] == 10
    assert by_title["good-b"]["line"] == 20
    # The bad one degrades gracefully rather than aborting the batch.
    assert by_title["bad-line"]["line"] == 0
    assert by_title["bad-line"]["attackObjective"] == 0


def test_as_int_coerces_tolerantly():
    assert _as_int("42") == 42
    assert _as_int(7) == 7
    assert _as_int("  9 ") == 9
    assert _as_int("L42") == 0
    assert _as_int("unknown") == 0
    assert _as_int(None) == 0


# ── normalisation ─────────────────────────────────────────────────────────

def test_normalise_accepts_wrapped_and_bare():
    assert _normalise_proposals({"proposals": [{"title": "a"}]}) == [{"title": "a"}]
    assert _normalise_proposals([{"title": "b"}]) == [{"title": "b"}]
    assert _normalise_proposals("nonsense") == []


def test_normalise_accepts_single_bare_proposal_dict():
    # A single proposal-shaped dict (no "proposals" wrapper, not a list) is
    # treated as a one-item list rather than silently dropped. (#1924)
    assert _normalise_proposals({"title": "solo", "file": "S.sol"}) == [
        {"title": "solo", "file": "S.sol"}]
    # A dict with no proposal-ish keys is still ignored.
    assert _normalise_proposals({"unrelated": 1}) == []


# ── #1924: follow-ups (lineage, title-edit dedup, blank-status, audit trail) ─

def test_prepare_tolerates_non_numeric_final_priority():
    # A non-numeric finalPriority (e.g. "high" from a reconstructed review-prep)
    # must degrade to 0 via _as_int, not raise and abort the prepare. (#1924)
    prep = {"synthesisLeads": [
        {"entryPoint": "Vault.withdraw", "finalPriority": "high"},
        {"entryPoint": "Vault.deposit", "finalPriority": 40},
    ]}
    res = prepare_finding_proposal_tasks(prep, {})
    assert res["taskCount"] == 2
    prios = {t["target"]: t["priority"] for t in res["tasks"]}
    assert prios["Vault.withdraw"] == 0
    assert prios["Vault.deposit"] == 40


def test_apply_preserves_unknown_lineage_key(tmp_path):
    # Refreshing a prior *proposed* finding must keep an unknown per-finding key
    # (a #1292 lineage trail); pre-fix rebuilt from the dataclass and dropped it.
    (tmp_path / "findings.json").write_text(json.dumps({"findings": [
        {"id": "F-001", "title": "reentrancy", "file": "V.sol", "line": 42,
         "status": "proposed", "description": "draft",
         "lineage": [{"phase": "p3", "note": "triage"}]}]}))
    apply_finding_proposals(
        [{"title": "reentrancy", "file": "V.sol", "line": 42,
          "description": "refined"}], output_dir=tmp_path)
    f = json.loads((tmp_path / "findings.json").read_text())["findings"][0]
    assert f["lineage"] == [{"phase": "p3", "note": "triage"}]
    assert f["description"] == "refined"


def test_apply_empty_batch_preserves_unknown_lineage_key(tmp_path):
    # Even apply([]) re-saves findings.json; it must not strip unknown keys. (#1924)
    (tmp_path / "findings.json").write_text(json.dumps({"findings": [
        {"id": "F-001", "title": "x", "file": "a.sol", "line": 1,
         "status": "open", "lineage": ["L"]}]}))
    apply_finding_proposals([], output_dir=tmp_path)
    f = json.loads((tmp_path / "findings.json").read_text())["findings"][0]
    assert f["lineage"] == ["L"]


def test_apply_no_duplicate_after_title_edit(tmp_path):
    # Auditor confirmed a finding and edited its title; an agent re-proposes the
    # same site with the ORIGINAL title. Matching on (file,line)+description keeps
    # it a match → skipped, no duplicate appended. (#1924)
    (tmp_path / "findings.json").write_text(json.dumps({"findings": [
        {"id": "F-001", "title": "Reentrancy (confirmed, HIGH)", "file": "V.sol",
         "line": 42, "status": "open", "description": "CEI missing in withdraw"}]}))
    res = apply_finding_proposals(
        [{"title": "reentrancy", "file": "V.sol", "line": 42,
          "description": "CEI missing in withdraw"}], output_dir=tmp_path)
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert len(findings) == 1              # no duplicate
    assert res["addedCount"] == 0          # skipped as confirmed
    assert findings[0]["status"] == "open"  # human's finding preserved


def test_apply_distinct_findings_on_one_line_stay_separate(tmp_path):
    # Different title AND different description at the same site → genuinely
    # distinct findings, kept separate rather than merged. (#1924)
    (tmp_path / "findings.json").write_text(json.dumps({"findings": [
        {"id": "F-001", "title": "reentrancy", "file": "V.sol", "line": 42,
         "status": "open", "description": "reenter to drain"}]}))
    apply_finding_proposals(
        [{"title": "overflow", "file": "V.sol", "line": 42,
          "description": "unchecked addition"}], output_dir=tmp_path)
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert len(findings) == 2


def test_apply_does_not_clobber_blank_status_rich_finding(tmp_path):
    # A rich finding carrying the model-default blank status must not be replaced
    # by a sparse proposal (severity/lane lost). (#1924)
    (tmp_path / "findings.json").write_text(json.dumps({"findings": [
        {"id": "F-001", "title": "reentrancy", "file": "V.sol", "line": 42,
         "status": "", "severity": "High", "lane": "4.1",
         "hypothesis": "drain the vault", "description": "rich human write-up"}]}))
    res = apply_finding_proposals(
        [{"title": "reentrancy", "file": "V.sol", "line": 42}], output_dir=tmp_path)
    f = json.loads((tmp_path / "findings.json").read_text())["findings"][0]
    assert f["severity"] == "High"     # preserved, not clobbered
    assert f["lane"] == "4.1"
    assert res["addedCount"] == 0      # skipped


def test_apply_addedcount_counts_net_not_within_batch_dups(tmp_path):
    # The same site proposed twice in one batch is one net finding, not two. (#1924)
    res = apply_finding_proposals([
        {"title": "reentrancy", "file": "V.sol", "line": 42, "description": "same"},
        {"title": "reentrancy", "file": "V.sol", "line": 42, "description": "same"},
    ], output_dir=tmp_path)
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert len(findings) == 1
    assert res["addedCount"] == 1


def test_apply_accepts_bare_proposal_dict(tmp_path):
    # A single bare proposal dict applies rather than being silently dropped. (#1924)
    res = apply_finding_proposals(
        {"title": "solo", "file": "S.sol", "line": 7, "description": "d"},
        output_dir=tmp_path)
    assert res["addedCount"] == 1
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert findings[0]["title"] == "solo"


def test_apply_accumulates_provenance_across_runs(tmp_path):
    # finding-proposals-applied.json accumulates per-run provenance rather than
    # being overwritten each run. (#1924)
    apply_finding_proposals(
        [{"title": "a", "file": "A.sol", "line": 1}], output_dir=tmp_path)
    apply_finding_proposals(
        [{"title": "b", "file": "B.sol", "line": 2}], output_dir=tmp_path)
    trail = json.loads((tmp_path / "finding-proposals-applied.json").read_text())
    assert len(trail["runs"]) == 2       # both runs retained
    assert trail["addedCount"] == 1      # top-level mirrors the latest run


# ── #1924 re-review: sentinel rejection + legacy audit-trail migration ───────

def test_apply_ignores_nothing_found_sentinel_dict(tmp_path):
    # (a) A bare "nothing-found" sentinel carries only ancillary keys (lane/notes)
    # and NO title/description — it must not be materialised as a spurious blank
    # proposed finding (over-broad bare-dict detection). (#1924 re-review)
    res = apply_finding_proposals(
        {"lane": "4.1", "notes": "lane clean, nothing found"}, output_dir=tmp_path)
    assert res["addedCount"] == 0
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert findings == []

    # (b) A genuine bare proposal (carrying a title) still applies as one finding.
    res2 = apply_finding_proposals(
        {"title": "Reentrancy", "file": "V.sol", "line": 42}, output_dir=tmp_path)
    assert res2["addedCount"] == 1
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert [f["title"] for f in findings] == ["Reentrancy"]


def test_apply_migrates_legacy_applied_json_without_runs_key(tmp_path):
    # A pre-#1924 applied.json has the run fields at top level with NO "runs" key.
    # The first post-upgrade apply must migrate that legacy record into runs[0]
    # rather than dropping its audit trail. (#1924 re-review)
    (tmp_path / "finding-proposals-applied.json").write_text(json.dumps({
        "findingsAdded": [{"id": "F-000", "title": "legacy", "file": "L.sol",
                           "line": 1}],
        "sitesAdded": [], "skipped": [], "addedCount": 1,
        "notes": "legacy run written before the runs[] upgrade",
        "proposals": [{"title": "legacy", "file": "L.sol", "line": 1}],
    }))
    apply_finding_proposals(
        [{"title": "new", "file": "N.sol", "line": 2, "description": "d"}],
        output_dir=tmp_path)
    trail = json.loads((tmp_path / "finding-proposals-applied.json").read_text())
    assert len(trail["runs"]) == 2  # migrated legacy run + current run
    assert trail["runs"][0]["notes"] == "legacy run written before the runs[] upgrade"
    assert trail["runs"][1]["notes"] == trail["notes"]  # current run mirrors top-level


# ── #2367: per-proposal content check (list / wrapped sentinels) ─────────────

def test_apply_skips_wrapped_and_listed_nothing_found_sentinels(tmp_path):
    # The sentinel guard lived only in _normalise_proposals' lone-bare-dict
    # branch, so a "lane clean, nothing found" row arriving inside a list — the
    # MCP tool's declared parameter type — or under a {"proposals": [...]}
    # wrapper was materialised as a blank status="proposed" finding the auditor
    # then has to triage. (#2367)
    res = apply_finding_proposals(
        {"proposals": [{"lane": "4.1", "notes": "lane clean, nothing found"}]},
        output_dir=tmp_path)
    assert res["addedCount"] == 0
    res2 = apply_finding_proposals(
        [{"lane": "4.2", "notes": "also clean"}], output_dir=tmp_path)
    assert res2["addedCount"] == 0
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert findings == []
    # The skip is recorded with a reason, not silently dropped.
    assert res2["skipped"][0]["reason"] == (
        "proposal has neither a title nor a description")


def test_apply_blank_proposal_does_not_reaccumulate(tmp_path):
    # _match_proposal_index needs a non-empty title or description to match, so
    # blank findings never deduped: re-applying the same sentinel appended a new
    # F-00N row on every run. (#2367)
    for _ in range(3):
        apply_finding_proposals(
            [{"lane": "4.2", "notes": "also clean"}], output_dir=tmp_path)
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert findings == []


def test_apply_skips_contentless_suspicious_site(tmp_path):
    # A suspicious-site proposal with no file/function/reason points the auditor
    # at nothing — it must be skipped with a reason, not recorded as a site. (#2367)
    res = apply_finding_proposals(
        [{"kind": "suspicious-site", "lane": "4.3", "severity": "Low"}],
        output_dir=tmp_path)
    assert res["addedCount"] == 0
    assert res["sitesAdded"] == []
    assert res["skipped"][0]["reason"] == (
        "suspicious-site proposal has no file, function or reason")
    assert not (tmp_path / "suspicious-sites.json").exists()


def test_apply_null_title_and_description_is_not_content(tmp_path):
    # An explicit null (not an absent key) is blank content — dict.get's default
    # only covers an absent key, so a null title/description must still skip. (#2367)
    res = apply_finding_proposals(
        [{"title": None, "description": None, "file": "V.sol", "line": 42}],
        output_dir=tmp_path)
    assert res["addedCount"] == 0
    findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
    assert findings == []


def test_apply_keeps_real_proposals_alongside_sentinels(tmp_path):
    # The content check must cost nothing to a real batch: a sentinel mixed in
    # with genuine proposals drops only itself. (#2367)
    res = apply_finding_proposals([
        {"lane": "4.1", "notes": "clean"},
        {"title": "reentrancy", "file": "V.sol", "line": 42, "description": "CEI"},
        {"description": "only a description, still a claim", "file": "W.sol"},
        {"kind": "suspicious-site", "file": "T.sol", "function": "transfer",
         "reason": "fee-on-transfer"},
    ], output_dir=tmp_path)
    assert res["addedCount"] == 3  # 2 findings + 1 site
    assert len(res["skipped"]) == 1
    titles = [f["title"] for f in
              json.loads((tmp_path / "findings.json").read_text())["findings"]]
    assert titles == ["reentrancy", ""]


def test_normalise_accepts_lone_suspicious_site_dict():
    # The lone-bare-dict content signal was title/description only, so a single
    # suspicious-site dict — which legitimately carries neither — was dropped as
    # a sentinel. It is a locatable claim and must survive. (#2367)
    site = {"kind": "suspicious-site", "file": "T.sol", "function": "transfer",
            "reason": "fee-on-transfer not handled"}
    assert _normalise_proposals(site) == [site]
    assert _normalise_proposals({"kind": "suspicious-site", "lane": "4.3"}) == []


# ── Jev 4.18 / 4.19 / 4.20 (#3916, #3917, #3918) ────────────────────────────

import pytest  # noqa: E402

from audit_core import jev  # noqa: E402
from audit_core.phases.p4_manual_review import lane_briefing_jev as _lbj  # noqa: E402

_VAULT_SRC = """pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) public balances;
    function deposit(uint256 a) external {
        balances[msg.sender] += a;
    }
    function withdraw(uint256 a) external {
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
        balances[msg.sender] -= a;
    }
}
"""


def _vault_repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(_VAULT_SRC)
    out = tmp_path / "out" / "p4_manual_review"
    out.mkdir(parents=True)
    return repo, out


_TM = {"riskClusters": [{"name": "reentrancy"}, {"name": "accounting"}]}


def _prep_stub(yield_of=None, worth=0.9):
    def fn(name, q, state):
        target = state["task"]["target"]
        if name == "yield":
            return yield_of(target) if yield_of else 1
        if name == "worthPass":
            return worth(target) if callable(worth) else worth
        if name == "kind":
            return {"type": "choice", "choice": "finding", "confidence": 0.9}
        if name == "riskCluster":
            return {"type": "choice", "choice": "reentrancy", "confidence": 0.9}
        if name == "attackObjective":
            return {"type": "choice", "choice": "1", "confidence": 0.9}
        if name == "severity":
            return 3
        if name == "needsPoc":
            return 0.95
        return 0.5  # needsFuzz / needsFormal: undecided
    return jev.StubTransport(fn)


class TestJevProposals:
    def test_no_key_is_byte_identical(self, tmp_path):
        repo, out = _vault_repo(tmp_path)
        base = prepare_finding_proposal_tasks(_PREP, _WORKSPACE)
        wired = prepare_finding_proposal_tasks(
            _PREP, _WORKSPACE, output_dir=out, repo=repo, threat_model=_TM)
        assert json.dumps(wired) == json.dumps(base)
        props = [{"title": "t", "file": "src/Vault.sol", "line": 8, "taskId": "lead-0"}]
        a = apply_finding_proposals(props, output_dir=out, repo=repo)
        assert "jev" not in json.dumps(a)
        assert not (out.parent / "jev-decisions.json").exists()

    def test_4_18_the_score_orders_the_cap(self, tmp_path):
        repo, out = _vault_repo(tmp_path)
        base = prepare_finding_proposal_tasks(_PREP, _WORKSPACE, max_tasks=1)
        assert base["tasks"][0]["kind"] == "lead"  # the priority-0 cell is cut
        stub = _prep_stub(yield_of=lambda t: 3 if t == "Vault" else 0)
        with jev.override_transport(stub):
            res = prepare_finding_proposal_tasks(
                _PREP, _WORKSPACE, max_tasks=1, output_dir=out, repo=repo)
        task = res["tasks"][0]
        assert task["kind"] == "checklist" and task["priority"] == 3
        assert task["jev"]["priority"]["heuristicValue"] == 0
        assert "withdraw" in json.dumps(res["tasks"][0]["jevState"]) or task["jevState"]["code"]
        ids = {d["id"] for d in jev.load_decisions(out.parent)}
        assert task["jev"]["priority"]["jevDecisionId"] in ids
        # One request per task, all carrying the lead's function body.
        lead_states = [c["state"] for c in stub.calls if c["state"]["task"]["kind"] == "lead"]
        assert any("balances[msg.sender] -= a" in json.dumps(s) for s in lead_states)

    def test_4_18_a_decided_no_goes_to_the_back(self, tmp_path):
        repo, out = _vault_repo(tmp_path)
        stub = _prep_stub(yield_of=lambda t: 3,
                          worth=lambda t: 0.05 if t == "Vault.withdraw" else 0.9)
        with jev.override_transport(stub):
            res = prepare_finding_proposal_tasks(_PREP, _WORKSPACE, output_dir=out, repo=repo)
        assert res["tasks"][-1]["target"] == "Vault.withdraw"
        assert res["taskCount"] == 3  # never removed

    def test_4_19_prefills_and_never_clobbers(self, tmp_path):
        repo, out = _vault_repo(tmp_path)
        with jev.override_transport(_prep_stub()):
            res = prepare_finding_proposal_tasks(
                _PREP, _WORKSPACE, output_dir=out, repo=repo, threat_model=_TM)
        task = next(t for t in res["tasks"] if t["taskId"] == "lead-0")
        pf = task["prefill"]
        assert pf["severity"] == "High" and pf["riskCluster"] == "reentrancy"
        assert pf["needsPoc"] is True and "needsFuzz" not in pf
        assert pf["attackObjective"] == 1
        assert "title" not in pf and "description" not in pf
        assert task["jev"]["needsFuzz"]["applied"] is False
        assert "PRE-FILLED" in task["instructions"]

        # Apply: a blank field takes the pre-fill, a supplied one wins.
        props = [{"title": "reentrancy in withdraw", "file": "src/Vault.sol",
                  "line": 8, "taskId": "lead-0", "severity": "Low"}]
        apply_finding_proposals(props, output_dir=out)
        row = json.loads((out / "findings.json").read_text())["findings"][0]
        assert row["severity"] == "Low"
        assert row["riskCluster"] == "reentrancy" and row["needsPoc"] is True
        assert row["jev"]["riskCluster"]["jevDecisionId"]
        ids = {d["id"] for d in jev.load_decisions(out.parent)}
        assert row["jev"]["riskCluster"]["jevDecisionId"] in ids
        # Re-run: the auditor edited the cluster; a pre-fill never resets it.
        data = json.loads((out / "findings.json").read_text())
        data["findings"][0]["riskCluster"] = "accounting"
        (out / "findings.json").write_text(json.dumps(data))
        apply_finding_proposals(props, output_dir=out)
        row = json.loads((out / "findings.json").read_text())["findings"][0]
        assert row["riskCluster"] == "accounting"

    def test_4_19_lane_prefill_reads_the_shared_answer(self, tmp_path, monkeypatch):
        monkeypatch.setattr(_lbj, "shared_lane_facts", lambda: (
            lambda name, fingerprint=None, expected_policies=None: {"x": 1}))
        repo, out = _vault_repo(tmp_path)

        base = _prep_stub()

        def fn(name, q, state):
            if name == "primaryLane":
                return {"type": "choice", "choice": "reentrancy-composition",
                        "confidence": 0.9}
            if "task" not in state:
                return 0.1  # a lane Noul
            return base.answer_fn(name, q, state)

        with jev.override_transport(jev.StubTransport(fn)):
            res = prepare_finding_proposal_tasks(_PREP, _WORKSPACE, output_dir=out, repo=repo)
        task = next(t for t in res["tasks"] if t["taskId"] == "lead-0")
        assert task["prefill"]["lane"] == "reentrancy-composition"
        assert task["jev"]["lane"]["jevDecisionId"]

    @pytest.mark.parametrize("title,p,merged", [
        ("withdraw re-enters before the balance update", 0.9, True),
        ("rounding loss in withdraw", 0.1, False),
    ])
    def test_4_20_same_bug_pairs(self, tmp_path, title, p, merged):
        repo, out = _vault_repo(tmp_path)
        (out / "findings.json").write_text(json.dumps({"findings": [{
            "id": "F-001", "title": "Reentrancy in withdraw", "file": "src/Vault.sol",
            "line": 8, "status": "confirmed", "description": "CEI violated"}]}))
        props = [{"title": title, "file": "src/Vault.sol", "line": 10,
                  "description": "d"}]
        stub = jev.StubTransport(lambda n, q, s: p)
        with jev.override_transport(stub):
            res = apply_finding_proposals(props, output_dir=out, repo=repo)
        rows = json.loads((out / "findings.json").read_text())["findings"]
        assert len(stub.calls) == 1
        assert "balances[msg.sender] -= a" in json.dumps(stub.calls[0]["state"])
        if merged:
            assert len(rows) == 1 and res["addedCount"] == 0
            skip = res["skipped"][0]
            assert skip["jev"]["match"]["findingId"] == "F-001"
            assert skip["jev"]["match"]["heuristicValue"] is None
            assert rows[0]["status"] == "confirmed"  # never touched
        else:
            assert len(rows) == 2 and res["addedCount"] == 1

    def test_4_20_merges_onto_a_proposed_finding_with_provenance(self, tmp_path):
        repo, out = _vault_repo(tmp_path)
        (out / "findings.json").write_text(json.dumps({"findings": [{
            "id": "F-001", "title": "Reentrancy in withdraw", "file": "src/Vault.sol",
            "line": 8, "status": "proposed"}]}))
        props = [{"title": "withdraw re-enters", "file": "src/Vault.sol", "line": 10}]
        with jev.override_transport(jev.StubTransport(lambda n, q, s: 0.9)):
            apply_finding_proposals(props, output_dir=out, repo=repo)
        rows = json.loads((out / "findings.json").read_text())["findings"]
        assert len(rows) == 1 and rows[0]["id"] == "F-001"
        assert rows[0]["jev"]["match"]["findingId"] == "F-001"
        assert rows[0]["status"] == "proposed"
