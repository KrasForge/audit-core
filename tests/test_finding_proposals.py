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
