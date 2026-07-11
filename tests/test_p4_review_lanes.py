"""Tests for the Phase 4.6 lifecycle-state and 4.15 business-logic review lanes."""

from __future__ import annotations

import json
import sys

from audit_core.phases.p4_manual_review.business_logic_review import (
    run_business_logic_review,
)
from audit_core.phases.p4_manual_review.lifecycle_review import run_lifecycle_review
from audit_core.render import render

# ── 4.6 lifecycle-review ─────────────────────────────────────────────────

_ATTACK_SURFACE = {
    "lifecycle": [
        {"state": "Active", "entryFunctions": ["open"], "exitFunctions": ["close"]},
        {"state": "Locked", "entryFunctions": ["lock"], "exitFunctions": []},
        {"state": "Settled", "entryFunctions": [], "exitFunctions": ["reopen"]},
    ],
    "invariants": ["a locked position can always be unlocked by its owner"],
}


def test_lifecycle_classifies_hazards():
    res = run_lifecycle_review(_ATTACK_SURFACE)
    by_state = {i["state"]: i for i in res["items"]}
    assert by_state["Locked"]["hazard"] == "no-exit"
    assert by_state["Locked"]["severity"] == "high"
    assert by_state["Settled"]["hazard"] == "unreachable-state"
    assert by_state["Active"]["hazard"] == "transition-guard"
    assert res["stateCount"] == 3


def test_lifecycle_ranks_high_first_and_ids():
    res = run_lifecycle_review(_ATTACK_SURFACE)
    assert res["items"][0]["severity"] == "high"
    assert res["items"][0]["id"] == "LC001"
    assert all(i["reviewerPrompt"] for i in res["items"])


def test_lifecycle_empty_is_quiet():
    res = run_lifecycle_review({"lifecycle": []})
    assert res["items"] == []
    assert "nothing to review" in res["notes"]


def test_lifecycle_none_safe():
    assert run_lifecycle_review(None)["items"] == []


def test_lifecycle_render():
    md = render("lifecycle-review.json", run_lifecycle_review(_ATTACK_SURFACE))
    assert "# Lifecycle-State Review" in md


def test_lifecycle_terminal_state_not_high():
    # #1106: a legitimate terminal state (no exit by design) must not be forced
    # to no-exit/high and inflate the stuck-state count.
    surface = {"lifecycle": [
        {"state": "Closed", "entryFunctions": ["close"], "exitFunctions": []},
        {"state": "Locked", "entryFunctions": ["lock"], "exitFunctions": []},
    ]}
    res = run_lifecycle_review(surface)
    by_state = {i["state"]: i for i in res["items"]}
    assert by_state["Closed"]["hazard"] == "terminal-state"
    assert by_state["Closed"]["severity"] == "informational"
    # ...but a genuine non-terminal entry-only state is still high.
    assert by_state["Locked"]["hazard"] == "no-exit"
    assert by_state["Locked"]["severity"] == "high"
    assert "1 high" in res["notes"]


def test_lifecycle_explicit_terminal_flag():
    # An upstream `terminal: true` marks an otherwise non-terminal-named state.
    surface = {"lifecycle": [
        {"state": "Frozen", "entryFunctions": ["freeze"], "exitFunctions": [],
         "terminal": True},
    ]}
    res = run_lifecycle_review(surface)
    assert res["items"][0]["hazard"] == "terminal-state"
    assert res["items"][0]["severity"] == "informational"


# ── 4.15 business-logic-review ───────────────────────────────────────────

_INVARIANTS = {
    "accounting": [{"id": "A1", "description": "sum of balances equals totalSupply",
                    "category": "accounting", "related": ["Token.sol"]}],
    "authorization": [{"id": "AU1", "description": "only owner can pause",
                       "category": "authorization", "related": []}],
    "lifecycle": [],
    "economic": [],
}
_RECON = {
    "specDrift": [
        {"docSource": "README", "claim": "vesting is linear",
         "actual": "implements a cliff", "severity": "high", "location": "Vesting.sol:44"},
    ]
}


def test_business_logic_maps_invariants_and_drift():
    res = run_business_logic_review(_INVARIANTS, recon=_RECON)
    assert res["invariantCount"] == 2
    assert res["driftCount"] == 1
    # Drift (a real gap) ranks first.
    assert res["items"][0]["status"] == "drift"
    assert res["items"][0]["severity"] == "high"
    assert "cliff" in res["items"][0]["reviewerPrompt"]


def test_business_logic_preserves_critical_severity():
    # #1283: a critical spec-drift finding must not be downgraded to high, and
    # sorts ahead of a high one.
    recon = {"specDrift": [
        {"claim": "fees capped at 1%", "actual": "no cap enforced",
         "severity": "critical", "location": "Fee.sol:12"},
        {"claim": "pausable", "actual": "no pause path", "severity": "high"},
    ]}
    res = run_business_logic_review({}, recon=recon)
    drift = [i for i in res["items"] if i["status"] == "drift"]
    assert drift[0]["severity"] == "critical"


def test_business_logic_invariant_item_shape():
    res = run_business_logic_review(_INVARIANTS)
    inv = next(i for i in res["items"] if i["category"] == "accounting")
    assert inv["status"] == "unknown"
    assert inv["enforcedAt"] == ["Token.sol"]
    assert "sum of balances" in inv["spec"]


def test_business_logic_consumes_threat_model_drift():
    # #1085: threat-model.specDriftFindings[] (layer/expected/actual/severity) is
    # a documented drift source that used to be ignored.
    tm = {"specDriftFindings": [
        {"layer": "accounting", "expected": "rewards accrue per second",
         "actual": "accrues per block", "severity": "medium"},
    ]}
    res = run_business_logic_review({}, threat_model=tm)
    drift = [i for i in res["items"] if i["status"] == "drift"]
    assert len(drift) == 1
    assert "rewards accrue per second" in drift[0]["spec"]
    assert "accounting layer" in drift[0]["reviewerPrompt"]
    assert drift[0]["severity"] == "medium"


def test_business_logic_dedupes_drift_across_sources():
    # The same drift reported by both recon.specDrift and threat-model is kept once.
    recon = {"specDrift": [{"claim": "linear vesting", "actual": "has a cliff",
                            "severity": "high"}]}
    tm = {"specDriftFindings": [{"expected": "Linear Vesting",
                                 "actual": "cliff", "severity": "high"}]}
    res = run_business_logic_review({}, recon=recon, threat_model=tm)
    drift = [i for i in res["items"] if i["status"] == "drift"]
    assert len(drift) == 1


def test_business_logic_empty_is_quiet():
    res = run_business_logic_review({}, recon={})
    assert res["items"] == []
    assert "no invariants" in res["notes"]


# ── 4.15 flowSpecs[] per-flow conformance (#1083) ─────────────────────────

def _write_repo(tmp_path, sol: str):
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(sol)
    return tmp_path


def test_business_logic_flowspec_enforced(tmp_path):
    # A flow whose preconditions/transitions/postconditions/events are all
    # present in the code emits an `enforced` conformance item.
    repo = _write_repo(tmp_path, """
        contract Vault {
            uint256 totalShares;
            function deposit(uint256 amount) external {
                require(msg.sender == owner, "not owner");
                totalShares += amount;
                emit Deposited(msg.sender, amount);
            }
        }
    """)
    tm = {"flowSpecs": [{
        "flow": "deposit",
        "preconditions": ["caller is owner"],
        "stateTransitions": ["totalShares increases"],
        "postconditions": ["totalShares reflects the deposit"],
        "events": ["Deposited"],
    }]}
    res = run_business_logic_review({}, threat_model=tm, repo=repo)
    flows = [i for i in res["items"] if i["category"] == "flow-conformance"]
    assert len(flows) == 1
    assert flows[0]["status"] == "enforced"
    assert res["flowCount"] == 1


def test_business_logic_flowspec_unenforced(tmp_path):
    # A flow whose spec-required event/guard is absent from the code emits an
    # `unenforced` item naming the missing layer.
    repo = _write_repo(tmp_path, """
        contract Vault {
            uint256 totalShares;
            function deposit(uint256 amount) external {
                totalShares += amount;
            }
        }
    """)
    tm = {"flowSpecs": [{
        "flow": "deposit",
        "preconditions": ["caller is owner"],
        "stateTransitions": ["totalShares increases"],
        "events": ["Deposited"],
    }]}
    res = run_business_logic_review({}, threat_model=tm, repo=repo)
    flow = next(i for i in res["items"] if i["category"] == "flow-conformance")
    assert flow["status"] == "unenforced"
    assert flow["severity"] == "high"
    assert "events" in flow["reviewerPrompt"]
    assert "preconditions" in flow["reviewerPrompt"]


def test_business_logic_flowspecs_absent_no_crash(tmp_path):
    # Absent flowSpecs / no repo → prior invariants-as-prompts behaviour, no crash.
    res = run_business_logic_review(_INVARIANTS, recon=_RECON)
    assert res["flowCount"] == 0
    assert not any(i["category"] == "flow-conformance" for i in res["items"])
    # flowSpecs present but no repo to diff against also degrades cleanly.
    tm = {"flowSpecs": [{"flow": "deposit", "events": ["Deposited"]}]}
    res2 = run_business_logic_review({}, threat_model=tm)
    assert res2["flowCount"] == 0


def test_business_logic_render():
    md = render("business-logic-review.json", run_business_logic_review(_INVARIANTS, recon=_RECON))
    assert "# Business-Logic / Spec-Conformance Review" in md


# ── CLI + validate ───────────────────────────────────────────────────────


def test_cli_both_lanes(tmp_path, monkeypatch):
    from audit_core.cli import main

    out = tmp_path / "out"
    (out / "p1_fingerprinting").mkdir(parents=True)
    (out / "p2_threat_modeling").mkdir(parents=True)
    (out / "p1_fingerprinting" / "attack-surface.json").write_text(json.dumps(_ATTACK_SURFACE))
    (out / "p1_fingerprinting" / "recon.json").write_text(json.dumps(_RECON))
    (out / "p2_threat_modeling" / "invariants.json").write_text(json.dumps(_INVARIANTS))
    repo = tmp_path / "repo"
    repo.mkdir()

    for cmd, artefact in (
        ("lifecycle-review", "lifecycle-review.json"),
        ("business-logic-review", "business-logic-review.json"),
    ):
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", cmd, str(repo), "--output-dir", str(out), "--markdown"],
        )
        main()
        assert (out / "p4_manual_review" / artefact).is_file()


def test_artefacts_pass_validate(tmp_path):
    from audit_core.validate import validate_audit_output

    out = tmp_path / "out"
    p4 = out / "p4_manual_review"
    p4.mkdir(parents=True)
    (p4 / "lifecycle-review.json").write_text(
        json.dumps(run_lifecycle_review(_ATTACK_SURFACE), indent=2))
    (p4 / "business-logic-review.json").write_text(
        json.dumps(run_business_logic_review(_INVARIANTS, recon=_RECON), indent=2))
    report = validate_audit_output(out)
    bad = [i for i in report["issues"]
           if i["artefact"].endswith(("lifecycle-review.json", "business-logic-review.json"))
           and i["severity"] == "error"]
    assert bad == []
