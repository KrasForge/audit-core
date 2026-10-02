"""Phase 8 typed-decision consumers (#3720, children #3820 to #3851).

Every test here pins one of three things per issue: (a) the keyless path is
untouched, asserted with a transport that fails the test if it is ever called;
(b) with a stub transport the documented effect appears, and only that effect;
(c) the issue's own acceptance bullets. No test validates a stage by an
expected finding appearing: the stub decides the answer, so what is under test
is where the answer lands and what it may not touch.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from audit_core import jev, jev_state
from audit_core.render import render

# ── stub transport ─────────────────────────────────────────────────────────


class Stub:
    """A transport whose answer per question name is set by the test.

    ``answers[name]`` is a value or ``callable(state, wire_question) -> value``:
    a float for a Noul (the probability), a label (or ``(label, confidence)``)
    for a Choice, a float level for a Score.
    """

    def __init__(self, answers: dict | None = None) -> None:
        self.answers = answers or {}
        self.calls: list[tuple] = []

    def __call__(self, state, questions, model):
        self.calls.append((state, questions, model))
        out = {}
        for name, q in questions.items():
            spec = self.answers.get(name)
            if callable(spec):
                spec = spec(state, q)
            if q["type"] == "noul":
                out[name] = {"type": "noul", "noul": 0.5 if spec is None else float(spec)}
            elif q["type"] == "choice":
                labels = list(q["criteria"])
                label, conf = (labels[0], 0.9) if spec is None else (
                    spec if isinstance(spec, tuple) else (str(spec), 0.9))
                probs = {lab: (conf if lab == label else (1 - conf) / max(1, len(labels) - 1))
                         for lab in labels}
                out[name] = {"type": "choice", "choice": label, "confidence": conf,
                             "probabilities": probs}
            else:
                n = len(q["criteria"])
                level = 0.0 if spec is None else float(spec)
                top = min(n - 1, max(0, round(level)))
                probs = {str(i): (0.8 if i == top else 0.2 / max(1, n - 1)) for i in range(n)}
                out[name] = {"type": "score", "score": level, "confidence": 0.8,
                             "probabilities": probs}
        return {"model": "jev-test-1", "usage": {}, "answers": out}


@pytest.fixture(autouse=True)
def _reset():
    jev_state.reset_memo()
    yield
    jev.set_transport(None)
    jev_state.reset_memo()


@pytest.fixture
def keyless(monkeypatch):
    """No key, and a transport that fails the test if anything reaches it."""
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)

    def boom(*a, **k):
        raise AssertionError("the transport must not be called without a key")

    jev.set_transport(boom)
    return boom


@pytest.fixture
def stub(monkeypatch):
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")
    s = Stub()
    jev.set_transport(s)
    return s


def _by_title(mapping: dict, default=None):
    """A Stub spec answering per finding, keyed by a substring of its title."""
    def spec(state, _q):
        title = str(((state or {}).get("finding") or {}).get("title") or "")
        for needle, value in mapping.items():
            if needle in title:
                return value
        return default
    return spec


def _decision_ids(out_root: Path) -> set[str]:
    data = json.loads((out_root / jev.DECISIONS_FILE).read_text())
    return {d["id"] for d in data["decisions"]}


def _all_jev_ids(obj) -> list[str]:
    return [i for _p, i in jev.decision_ids_in(obj)]


def _has_key(obj, key: str) -> bool:
    if isinstance(obj, dict):
        return key in obj or any(_has_key(v, key) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_key(v, key) for v in obj)
    return False


# ── a small engagement, run through 8A, 8B, 8C and the Immunefi writer ─────

VAULT = """pragma solidity ^0.8.0;
contract Vault {
    address public owner;
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        balances[msg.sender] -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
    }
    function setOwner(address o) external {
        owner = o;
    }
}
"""

TRIAGED = {"findings": [
    {"id": "F-1", "title": "Reentrancy in withdraw drains the vault",
     "finalSeverity": "High", "confidence": "high", "impactCategory": "reentrancy",
     "rootCause": "withdraw sends ETH before the caller balance is final",
     "impact": "An attacker drains all ETH held by the vault",
     "attackScenario": "The attacker re-enters withdraw from its receive hook",
     "recommendation": "Apply checks-effects-interactions because the call re-enters",
     "description": "withdraw calls out before the state write.\n\nA reentrant call drains it.",
     "affectedCode": "src/Vault.sol:5",
     "poc": "test/Exploit.t.sol `forge test --mt testExploit`"},
    {"id": "F-2", "title": "Anyone can take ownership through setOwner",
     "finalSeverity": "High", "confidence": "high",
     "rootCause": "setOwner has no access check on the caller",
     "impact": "Any address becomes owner, which the admin relies on",
     "attackScenario": "The attacker calls setOwner with its own address",
     "recommendation": "Restrict setOwner to the owner, to prevent takeover",
     "description": "setOwner writes owner for any caller.\n\nNo modifier guards it.",
     "affectedCode": "src/Vault.sol:10",
     "poc": "test/Takeover.t.sol `forge test --mt testTakeover`"},
    {"id": "F-3", "title": "Missing event emission on owner change",
     "finalSeverity": "Low", "confidence": "medium", "classification": "misconfiguration",
     "rootCause": "improper event", "impact": "bad",
     "attackScenario": "Indexers miss the change", "recommendation": "Emit an event",
     "affectedCode": "src/Vault.sol:10"},
    {"id": "F-4", "title": "Missing event emission on owner change in Vault",
     "finalSeverity": "Low", "confidence": "medium",
     "rootCause": "setOwner emits nothing when owner changes",
     "impact": "Monitoring could potentially miss an ownership change",
     "attackScenario": "Off-chain monitors never see the event",
     "recommendation": "add require", "affectedCode": "Vault"},
    {"id": "F-5", "title": "Rounding in share math favours the caller",
     "finalSeverity": "Medium", "confidence": "low", "impactCategory": "dilution",
     "rootCause": "shares round up on deposit", "impact": "1 wei per deposit",
     "attackScenario": "The attacker deposits dust repeatedly",
     "recommendation": "Round down on mint", "affectedCode": "src/Vault.sol:5"},
]}

THREAT = {"trustBoundaries": [{"name": "owner admin boundary",
                               "assumptions": ["owner is a trusted multisig for withdraw settings"]}]}

CHAINS = {"chains": [
    {"id": "CH-1", "title": "Takeover then drain", "combinedSeverity": "Critical",
     "rationale": "setOwner gives the attacker the owner role used by withdraw",
     "steps": [{"order": 1, "findingId": "F-2", "role": "enabler"},
               {"order": 2, "findingId": "F-1", "role": "extractor"}]},
    {"id": "CH-2", "title": "Event and rounding", "combinedSeverity": "Medium",
     "rationale": "co-located findings sharing state; no capability→impact escalation",
     "steps": [{"order": 1, "findingId": "F-3", "role": "enabler"},
               {"order": 2, "findingId": "F-5", "role": "extractor"}]},
    {"id": "CH-3", "title": "Structured", "escalated": True, "combinedSeverity": "High",
     "steps": [{"order": 1, "findingId": "F-2", "role": "enabler"},
               {"order": 2, "findingId": "F-5", "role": "extractor"}]},
]}


def _workspace(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(VAULT)
    out = tmp_path / "audit-output"
    (out / "p1_fingerprinting").mkdir(parents=True)
    (out / "p1_fingerprinting" / "actors.json").write_text(json.dumps({"actors": [
        {"name": "owner", "trustLevel": "trusted"},
        {"name": "user", "trustLevel": "untrusted"}]}))
    (out / "p8_reporting").mkdir(parents=True)
    return repo, out


def run_p8(tmp_path: Path) -> dict:
    """8A → 8B → 8C → Immunefi over the fixture; every artefact as JSON-able data."""
    from audit_core.phases.p8_reporting.automated_report_prep import run_automated_report_prep
    from audit_core.phases.p8_reporting.immunefi_reports import write_immunefi_reports
    from audit_core.phases.p8_reporting.manual_report_writing import run_manual_report_writing
    from audit_core.phases.p8_reporting.semi_automated_report_validation import (
        run_semi_automated_report_validation,
    )

    repo, out = _workspace(tmp_path)
    p8 = out / "p8_reporting"
    prep = run_automated_report_prep(
        repo, copy.deepcopy(TRIAGED), {}, {}, THREAT, {}, {"findings": []},
        output_dir=p8, report_date="2026-01-01").to_dict()
    validation = run_semi_automated_report_validation(
        repo, prep, copy.deepcopy(TRIAGED), {}, THREAT, output_dir=p8).to_dict()
    report = run_manual_report_writing(
        repo, prep, validation, copy.deepcopy(TRIAGED), {"findings": []}, {}, {},
        THREAT, exploit_chains=copy.deepcopy(CHAINS), output_dir=p8).to_dict()
    bug = write_immunefi_reports(copy.deepcopy(report), p8, repo=repo)
    files = {f: (p8 / f).read_text() for f in bug["files"]}
    bug = {k: v for k, v in bug.items() if k not in ("indexPath",)}
    return {"prep": prep, "validation": validation, "report": report,
            "reportMd": render("report.json", report), "bugReports": bug,
            "immunefiFiles": files}


# ── (a) keyless: nothing asked, nothing added (all seven rows) ──────────────

def test_keyless_run_never_calls_the_transport_and_adds_no_jev(keyless, tmp_path):
    out = run_p8(tmp_path)
    assert not _has_key({k: v for k, v in out.items() if k != "immunefiFiles"}, "jev")
    assert not (tmp_path / "audit-output" / jev.DECISIONS_FILE).exists()
    assert "__jevAnswers__" not in json.dumps(out)


def test_keyless_run_keeps_the_pre_change_outputs(keyless, tmp_path):
    """The values each row could move, as the rules computed them before. (#3820-#3851)"""
    out = run_p8(tmp_path)
    prep, val, report = out["prep"], out["validation"], out["report"]
    # 8.1: tier order, confidence, then title; the regex and similarity flags.
    assert [m["assignedId"] + ":" + m["findingId"] for m in prep["findingIds"]] == [
        "H-01:F-2", "H-02:F-1", "M-01:F-5", "L-01:F-3", "L-02:F-4"]
    assert prep["submissionPreSort"] == [
        "H-01", "H-02", "M-01 [low-confidence-review]",
        "L-01 [low-value-pattern; possible-duplicate:L-02]",
        "L-02 [low-value-pattern; possible-duplicate:L-01]"]
    # 8.2: the rule flags.
    cats = sorted((h["assignedId"], h["category"]) for h in val["hardeningFlags"])
    assert ("L-01", "vague-root-cause") in cats
    assert ("L-01", "unquantified-impact") in cats
    assert ("L-02", "ambiguous-wording") in cats
    assert ("L-02", "missing-code-link") in cats
    assert any(w["assignedId"] == "L-02" and w["mistake"] == "dangerous-recommendation"
               for w in val["packagingWarnings"])
    # 8.3: whole-word triggers.
    disputes = {d["assignedId"]: d["likelyCounterarguments"] for d in val["disputePrep"]}
    assert "Admin/owner actions are trusted by design" in disputes["H-01"]
    # 8.5: the keyword fallback for F-2 (no explicit class) finds nothing.
    cwe = {f["findingId"]: f["cwe"] for f in report["findings"]}
    assert cwe["F-2"] == "" and cwe["F-1"] == "CWE-841"
    # 8.6: CH-1 kept by the role backstop, CH-2 dropped by the grep, CH-3 structured.
    assert [c["id"] for c in report["chainedExploits"]] == ["CH-1", "CH-3"]
    # 8.7: alphabetical themes.
    assert "Key risk themes: dilution, misconfiguration, reentrancy." in report["executiveSummary"]


# ── 8.1 presort (#3820) ─────────────────────────────────────────────────────


def test_presort_qa_noul_sets_and_clears_the_low_value_flag(stub, tmp_path):
    from audit_core.phases.p8_reporting.automated_report_prep import run_automated_report_prep

    stub.answers = {
        "qaClass": _by_title({"Missing event emission on owner change in Vault": 0.1,
                              "Missing event emission on owner change": 0.9,
                              "Reentrancy": 0.95}, 0.5),
        "duplicateOf": "none",
    }
    repo, out = _workspace(tmp_path)
    prep = run_automated_report_prep(
        repo, copy.deepcopy(TRIAGED), {}, {}, {}, {}, {"findings": []},
        output_dir=out / "p8_reporting").to_dict()
    order = {e.split(" ")[0]: e for e in prep["submissionPreSort"]}
    by_fid = {m["findingId"]: m["assignedId"] for m in prep["findingIds"]}
    assert "low-value-pattern" in order[by_fid["F-1"]]          # model yes, regex no
    assert "low-value-pattern" in order[by_fid["F-3"]]          # model yes, regex yes
    assert "low-value-pattern" not in order[by_fid["F-4"]]      # model no clears the regex
    assert "low-value-pattern" not in order[by_fid["F-2"]]      # unknown, regex no stands
    recs = prep["jev"]["submissionPreSort"]
    assert recs["F-4"]["qaClass"]["heuristicValue"] is True
    assert recs["F-1"]["qaClass"]["heuristicValue"] is False
    # "none" above the bar clears the similarity duplicate, kept beside it.
    assert "possible-duplicate" not in order[by_fid["F-3"]]
    assert recs["F-3"]["duplicateOf"]["heuristicValue"]["duplicateOf"] == by_fid["F-4"]
    # Presort signals only: the tiers and severities are unchanged.
    assert {m["findingId"]: m["severity"] for m in prep["findingIds"]} == {
        "F-1": "High", "F-2": "High", "F-3": "Low", "F-4": "Low", "F-5": "Medium"}
    assert set(_all_jev_ids(prep)) <= _decision_ids(out)


def test_presort_duplicate_choice_names_a_tier_peer(stub, tmp_path):
    from audit_core.phases.p8_reporting.automated_report_prep import run_automated_report_prep

    stub.answers = {"qaClass": 0.5,
                    "duplicateOf": _by_title({"Reentrancy": "F-2"}, ("none", 0.4))}
    repo, out = _workspace(tmp_path)
    prep = run_automated_report_prep(
        repo, copy.deepcopy(TRIAGED), {}, {}, {}, {}, {"findings": []},
        output_dir=out / "p8_reporting").to_dict()
    by_fid = {m["findingId"]: m["assignedId"] for m in prep["findingIds"]}
    order = {e.split(" ")[0]: e for e in prep["submissionPreSort"]}
    assert f"possible-duplicate:{by_fid['F-2']}" in order[by_fid["F-1"]]
    # A low-confidence answer leaves the similarity verdict standing.
    assert f"possible-duplicate:{by_fid['F-4']}" in order[by_fid["F-3"]]
    # The Choice is over the SAME tier only: F-5 (Medium) has no peers to ask about.
    asked = {c[0]["finding"]["title"]: set(c[1]) for c in stub.calls}
    assert "duplicateOf" not in asked["Rounding in share math favours the caller"]
    peers = next(c[1]["duplicateOf"]["criteria"] for c in stub.calls
                 if c[0]["finding"]["title"].startswith("Reentrancy"))
    assert set(peers) == {"F-2", "none"}


def test_presort_tier_score_breaks_the_tie_before_the_title(stub, tmp_path):
    from audit_core.phases.p8_reporting.automated_report_prep import run_automated_report_prep

    # F-1 and F-2 are both High / high confidence; alphabetical puts F-2 first.
    stub.answers = {"qaClass": 0.5, "duplicateOf": ("none", 0.4),
                    "tierRank": _by_title({"Reentrancy": 4.0}, 1.0)}
    repo, out = _workspace(tmp_path)
    prep = run_automated_report_prep(
        repo, copy.deepcopy(TRIAGED), {}, {}, {}, {}, {"findings": []},
        output_dir=out / "p8_reporting").to_dict()
    ids = [m["assignedId"] + ":" + m["findingId"] for m in prep["findingIds"]]
    assert ids[:2] == ["H-01:F-1", "H-02:F-2"]
    assert prep["submissionPreSort"][0].startswith("H-01")
    # Tier order is unchanged: Highs, then the Medium, then the Lows.
    assert [i.split("-")[0] for i in ids] == ["H", "H", "M", "L", "L"]
    assert prep["jev"]["submissionPreSort"]["F-1"]["tierRank"]["heuristicValue"] == "title"


def test_presort_score_tie_falls_back_to_title_deterministically(stub, tmp_path):
    from audit_core.phases.p8_reporting.automated_report_prep import run_automated_report_prep

    stub.answers = {"qaClass": 0.5, "duplicateOf": ("none", 0.4), "tierRank": 2.0}
    repo, out = _workspace(tmp_path)
    runs = [run_automated_report_prep(
        repo, copy.deepcopy(TRIAGED), {}, {}, {}, {}, {"findings": []},
        output_dir=out / "p8_reporting").to_dict()["findingIds"] for _ in range(2)]
    assert runs[0] == runs[1]
    assert [m["findingId"] for m in runs[0][:2]] == ["F-2", "F-1"]   # title order


def test_presort_state_is_redacted(stub, tmp_path):
    from audit_core.phases.p8_reporting.automated_report_prep import run_automated_report_prep

    secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    triaged = copy.deepcopy(TRIAGED)
    triaged["findings"][0]["rootCause"] += f" token {secret}"
    repo, out = _workspace(tmp_path)
    run_automated_report_prep(repo, triaged, {}, {}, {}, {}, {"findings": []},
                              output_dir=out / "p8_reporting")
    assert stub.calls and all(secret not in json.dumps(c[0]) for c in stub.calls)


# ── 8.2 hardening and packaging (#3825) ─────────────────────────────────────


def _validate(tmp_path, prep_findings=None):
    from audit_core.phases.p8_reporting.semi_automated_report_validation import (
        run_semi_automated_report_validation,
    )

    repo, out = _workspace(tmp_path)
    pre = prep_findings or [
        {"assignedId": "L-01", "title": "Missing event emission on owner change",
         "severity": "Low", "rootCause": "improper event", "impact": "bad",
         "attackScenario": "Indexers miss the change", "recommendation": "Emit an event",
         "affectedCode": "src/Vault.sol:10", "poc": "see test"},
        {"assignedId": "H-01", "title": "Reentrancy in withdraw, setOwner, mint and deposit",
         "severity": "High", "rootCause": "withdraw sends ETH before the caller balance is final",
         "impact": "An attacker drains all ETH held by the vault",
         "attackScenario": "The attacker re-enters withdraw", "recommendation": "remove the check",
         "affectedCode": "src/Vault.sol:5", "poc": "test/Exploit.t.sol"},
    ]
    return run_semi_automated_report_validation(
        repo, {"preFilled": pre}, {"findings": []}, {}, {},
        output_dir=out / "p8_reporting").to_dict(), out


def test_prose_checks_one_request_per_finding_with_all_checks(stub, tmp_path):
    stub.answers = {"vagueRootCause": 0.5}
    _validate(tmp_path)
    prose_calls = [c for c in stub.calls if "vagueRootCause" in c[1]]
    assert len(prose_calls) == 2
    low = next(c for c in prose_calls if c[0]["finding"]["title"].startswith("Missing"))
    assert {"vagueRootCause", "unquantifiedImpact", "placeholderPoc", "vagueCodeLink",
            "ambiguousWording", "missingPreconditions", "impactInflation",
            "bundledIssues", "dangerousRecommendation"} == set(low[1])


def test_prose_check_flags_follow_the_noul_with_rule_beside(stub, tmp_path):
    stub.answers = {
        "vagueRootCause": _by_title({"Missing": 0.1, "Reentrancy": 0.9}),
        "unquantifiedImpact": 0.5,              # unknown: the rule stands
        "placeholderPoc": _by_title({"Missing": 0.1}, 0.5),
        "bundledIssues": 0.1,                   # clears the " and " + commas rule
        "dangerousRecommendation": 0.5,
    }
    val, out = _validate(tmp_path)
    flags = {(h["assignedId"], h["category"]): h for h in val["hardeningFlags"]}
    assert ("L-01", "vague-root-cause") not in flags      # model no clears the rule
    rc = flags[("H-01", "vague-root-cause")]              # model yes, rule no
    assert rc["jev"]["heuristicValue"] is False and rc["jev"]["state"] == "yes"
    uq = flags[("L-01", "unquantified-impact")]           # unknown, rule yes stands
    assert uq["jev"]["heuristicValue"] is True and uq["jev"]["state"] == "unknown"
    assert ("L-01", "missing-poc") not in flags           # "see test" judged a real pointer
    warnings = {(w["assignedId"], w["mistake"]) for w in val["packagingWarnings"]}
    assert ("H-01", "bundled-issues") not in warnings
    assert ("H-01", "dangerous-recommendation") in warnings   # unknown, rule stands
    # An answer that cleared a flag is still on the artefact, with the rule's verdict.
    assert val["jev"]["checks"]["L-01"]["vagueRootCause"]["heuristicValue"] is True
    assert val["jev"]["checks"]["H-01"]["bundledIssues"]["heuristicValue"] is True
    assert set(_all_jev_ids(val)) <= _decision_ids(out)


def test_prose_checks_change_only_the_flag_lists(stub, keyless, tmp_path, monkeypatch):
    keyless_val, _ = _validate(tmp_path / "a")
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")
    s = Stub({"vagueRootCause": 0.9, "unquantifiedImpact": 0.1})
    jev.set_transport(s)
    keyed_val, _ = _validate(tmp_path / "b")
    for key in ("completenessChecks", "platformCompliance", "styleCoverage"):
        assert keyed_val[key] == keyless_val[key]
    # Messages stay the existing templates.
    assert all(h["flag"] for h in keyed_val["hardeningFlags"])
    vague = [h for h in keyed_val["hardeningFlags"] if h["category"] == "vague-root-cause"]
    assert {h["flag"].split(":")[0] for h in vague} == {"Root cause is vague"}


def test_an_empty_field_is_a_measurement_and_never_asked(stub, tmp_path):
    pre = [{"assignedId": "M-01", "title": "Rounding", "severity": "Medium"}]
    stub.answers = {"ambiguousWording": 0.1}
    val, _ = _validate(tmp_path, pre)
    cats = {h["category"] for h in val["hardeningFlags"]}
    assert {"vague-root-cause", "missing-poc", "missing-code-link",
            "unstated-precondition"} <= cats
    asked = set().union(*(set(c[1]) for c in stub.calls)) if stub.calls else set()
    assert not asked & {"vagueRootCause", "placeholderPoc", "vagueCodeLink",
                        "unquantifiedImpact", "missingPreconditions"}


# ── 8.3 dispute categories (#3830) ──────────────────────────────────────────


def test_dispute_categories_follow_six_nouls_with_trigger_beside(stub, tmp_path):
    from audit_core.phases.p8_reporting.jev_p8 import DISPUTE_GROUNDS
    from audit_core.phases.p8_reporting.semi_automated_report_validation import (
        _DISPUTE_PATTERNS,
    )

    assert set(DISPUTE_GROUNDS) == set(_DISPUTE_PATTERNS)
    stub.answers = {"privileged-actor": 0.1, "oracle": 0.9, "reentrancy": 0.5}
    val, out = _validate(tmp_path)
    dispute_calls = [c for c in stub.calls if "privileged-actor" in c[1]]
    assert len(dispute_calls) == 2 and all(len(c[1]) == 6 for c in dispute_calls)
    h01 = next(d for d in val["disputePrep"] if d["assignedId"] == "H-01")
    cats = h01["jev"]["categories"]
    # Trigger "reentrancy" fired; the model was unsure, so the trigger stands.
    assert cats["reentrancy"]["heuristicValue"] is True
    assert "Function follows checks-effects-interactions" in h01["likelyCounterarguments"]
    # Oracle: no trigger, model yes, so the canned oracle counterarguments appear.
    assert cats["oracle"]["heuristicValue"] is False
    assert "Oracle manipulation requires large capital" in h01["likelyCounterarguments"]
    # The text is the canned template, never model output.
    from itertools import chain
    canned = set(chain.from_iterable(p["counterarguments"] for p in _DISPUTE_PATTERNS.values()))
    assert set(h01["likelyCounterarguments"]) <= canned
    assert set(_all_jev_ids(val)) <= _decision_ids(out)


def test_dispute_state_carries_threat_entries_and_platform(stub, tmp_path):
    from audit_core.phases.p8_reporting.semi_automated_report_validation import (
        run_semi_automated_report_validation,
    )

    repo, out = _workspace(tmp_path)
    run_semi_automated_report_validation(
        repo, {"preFilled": [{"assignedId": "H-01", "title": "Owner withdraw settings bypass",
                              "rootCause": "withdraw settings are unchecked"}]},
        {"findings": []}, {"engagement": {"platform": "code4rena"}}, THREAT,
        output_dir=out / "p8_reporting")
    call = next(c for c in stub.calls if "privileged-actor" in c[1])
    assert "withdraw settings" in call[0]["threatModel"]
    assert call[0]["platform"] == "code4rena"


# ── 8.4 Immunefi readiness (#3837) ──────────────────────────────────────────


def _immunefi_finding(**extra) -> dict:
    f = {"id": "H-01", "findingId": "F-1", "title": "Reentrancy in withdraw drains the vault",
         "severity": "High",
         "description": "withdraw calls out before the state write.\n\nThe owner's deposit "
                        "is drained too.\n\nA reentrant call drains it.",
         "impact": "An attacker drains all ETH; the admin cannot stop it",
         "attackScenario": "The attacker re-enters withdraw from its receive hook",
         "recommendation": "Apply checks-effects-interactions",
         "affectedCode": "src/Vault.sol:5",
         "poc": "test/Exploit.t.sol `forge test --mt testExploit`"}
    f.update(extra)
    return f


def _immunefi(tmp_path, findings):
    from audit_core.phases.p8_reporting.immunefi_reports import write_immunefi_reports

    repo, out = _workspace(tmp_path)
    res = write_immunefi_reports({"findings": findings}, out / "p8_reporting", repo=repo)
    return res, out


def test_immunefi_privilege_choice_fills_the_label_with_heuristic_beside(stub, tmp_path):
    stub.answers = {"requiredPrivilege": "none, permissionless", "escalates": 0.5,
                    "unverifiedPrecondition": 0.1, "runnablePoc": 0.9, "complexity": "low"}
    res, out = _immunefi(tmp_path, [_immunefi_finding()])
    rec = res["jev"]["H-01"]
    assert rec["requiredPrivilege"]["value"] == "none, permissionless"
    assert rec["requiredPrivilege"]["heuristicValue"] == "owner / admin"
    body = (out / "p8_reporting" / res["files"][0]).read_text()
    assert "Any address can call it" in body
    assert res["ready"] == 1 and res["needsArgument"] == 0
    assert set(_all_jev_ids(res)) <= _decision_ids(out)
    # The state carried the function body, the roles and no private key.
    state = stub.calls[0][0]
    assert "function withdraw" in state["function"]
    assert state["roles"] == ["owner", "user"]
    q = stub.calls[0][1]["requiredPrivilege"]["criteria"]
    assert {"owner", "user", "none, permissionless", "conditional"} == set(q)


def test_immunefi_low_confidence_never_sets_permissionless(stub, tmp_path):
    stub.answers = {"requiredPrivilege": ("none, permissionless", 0.5)}
    res, _ = _immunefi(tmp_path, [_immunefi_finding()])
    assert res["jev"]["H-01"]["requiredPrivilege"]["value"] == "owner / admin"


@pytest.mark.parametrize("extra", [
    {"access": "privileged"},
    {"requiredPrivilege": "keeper"},
])
def test_recorded_access_outranks_the_model(stub, tmp_path, extra):
    stub.answers = {"requiredPrivilege": "none, permissionless"}
    res, out = _immunefi(tmp_path, [_immunefi_finding(**extra)])
    value = res["jev"]["H-01"]["requiredPrivilege"]["value"]
    assert not value.startswith("none, permissionless")
    body = (out / "p8_reporting" / res["files"][0]).read_text()
    assert "Any address can call it" not in body


def test_passing_poc_proving_permissionless_outranks_the_model(stub, tmp_path):
    stub.answers = {"requiredPrivilege": "owner", "runnablePoc": 0.1}
    res, out = _immunefi(tmp_path, [_immunefi_finding(pocVerified=True)])
    rec = res["jev"]["H-01"]
    assert rec["requiredPrivilege"]["value"] == "none, permissionless"
    # A measured PoC verdict is never second-guessed by the runnable-PoC Noul.
    assert rec["runnablePoc"]["value"] is True


def test_escalation_unverified_and_complexity_follow_the_answers(stub, tmp_path):
    stub.answers = {"requiredPrivilege": "owner", "escalates": 0.9,
                    "unverifiedPrecondition": 0.9, "complexity": "high"}
    res, out = _immunefi(tmp_path, [_immunefi_finding()])
    rec = res["jev"]["H-01"]
    assert rec["escalates"]["value"] is True and rec["escalates"]["heuristicValue"] is False
    assert rec["unverifiedPrecondition"]["value"] is True
    assert rec["complexity"]["heuristicValue"] != rec["complexity"]["value"]
    body = (out / "p8_reporting" / res["files"][0]).read_text()
    assert "it is in scope because it escapes that role's intended authority" in body
    assert "High: needs significant capital" in body
    caveats = " ".join(res["needsArgumentDetail"][0]["caveats"])
    assert "relies on a precondition the PoC does not set up" in caveats


def test_immunefi_keyless_is_unchanged(keyless, tmp_path):
    res, out = _immunefi(tmp_path, [_immunefi_finding()])
    assert "jev" not in res
    body = (out / "p8_reporting" / res["files"][0]).read_text()
    assert "An attacker must already hold owner / admin." in body


# ── 8.5 finding-class fallback (#3842) ──────────────────────────────────────


def test_class_fallback_asks_only_findings_without_an_explicit_class(stub, tmp_path):
    from audit_core.phases.p8_reporting.manual_report_writing import polish_findings

    stub.answers = {"findingClass": "access-control"}
    _repo, out = _workspace(tmp_path)
    pre = [{"assignedId": "H-01", "title": "Reentrancy", "classification": "reentrancy"},
           {"assignedId": "H-02", "title": "Anyone can take ownership through setOwner"},
           {"assignedId": "L-01", "title": "Oracle reads a stale price"}]
    stub.answers = {"findingClass": _by_title({"ownership": "access-control",
                                               "Oracle": ("none", 0.5)})}
    rows = {f.id: f for f in polish_findings({"preFilled": pre}, {},
                                             output_dir=out / "p8_reporting")}
    asked = [c[0]["finding"]["title"] for c in stub.calls]
    assert "Reentrancy" not in asked and len(asked) == 2
    assert rows["H-01"].cwe == "CWE-841" and not rows["H-01"].jev
    assert rows["H-02"].cwe == "CWE-284"
    assert rows["H-02"].jev["findingClass"]["heuristicValue"] == ""
    # Below the bar the keyword answer stands.
    assert rows["L-01"].cwe == "CWE-345"
    assert rows["L-01"].jev["findingClass"]["heuristicValue"] == "oracle-abuse"


def test_class_none_returns_blank_tags(stub, tmp_path):
    from audit_core.phases.p8_reporting.manual_report_writing import polish_findings

    stub.answers = {"findingClass": "none"}
    _repo, out = _workspace(tmp_path)
    rows = polish_findings({"preFilled": [
        {"assignedId": "L-01", "title": "Oracle reads a stale price"}]}, {},
        output_dir=out / "p8_reporting")
    assert (rows[0].cwe, rows[0].swc) == ("", "")


def test_class_fallback_keyless_tags_unchanged(keyless):
    from audit_core.phases.p8_reporting.cwe_swc import cwe_swc_for, derive_finding_class

    f = {"title": "Oracle reads a stale price"}
    assert derive_finding_class(f) == "oracle-abuse"
    assert cwe_swc_for(f) == ("CWE-345", "")


# ── 8.6 chain escalation fallback (#3845) ───────────────────────────────────


def test_structured_chain_verdict_is_never_asked(stub, tmp_path):
    from audit_core.phases.p8_reporting.manual_report_writing import build_chained_exploits

    _repo, out = _workspace(tmp_path)
    chains = {"chains": [c for c in copy.deepcopy(CHAINS)["chains"] if "escalated" in c]}
    got = build_chained_exploits(chains, triaged_findings=TRIAGED, output_dir=out / "p8_reporting")
    assert stub.calls == []
    assert [c["id"] for c in got] == ["CH-3"] and "jev" not in got[0]


def test_legacy_chain_follows_the_noul_with_grep_beside(stub, tmp_path):
    from audit_core.phases.p8_reporting.manual_report_writing import build_chained_exploits

    def answer(state, _q):
        return 0.1 if state["chain"]["title"].startswith("Takeover") else 0.9

    stub.answers = {"escalates": answer}
    _repo, out = _workspace(tmp_path)
    got = build_chained_exploits(copy.deepcopy(CHAINS), triaged_findings=TRIAGED,
                                 output_dir=out / "p8_reporting")
    assert [c["id"] for c in got] == ["CH-2", "CH-3"]
    ch2 = got[0]
    assert ch2["jev"]["escalates"]["heuristicValue"] is False
    assert len(stub.calls) == 2
    state = next(c[0] for c in stub.calls if c[0]["chain"]["title"].startswith("Takeover"))
    assert set(state["members"]) == {"F-1", "F-2"}
    assert set(_all_jev_ids(got)) <= _decision_ids(out)


def test_unsure_chain_answer_keeps_the_grep(stub, tmp_path):
    from audit_core.phases.p8_reporting.manual_report_writing import build_chained_exploits

    stub.answers = {"escalates": 0.5}
    _repo, out = _workspace(tmp_path)
    got = build_chained_exploits(copy.deepcopy(CHAINS), triaged_findings=TRIAGED,
                                 output_dir=out / "p8_reporting")
    assert [c["id"] for c in got] == ["CH-1", "CH-3"]


# ── 8.7 theme ranking (#3851) ───────────────────────────────────────────────


def test_themes_ranked_by_score_set_unchanged(stub, tmp_path):
    stub.answers = {"theme_reentrancy": 4.0, "theme_misconfiguration": 2.0,
                    "theme_dilution": 1.0}
    res = run_p8(tmp_path)
    out = tmp_path / "audit-output"
    summary = res["report"]["executiveSummary"]
    assert "Key risk themes: reentrancy, misconfiguration, dilution." in summary
    recs = res["report"]["jev"]["riskThemes"]
    assert recs["reentrancy"]["rank"] == 1 and recs["reentrancy"]["heuristicValue"] == 3
    theme_calls = [c for c in stub.calls if "themes" in c[0]]
    assert len(theme_calls) == 1 and len(theme_calls[0][1]) == 3
    assert set(_all_jev_ids(res["report"])) <= _decision_ids(out)


def test_theme_score_tie_falls_back_to_severity_then_count_then_name(monkeypatch):
    from audit_core.jev import Answer
    from audit_core.phases.p8_reporting import manual_report_writing as mrw

    triaged = {"findings": [
        {"title": "a", "finalSeverity": "Low", "impactCategory": "zeta"},
        {"title": "b", "finalSeverity": "High", "impactCategory": "alpha"},
        {"title": "c", "finalSeverity": "High", "impactCategory": "beta"},
        {"title": "d", "finalSeverity": "Low", "impactCategory": "beta"},
    ]}

    def ans(name):
        return Answer(name=name, primitive="score", value=2.0, probability=0.8,
                      confidence=0.8, probabilities={"2": 0.8}, modelVersion="m",
                      stateDigest="d", decisionId="JEV-x")

    monkeypatch.setattr(mrw.jev, "enabled", lambda: True)
    monkeypatch.setattr(mrw, "ask_theme_scores",
                        lambda stats, output_dir: {s["theme"]: ans(s["theme"]) for s in stats})
    order, _ = mrw.rank_risk_themes(triaged, None)
    assert order == ["beta", "alpha", "zeta"]
    assert order == mrw.rank_risk_themes(triaged, None)[0]


# ── whole-phase keyed run: every id resolves, nothing forbidden moves ──────


def test_keyed_run_records_every_answer_and_moves_no_verdict(stub, tmp_path):
    res = run_p8(tmp_path)
    out = tmp_path / "audit-output"
    ids = set()
    for k in ("prep", "validation", "report", "bugReports"):
        ids |= set(_all_jev_ids(res[k]))
    assert ids and ids <= _decision_ids(out)
    consumers = {d["consumer"].split("#")[0]
                 for d in json.loads((out / jev.DECISIONS_FILE).read_text())["decisions"]}
    assert consumers <= {"p8_reporting/report-prep.json", "p8_reporting/report-validation.json",
                         "p8_reporting/report.json", "p8_reporting/bug-reports.json"}
    # Severity, status and the PoC verdict are untouched.
    keyed = {f["findingId"]: (f["severity"], f["status"], f["pocVerified"])
             for f in res["report"]["findings"]}
    jev.set_transport(None)
    assert keyed == {"F-1": ("High", "open", False), "F-2": ("High", "open", False),
                     "F-3": ("Low", "open", False), "F-4": ("Low", "open", False),
                     "F-5": ("Medium", "open", False)}
    assert "coverage" in json.dumps(res["report"]["meta"]).lower()
