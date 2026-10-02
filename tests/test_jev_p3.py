"""Phase 3 typed-decision consumers (#3715, children #3735 to #3850).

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

from audit_core import jev, jev_questions, jev_state

# ── stub transport ─────────────────────────────────────────────────────────


class Stub:
    """A transport whose answer per question is set by the test.

    ``answers`` maps a question name, or the kind before its first ``_``
    (``truePositive`` for ``truePositive_f3``), to a value or to
    ``callable(name, state, wire_question) -> value``: a float for a Noul, a
    label (or ``(label, confidence)``) for a Choice, a float level for a Score.
    """

    def __init__(self, answers: dict | None = None) -> None:
        self.answers = answers or {}
        self.calls: list[tuple] = []

    def _spec(self, name, state, q):
        spec = self.answers.get(name, self.answers.get(name.split("_", 1)[0]))
        return spec(name, state, q) if callable(spec) else spec

    def __call__(self, state, questions, model):
        self.calls.append((state, questions, model))
        out = {}
        for name, q in questions.items():
            spec = self._spec(name, state, q)
            if q["type"] == "noul":
                out[name] = {"type": "noul", "noul": 0.5 if spec is None else float(spec)}
            elif q["type"] == "choice":
                labels = list(q["criteria"])
                label, conf = (labels[0], 0.2) if spec is None else (spec if isinstance(spec, tuple)
                                                                    else (spec, 0.9))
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
    jev_questions.reset_index()
    yield
    jev.set_transport(None)
    jev_state.reset_memo()
    jev_questions.reset_index()


@pytest.fixture
def keyless(monkeypatch):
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


def _fresh(stub, out: Path) -> None:
    """Forget cached answers, so the next call asks the stub again."""
    import shutil

    jev.set_transport(stub)
    shutil.rmtree(out.parent / jev.CACHE_DIR, ignore_errors=True)


def _decisions(root: Path) -> dict[str, dict]:
    data = json.loads((root / "jev-decisions.json").read_text())
    return {d["id"]: d for d in data["decisions"]}


def _walk_keys(obj) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(k)
            keys |= _walk_keys(v)
    elif isinstance(obj, list):
        for v in obj:
            keys |= _walk_keys(v)
    return keys


VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;
    address public owner;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] -= amount;
    }

    function setOwner(address o) external {
        owner = o;
    }

    function total() external view returns (uint256) {
        return address(this).balance;
    }
}
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "target"
    (r / "src").mkdir(parents=True)
    (r / "src" / "Vault.sol").write_text(VAULT)
    (r / "test").mkdir()
    (r / "test" / "Core.sol").write_text(VAULT.replace("contract Vault", "contract Core"))
    return r


@pytest.fixture
def out(tmp_path: Path) -> Path:
    d = tmp_path / "audit-output" / "p3_automated_triage"
    d.mkdir(parents=True)
    return d


def _sa(*findings: dict) -> dict:
    runs: dict[str, list] = {}
    for f in findings:
        runs.setdefault(f.get("tool", "slither"), []).append(
            {k: v for k, v in f.items() if k != "tool"})
    return {"runs": [{"tool": t, "findings": fs, "status": "ok"} for t, fs in runs.items()]}


THREAT = {
    "riskClusters": [{"name": "reentrancy", "description": "reentrant withdraw"}],
    "reviewQueue": [{"entryPoint": "Vault.withdraw", "priority": 1}],
}


def _triage(sa, *, repo=None, out=None, scope=None, threat=THREAT):
    from audit_core.phases.p3_automated_triage.triage_workflow import run_triage_workflow

    return run_triage_workflow(copy.deepcopy(sa), threat, {}, {}, output_dir=out,
                               scope=scope, repo=repo).to_dict()


REENT = {"tool": "slither", "detector": "reentrancy-eth", "severity": "High",
         "file": "src/Vault.sol", "line": 14, "description": "reentrancy in withdraw"}
SETTER = {"tool": "aderyn", "detector": "centralization-risk", "severity": "Low",
          "file": "src/Vault.sol", "line": 19, "description": "owner can be set"}


# ── triage workflow: 3.1, 3.4-3.9, 3.19 ────────────────────────────────────


def test_triage_keyless_is_unchanged(keyless, repo, out):
    sa = _sa(REENT, SETTER)
    assert _triage(sa, repo=repo, out=out) == _triage(sa)
    assert not (out.parent / "jev-decisions.json").exists()
    assert "jev" not in _walk_keys(_triage(sa, repo=repo, out=out))


def test_tp_no_holds_a_promotion_back_and_never_promotes(stub, repo, out):
    stub.answers = {"truePositive": lambda name, s, q: 0.1 if "f0" in name else 0.99}
    t = _triage(_sa(REENT, SETTER), repo=repo, out=out)
    assert not t["confirmedLeads"]              # f0 held back, f1 not promoted by 0.99
    held = next(s for s in t["suspicious"] if s["detector"] == "reentrancy-eth")
    rec = held["jev"]["truePositive"]
    assert rec["heuristicValue"] == "confirmed" and rec["state"] == "no"
    assert "matchesRiskCluster" not in held


def test_tp_yes_keeps_the_heuristic_promotion(stub, repo, out):
    stub.answers = {"truePositive": 0.95}
    t = _triage(_sa(REENT), repo=repo, out=out)
    lead = t["confirmedLeads"][0]
    assert lead["matchesRiskCluster"] == "reentrancy"
    assert lead["jev"]["truePositive"]["heuristicValue"] == "confirmed"


def test_llm_reasoning_carries_a_resolvable_decision_id(stub, repo, out):
    from audit_core.validate import _check_jev_decisions

    stub.answers = {"truePositive": 0.8}
    t = _triage(_sa(REENT, SETTER), repo=repo, out=out)
    (out / "triage.json").write_text(json.dumps(t))
    known = _decisions(out.parent)
    rows = t["confirmedLeads"] + t["suspicious"] + t["dismissed"]
    assert rows
    for row in rows:
        m = jev_questions.LLM_REASONING_RE.search(row["llmReasoning"])
        assert m and m.group(1) in known
        assert "model=jev-test-1" in row["llmReasoning"]
    assert not [i for i in _check_jev_decisions(out.parent) if i.severity == "error"]


def test_validate_flags_an_unresolved_llm_reasoning_id(stub, out):
    from audit_core.validate import _check_jev_decisions

    (out / "triage.json").write_text(json.dumps({"suspicious": [{
        "detector": "x", "llmReasoning": "jev:JEV-0123456789abcdef truePositive p=0.9 model=m"}]}))
    errs = [i for i in _check_jev_decisions(out.parent) if i.severity == "error"]
    assert errs and "llmReasoning" in errs[0].path


def test_suspicious_confidence_folds_in_tp(stub, repo, out):
    from audit_core.phases.p3_automated_triage import jev_p3

    stub.answers = {"truePositive": 0.9, "styleGas": 0.1}
    t = _triage(_sa(SETTER), repo=repo, out=out)
    s = t["suspicious"][0]
    heuristic = s["jev"]["confidence"]["heuristicValue"]
    assert heuristic == 0.3
    assert s["confidence"] == round((1 - jev_p3.TP_WEIGHT) * 0.3 + jev_p3.TP_WEIGHT * 0.9, 4)


def test_style_gas_answer_routes_informational(stub, repo, out):
    odd = {**SETTER, "detector": "odd-name", "severity": "Low"}
    stub.answers = {"styleGas": 0.95, "truePositive": 0.5}
    t = _triage(_sa(odd), repo=repo, out=out)
    d = t["dismissed"][0]
    assert d["dismissalReason"].startswith("Informational")
    assert d["jev"]["styleGas"]["heuristicValue"] is False
    # a High is never dismissed as style on the answer's word
    stub.answers = {"styleGas": 0.95}
    _fresh(stub, out)
    t = _triage(_sa({**odd, "severity": "High"}), repo=repo, out=out)
    assert not t["dismissed"]


def test_test_path_dismissed_only_on_an_answer(stub, repo, out):
    hit = {**SETTER, "file": "test/Core.sol"}
    stub.answers = {"benign": 0.1}
    t = _triage(_sa(hit), repo=repo, out=out)
    assert not t["dismissed"] and t["suspicious"]
    rec = t["suspicious"][0]["jev"]["benign"]
    assert rec["heuristicValue"] == "test/mock path" and rec["applied"] is True
    stub.answers = {"benign": 0.9}
    _fresh(stub, out)
    t = _triage(_sa(hit), repo=repo, out=out)
    assert t["dismissed"][0]["dismissalReason"] == "Finding in test/mock file"


def test_p0_in_scope_answer_keeps_a_test_path_hit(stub, repo, out):
    hit = {**SETTER, "file": "test/Core.sol"}
    scope = {"jev": {"inScope": {"files": {"test/Core.sol": {
        "decisionId": "JEV-00000000000000aa", "primitive": "noul", "answer": 0.9,
        "probability": 0.9}}}}}
    stub.answers = {"benign": 0.9}   # p0's "target code" answer decides first
    t = _triage(_sa(hit), repo=repo, out=out, scope=scope)
    assert not t["dismissed"]
    assert t["suspicious"][0]["jev"]["inScope"]["decisionId"] == "JEV-00000000000000aa"


def test_unchecked_transfer_is_not_blanket_dismissed(stub, repo, out):
    hit = {**SETTER, "detector": "unused-return", "severity": "Low",
           "description": "token.transfer(to, amount) return value ignored"}
    stub.answers = {"benign": 0.1, "styleGas": 0.1}
    t = _triage(_sa(hit), repo=repo, out=out)
    assert not t["dismissed"]


def test_dasp_category_override_and_heuristic(stub, repo, out):
    stub.answers = {"category": ("DASP-2: Access Control", 0.9)}
    t = _triage(_sa({**SETTER, "detector": "weird"}), repo=repo, out=out)
    row = (t["suspicious"] + t["confirmedLeads"])[0]
    assert row["category"] == "DASP-2: Access Control"
    assert row["jev"]["category"]["heuristicValue"] == "DASP-10: Unknown"
    stub.answers = {"category": ("DASP-2: Access Control", 0.4)}   # under the bar
    _fresh(stub, out)
    t = _triage(_sa({**SETTER, "detector": "weird"}), repo=repo, out=out)
    row = (t["suspicious"] + t["confirmedLeads"])[0]
    assert row["category"] == "DASP-10: Unknown"
    assert row["jev"]["category"]["applied"] is False


def test_severity_choice_overrides_a_defaulted_medium(stub, repo, out):
    hit = {**SETTER, "detector": "odd", "severity": "Medium", "rawSeverity": "weird-label"}
    stub.answers = {"severity": ("Low", 0.9)}
    t = _triage(_sa(hit), repo=repo, out=out)
    row = t["suspicious"][0]
    assert row["severity"] == "Low"
    assert row["jev"]["severity"] == {**row["jev"]["severity"], "heuristicValue": "Medium",
                                      "rawSeverity": "weird-label", "applied": True}
    stub.answers = {"severity": ("Low", 0.5)}
    _fresh(stub, out)
    t = _triage(_sa(hit), repo=repo, out=out)
    assert (t["confirmedLeads"] + t["suspicious"])[0]["severity"] == "Medium"


def test_bucket_edge_pair_merges_on_a_yes(stub, repo, out):
    a = {"tool": "slither", "detector": "reentrancy-eth", "severity": "High",
         "file": "src/Vault.sol", "line": 49, "description": "x"}
    b = {"tool": "aderyn", "detector": "reentrancy", "severity": "Medium",
         "file": "src/Vault.sol", "line": 51, "description": "x"}
    (repo / "src" / "Vault.sol").write_text(VAULT + "\n" * 60)
    stub.answers = {"sameDefect": 0.95, "truePositive": 0.9}
    t = _triage(_sa(a, b), repo=repo, out=out, threat={})
    rows = t["confirmedLeads"] + t["suspicious"]
    assert len(rows) == 1 and rows[0]["line"] == 49
    assert rows[0]["jev"]["sameDefect"][0]["heuristicValue"] == "distinct"


def test_cross_source_twin_kept_apart_on_a_no(stub, repo, out):
    from audit_core.phases.p3_automated_triage.triage_workflow import (
        collapse_cross_source_duplicates,
    )

    a = {"tool": "semgrep-custom/oracle", "detector": "oracle-stale-price", "file": "f", "line": 10}
    b = {"tool": "oracle-scan", "detector": "oracle-stale-price", "file": "f", "line": 11}
    assert len(collapse_cross_source_duplicates([dict(a), dict(b)])) == 1
    kept = collapse_cross_source_duplicates([dict(a), dict(b)], pair_answer=lambda x, y: _ans(0.1))
    assert len(kept) == 2


def _ans(p: float):
    return jev.Answer(name="sameDefect", primitive="noul", value=p, probability=p,
                      confidence=abs(p - 0.5) * 2, probabilities={}, modelVersion="m",
                      stateDigest="d", decisionId="JEV-00000000000000ff")


def test_correlation_group_veto_keeps_heuristic_otherwise(keyless):
    from audit_core.models import SuspiciousItem
    from audit_core.phases.p3_automated_triage.triage_workflow import assign_correlation_groups

    def rows():
        return [SuspiciousItem(detector="a", file="f", line=10, category="DASP-1: Reentrancy",
                               tool="t1"),
                SuspiciousItem(detector="b", file="f", line=12, category="DASP-1: Reentrancy",
                               tool="t2")]
    base = rows()
    assign_correlation_groups([], base)
    assert base[0].correlationGroup == base[1].correlationGroup != ""
    undecided = rows()
    assign_correlation_groups([], undecided, pair_answer=lambda a, b: _ans(0.5))
    assert [r.correlationGroup for r in undecided] == [r.correlationGroup for r in base]
    vetoed = rows()
    assign_correlation_groups([], vetoed, pair_answer=lambda a, b: _ans(0.1))
    assert [r.correlationGroup for r in vetoed] == ["", ""]
    assert vetoed[0].jev["sameDefect"][0]["heuristicValue"] == "same-group"


def test_one_request_per_file(stub, repo, out):
    stub.answers = {"truePositive": 0.8}
    _triage(_sa(REENT, SETTER, {**SETTER, "line": 9, "detector": "x"}), repo=repo, out=out)
    assert len(stub.calls) == 1
    state, questions, _ = stub.calls[0]
    assert state["file"] == "src/Vault.sol" and len(state["findings"]) == 3
    assert "Vault.withdraw" in state["functions"]
    assert any(n.startswith("sameDefect_") for n in questions)


def test_dasp_labels_match_the_heuristic_table():
    from audit_core.phases.p3_automated_triage import jev_p3, triage_workflow

    assert [lab for lab, _ in triage_workflow._DASP_10] + ["DASP-10: Unknown"] == \
        list(jev_p3.DASP_LABELS)
