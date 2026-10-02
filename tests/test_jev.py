"""Tier 0 of the typed-decision model integration (#3711).

The acceptance criteria of #3849, #3855, #3859, #3865, #3869, #3874, #3879,
#3881 and #3887, one test (or a few) each. No test talks to TypeSafe: the
transport is stubbed, and the keyless path is checked with a transport that
fails the test if it is ever called.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from audit_core import jev, jev_state
from audit_core.jev import Choice, Noul, Score


def _raw_for(questions: dict) -> dict:
    answers = {}
    for name, q in questions.items():
        if q["type"] == "noul":
            answers[name] = {"type": "noul", "noul": 0.9}
        elif q["type"] == "choice":
            labels = list(q["criteria"])
            probs = {lab: (0.8 if i == 0 else 0.2 / max(1, len(labels) - 1))
                     for i, lab in enumerate(labels)}
            answers[name] = {"type": "choice", "choice": labels[0],
                             "confidence": 0.8, "probabilities": probs}
        else:
            n = len(q["criteria"])
            probs = {str(i): (0.7 if i == n - 1 else 0.3 / max(1, n - 1)) for i in range(n)}
            answers[name] = {"type": "score", "score": float(n - 1) * 0.9,
                             "confidence": 0.7,
                             "legend": {str(i): c for i, c in enumerate(q["criteria"])},
                             "probabilities": probs}
    return {"model": "jev-test-1", "usage": {}, "answers": answers}


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def __call__(self, state, questions, model):
        self.calls.append((state, questions, model))
        return _raw_for(questions)


@pytest.fixture
def transport(monkeypatch):
    rec = _Recorder()
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")
    jev.set_transport(rec)
    yield rec
    jev.set_transport(None)


@pytest.fixture(autouse=True)
def _clean_memo():
    jev_state.reset_memo()
    yield
    jev_state.reset_memo()


QS = {
    "guarded": Noul("Can an unprivileged caller reach the state write?"),
    "kind": Choice.of("Which access level?", ["permissionless", "owner", "role"]),
    "risk": Score("How risky?", ("low", "medium", "high")),
}


# ── T0.1 client and key gate (#3849) ───────────────────────────────────────


def test_no_key_returns_none_and_never_touches_the_transport(monkeypatch):
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)

    def boom(*a, **k):
        raise AssertionError("transport must not be called without a key")

    jev.set_transport(boom)
    try:
        r = jev.ask("function f() {}", QS)
    finally:
        jev.set_transport(None)
    assert r.answers is None
    assert jev.API_KEY_ENV in r.skippedReason
    assert not r


def test_no_sdk_is_a_skip_not_an_error(monkeypatch):
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(None)
    monkeypatch.setattr(jev, "_sdk_available", lambda: False)
    r = jev.ask("x", QS)
    assert r.answers is None and "typesafe-sdk" in r.skippedReason


def test_n_questions_over_one_state_are_one_request(transport):
    r = jev.ask("function f() {}", QS)
    assert len(transport.calls) == 1
    assert set(transport.calls[0][1]) == set(QS)
    assert set(r.answers) == set(QS)


def test_every_answer_carries_the_model_version(transport):
    r = jev.ask("function f() {}", QS)
    assert {a.modelVersion for a in r.answers.values()} == {"jev-test-1"}


def test_over_cap_state_is_skipped_not_truncated(transport):
    r = jev.ask("x" * (jev.MAX_STATE_CHARS + 1), QS)
    assert r.answers is None
    assert str(jev.MAX_STATE_CHARS) in r.skippedReason
    assert transport.calls == []


def test_transport_failure_degrades_to_a_skip(monkeypatch):
    monkeypatch.setenv(jev.API_KEY_ENV, "k")

    def fail(*a):
        raise ConnectionError("down")

    jev.set_transport(fail)
    try:
        r = jev.ask("x", QS)
    finally:
        jev.set_transport(None)
    assert r.answers is None and "ConnectionError" in r.skippedReason


def test_state_is_redacted_before_it_is_sent(transport):
    secret = "0x" + "ab" * 32
    jev.ask(f"uint key = 1; // private key {secret}", {"q": Noul("?")})
    sent = transport.calls[0][0]
    assert secret not in sent


def test_wire_shapes_match_the_sdk_question_models():
    assert Noul("q", true="yes").wire() == {"type": "noul", "instructions": "q",
                                            "criteria": {"true": "yes"}}
    assert Choice.of("q", {"a": "A", "b": None}).wire() == {
        "type": "choice", "instructions": "q", "criteria": {"a": "A", "b": None}}
    assert Score("q", ("lo", "hi")).wire() == {"type": "score", "instructions": "q",
                                               "criteria": ["lo", "hi"]}


def test_low_confidence_reads_unknown(transport):
    r = jev.ask("x", QS)
    assert jev.noul_state(r.get("guarded")) == "yes"
    assert jev.choice_label(r.get("kind")) == "permissionless"
    assert jev.choice_label(r.get("kind"), min_confidence=0.95) == "unknown"
    assert jev.noul_state(None) == "unknown"
    assert r.get("risk").level == 2


# ── T0.2 the decision record (#3855) ───────────────────────────────────────


def test_jev_decision_round_trips():
    from audit_core.artifact_io import load_artifact
    from audit_core.models import JevDecision, JevDecisions

    d = JevDecision(id="JEV-1", question="q", primitive="choice", options=["a"],
                    answer="a", probability=0.9, probabilities={"a": 0.9},
                    confidence=0.9, modelVersion="m", stateDigest="s",
                    consumer="x.json#f")
    data = JevDecisions(decisions=[d], modelVersions=["m"]).to_dict()
    assert set(data["decisions"][0]) >= {
        "id", "question", "primitive", "options", "levels", "answer", "probability",
        "probabilities", "confidence", "modelVersion", "stateDigest", "consumer"}
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "jev-decisions.json"
        p.write_text(json.dumps(data))
        back = load_artifact(p, JevDecisions, strict=True)
    assert back.decisions[0].consumer == "x.json#f"


def test_two_phases_share_one_record_with_distinct_ids(transport, tmp_path):
    jev.ask("a", {"q": Noul("?")}, output_dir=tmp_path / "p2_threat_modeling",
            consumer="p2_threat_modeling/x.json#a", phase="p2")
    jev.ask("b", {"q": Noul("?")}, output_dir=tmp_path / "p3_automated_triage",
            consumer="p3_automated_triage/y.json#b", phase="p3")
    data = json.loads((tmp_path / "jev-decisions.json").read_text())
    ids = [d["id"] for d in data["decisions"]]
    assert len(ids) == 2 and len(set(ids)) == 2
    assert (tmp_path / "jev-decisions.md").is_file()


def test_rerun_replaces_rather_than_duplicates(transport, tmp_path):
    for _ in range(2):
        jev.ask("a", {"q": Noul("?")}, output_dir=tmp_path, consumer="x#f")
    assert len(json.loads((tmp_path / "jev-decisions.json").read_text())["decisions"]) == 1


def test_empty_jev_key_is_dropped_so_keyless_bytes_are_unchanged():
    from dataclasses import dataclass, field

    from audit_core.models import _Artefact

    @dataclass
    class Row(_Artefact):
        a: int = 1
        jev: dict = field(default_factory=dict)

    @dataclass
    class Box(_Artefact):
        rows: list[Row] = field(default_factory=list)

    assert Box(rows=[Row()]).to_dict() == {"rows": [{"a": 1}]}
    assert Box(rows=[Row(jev={"decisionId": "J"})]).to_dict() == {
        "rows": [{"a": 1, "jev": {"decisionId": "J"}}]}


# ── T0.3 function state (#3859) ────────────────────────────────────────────

SOL = """\
pragma solidity ^0.8.0;
contract Vault {
    address public owner;
    mapping(address => uint256) public balances;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
    function sweep(address to) external onlyOwner {
        payable(to).transfer(address(this).balance);
    }
}
"""


def test_function_state_by_line_and_by_name_agree(tmp_path):
    (tmp_path / "V.sol").write_text(SOL)
    by_name = jev_state.function_state(tmp_path, "V.sol", "sweep")
    jev_state.reset_memo()
    by_line = jev_state.function_state(tmp_path, "V.sol", 10)
    assert by_name["function"] == by_line["function"]
    assert "payable(to).transfer" in by_name["function"]
    ctx = by_name["contract_context"]
    assert "modifier onlyOwner" in ctx and "address public owner" in ctx
    assert by_name["contract"] == "Vault"


def test_function_state_memo_reads_once(tmp_path, monkeypatch):
    (tmp_path / "V.sol").write_text(SOL)
    calls = []
    real = jev_state._read
    monkeypatch.setattr(jev_state, "_read", lambda p: calls.append(p) or real(p))
    jev_state.function_state(tmp_path, "V.sol", "deposit")
    jev_state.function_state(tmp_path, "V.sol", "deposit", context={"finding": "x"})
    assert len(calls) == 1


def test_function_state_over_cap_has_a_reason(tmp_path):
    (tmp_path / "V.sol").write_text(SOL)
    s = jev_state.function_state(tmp_path, "V.sol", "deposit",
                                 context={"blob": "x" * (jev.MAX_STATE_CHARS + 1)})
    assert s.get("skippedReason") and "function" not in s


def test_window_state(tmp_path):
    (tmp_path / "V.sol").write_text(SOL)
    s = jev_state.window_state(tmp_path, "V.sol", 7, radius=1, context={"detector": "d"})
    assert "7:" in s["snippet"] and s["name"] == "deposit" and s["detector"] == "d"


# ── T0.4 doctor (#3865) ────────────────────────────────────────────────────


def test_tools_report_lists_jev_as_an_import_probe():
    from audit_core.tools_report import TOOLS

    spec = next(t for t in TOOLS if t.name == "Jev")
    assert spec.module == "typesafe_sdk" and "audit-core[jev]" in spec.install


def test_check_external_server_env_reports_the_key(monkeypatch):
    from audit_core.mcp_server import check_external_server_env

    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    assert check_external_server_env("jev")["jev"] == {
        "ready": False, "missing": [jev.API_KEY_ENV]}
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    assert check_external_server_env("jev")["jev"]["ready"] is True


# ── T0.5 coverage note (#3869) ─────────────────────────────────────────────


def test_coverage_note_absent_without_records(tmp_path):
    assert jev.coverage_note(tmp_path) == ""


def test_coverage_note_lands_once_in_the_report(transport, tmp_path):
    from audit_core.phases.p8_reporting import manual_report_writing as mrw

    jev.ask("a", {"q": Noul("?")}, output_dir=tmp_path, consumer="x#f")
    note = jev.coverage_note(tmp_path)
    assert "1 answer" in note and "jev-test-1" in note
    assert "not a verdict" in note
    src = Path(mrw.__file__).read_text()
    assert "_jev_note(" in src and "if note not in meta.coverageLimitations" in src


# ── T0.6 validate (#3874) ──────────────────────────────────────────────────


def _issues(tmp_path):
    from audit_core.validate import _check_jev_decisions

    return _check_jev_decisions(tmp_path)


def test_validate_dangling_decision_id_is_an_error(tmp_path, monkeypatch):
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    d = tmp_path / "p3_automated_triage"
    d.mkdir()
    (d / "triage.json").write_text(json.dumps(
        {"suspicious": [{"jev": {"decisionId": "JEV-missing"}}]}))
    issues = _issues(tmp_path)
    assert [i.severity for i in issues] == ["error"]
    assert "JEV-missing" in issues[0].message
    assert issues[0].path == "suspicious[0].jev"
    assert issues[0].artefact == "p3_automated_triage/triage.json"


def test_validate_resolved_id_is_silent(transport, tmp_path, monkeypatch):
    r = jev.ask("a", {"q": Noul("?")}, output_dir=tmp_path, consumer="t.json#x")
    (tmp_path / "t.json").write_text(json.dumps({"x": {"jev": r.get("q").record()}}))
    assert _issues(tmp_path) == []


def test_validate_unconsumed_record_warns(tmp_path, monkeypatch):
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    (tmp_path / "jev-decisions.json").write_text(json.dumps(
        {"decisions": [{"id": "JEV-1", "consumer": ""}]}))
    assert [i.severity for i in _issues(tmp_path)] == ["warning"]


def test_validate_key_without_record_warns(tmp_path, monkeypatch):
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    assert [i.severity for i in _issues(tmp_path)] == ["warning"]
    monkeypatch.delenv(jev.API_KEY_ENV)
    assert _issues(tmp_path) == []


# ── T0.7 bugbench threshold sweep (#3879) ──────────────────────────────────


def test_threshold_sweep_partitions_every_finding():
    from audit_core.bugbench import threshold_sweep

    findings = {"t": [
        {"title": "a", "jev": {"probability": 0.9}},
        {"title": "b", "jev": {"probability": 0.4}},
        {"title": "c"},
    ]}
    rows = threshold_sweep({"t": []}, findings, "jev.probability", (0.3, 0.5, 0.7))
    assert [r["threshold"] for r in rows] == [0.3, 0.5, 0.7]
    for r in rows:
        assert r["findingsKept"] + r["findingsDropped"] + r["unscored"] == 3
        assert r["unscored"] == 1
    assert rows[0]["findingsDropped"] == 0 and rows[1]["findingsDropped"] == 1


def test_bugbench_without_the_flag_keeps_its_shape(tmp_path):
    from audit_core.bugbench import run_bugbench

    gt = tmp_path / "gt"
    gt.mkdir()
    res = run_bugbench(gt, {})
    assert "thresholdSweep" not in res["summary"]


# ── T0.8 cache (#3881) ─────────────────────────────────────────────────────


def test_identical_calls_in_one_process_send_once(transport, tmp_path):
    jev.ask("a", QS, output_dir=tmp_path)
    jev.ask("a", QS, output_dir=tmp_path)
    assert len(transport.calls) == 1


def test_disk_cache_survives_a_new_process(transport, tmp_path):
    jev.ask("a", QS, output_dir=tmp_path)
    jev._memo.clear()  # what a second process starts with
    jev.ask("a", QS, output_dir=tmp_path)
    assert len(transport.calls) == 1
    assert list((tmp_path / jev.CACHE_DIR).glob("*.json"))


@pytest.mark.parametrize("change", ["state", "order", "text", "model"])
def test_any_input_change_misses_the_cache(transport, tmp_path, monkeypatch, change):
    qs = {"a": Noul("first?"), "b": Noul("second?")}
    jev.ask("s", qs, output_dir=tmp_path)
    state = "s"
    if change == "state":
        state = "s2"
    elif change == "order":
        qs = {"b": qs["b"], "a": qs["a"]}
    elif change == "text":
        qs = {"a": Noul("first, reworded?"), "b": qs["b"]}
    else:
        monkeypatch.setenv("AUDIT_CORE_JEV_MODEL", "jev-other")
    jev.ask(state, qs, output_dir=tmp_path)
    assert len(transport.calls) == 2


def test_cache_is_not_validated_as_an_artifact(transport, tmp_path):
    from audit_core.validate import validate_audit_output

    jev.ask("a", QS, output_dir=tmp_path, consumer="x#f")
    out = validate_audit_output(tmp_path)
    assert not [i for i in out["issues"] if "jev-cache" in json.dumps(i)]


# ── T0.9 packaging (#3887) ─────────────────────────────────────────────────


def test_import_without_the_sdk():
    code = ("import sys; sys.modules['typesafe_sdk'] = None; "
            "import audit_core.jev as j; print(j._sdk_available())")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         env={"PYTHONPATH": str(Path(jev.__file__).parents[1])})
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "False"


def test_optional_dependency_group_and_installer_line():
    root = Path(__file__).resolve().parents[1]
    assert 'jev = ["typesafe-sdk' in (root / "pyproject.toml").read_text()
    script = (root / "scripts" / "install-audit-toolchains.sh").read_text()
    block = script[script.index("3b. Typed-decision"):]
    assert 'if [ "$mode" != "analysis" ]' in block[:600]
    assert "import typesafe_sdk" in block[:800]
