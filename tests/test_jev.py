"""The Jev client: key gate, one request per state, cap, cache, record. (#3849, #3855, #3881)"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.artifact_io import from_dict
from audit_core.jev import Choice, Noul, Score, StubTransport
from audit_core.models import JevDecision, JevDecisions


def _qs():
    return {
        "tp": Noul("Is this a true positive?"),
        "lane": Choice("Which lane?", {"access": "auth bugs", "math": None}),
        "risk": Score("How risky?", ["low", "medium", "high"]),
    }


def _exploding(*_a, **_k):
    raise AssertionError("no network call may be attempted")


def test_no_key_means_no_answer_and_no_call(tmp_path):
    s = jev.session(tmp_path, phase="p3", transport=_exploding)
    res = s.ask("contract A {}", _qs())
    assert res.answers is None
    assert "TYPESAFE_API_KEY" in res.skippedReason
    assert not (tmp_path / jev.DECISIONS_FILE).exists()


def test_no_key_with_override_does_not_leak_key():
    assert not os.environ.get(jev.API_KEY_ENV)
    with jev.override_transport(StubTransport()):
        assert os.environ.get(jev.API_KEY_ENV)
    assert not os.environ.get(jev.API_KEY_ENV)


def test_n_questions_over_one_state_is_one_request(tmp_path):
    stub = StubTransport(lambda n, q, s: {"tp": 0.8, "lane": "math", "risk": 2}[n])
    with jev.override_transport(stub):
        s = jev.session(tmp_path, phase="p3")
        res = s.ask({"function": "f() {}"}, _qs(), consumer="x.json#a")
    assert len(stub.calls) == 1
    assert set(stub.calls[0]["questions"]) == {"tp", "lane", "risk"}
    assert res.answers["tp"].probability == pytest.approx(0.8)
    assert res.answers["lane"].value == "math"
    assert res.answers["risk"].level() == 2
    for a in res.answers.values():
        assert a.modelVersion.startswith(jev.JEV_MODEL)
        assert jev.is_decision_id(a.decisionId)


def test_over_cap_state_is_refused_not_truncated(tmp_path):
    stub = StubTransport()
    with jev.override_transport(stub):
        res = jev.session(tmp_path).ask("x" * (jev.STATE_CAP_CHARS + 10), _qs())
    assert res.answers is None
    assert str(jev.STATE_CAP_CHARS) in res.skippedReason
    assert stub.calls == []


def test_state_is_redacted_before_it_is_sent(tmp_path):
    stub = StubTransport()
    secret = "https://eth-mainnet.g.alchemy.com/v2/abcdefghijklmnopqrstuvwxyz012345"
    with jev.override_transport(stub):
        jev.session(tmp_path).ask({"rpc": secret}, {"q": Noul("?")})
    assert "abcdefghijklmnopqrstuvwxyz012345" not in json.dumps(stub.calls[0]["state"])


def test_transport_failure_degrades():
    def boom(*_a):
        raise ConnectionError("down")

    with jev.override_transport(boom):
        res = jev.session(None).ask("s", {"q": Noul("?")})
    assert res.answers is None and "ConnectionError" in res.skippedReason


def test_low_confidence_choice_reads_unknown():
    stub = StubTransport(lambda n, q, s: {"type": "choice", "choice": "a", "confidence": 0.4,
                                          "probabilities": {"a": 0.4, "b": 0.35, "c": 0.25}})
    with jev.override_transport(stub):
        res = jev.session(None).ask("s", {"c": Choice("?", ["a", "b", "c"])})
    assert res.answers["c"].label() == "unknown"
    assert res.answers["c"].label(threshold=0.3) == "a"


def test_cache_one_call_per_process_and_zero_on_rerun(tmp_path):
    stub = StubTransport(lambda n, q, s: 0.9)
    with jev.override_transport(stub):
        jev.session(tmp_path).ask("state", {"q": Noul("?")})
        r2 = jev.session(tmp_path).ask("state", {"q": Noul("?")})
    assert len(stub.calls) == 1 and r2.cached
    assert list((tmp_path / jev.CACHE_DIR).glob("*.json"))


def test_second_process_hits_the_cache(tmp_path):
    stub = StubTransport(lambda n, q, s: 0.9)
    with jev.override_transport(stub):
        jev.session(tmp_path).ask("state", {"q": Noul("?")})
    code = (
        "import sys, os\n"
        "from audit_core import jev\n"
        "os.environ['TYPESAFE_API_KEY']='k'\n"
        "def boom(*a): raise SystemExit(3)\n"
        "r = jev.session(sys.argv[1], transport=boom).ask('state', {'q': jev.Noul('?')})\n"
        "sys.exit(0 if r.cached and r.answers else 4)\n"
    )
    out = subprocess.run([sys.executable, "-c", code, str(tmp_path)], capture_output=True)
    assert out.returncode == 0, out.stderr


@pytest.mark.parametrize("change", ["state", "order", "text", "model"])
def test_any_input_change_is_a_new_key(tmp_path, monkeypatch, change):
    stub = StubTransport(lambda n, q, s: 0.5)
    qs = {"a": Noul("A?"), "b": Noul("B?")}
    with jev.override_transport(stub):
        jev.session(tmp_path).ask("s", qs)
        if change == "state":
            jev.session(tmp_path).ask("s2", qs)
        elif change == "order":
            jev.session(tmp_path).ask("s", {"b": Noul("B?"), "a": Noul("A?")})
        elif change == "text":
            jev.session(tmp_path).ask("s", {"a": Noul("A!"), "b": Noul("B?")})
        else:
            monkeypatch.setenv("AUDIT_CORE_JEV_MODEL", "jev-2")
            jev.session(tmp_path).ask("s", qs)
    assert len(stub.calls) == 2


def test_decisions_round_trip_and_two_phases_append(tmp_path):
    stub = StubTransport(lambda n, q, s: 0.7)
    with jev.override_transport(stub):
        with jev.session(tmp_path, phase="p2") as s2:
            s2.ask("a", {"q": Noul("?")}, consumer="p2/x.json#a")
        with jev.session(tmp_path, phase="p7") as s7:
            s7.ask("b", {"q": Noul("?")}, consumer="p7/y.json#b")
    data = json.loads((tmp_path / jev.DECISIONS_FILE).read_text())
    rows = data["decisions"]
    assert len(rows) == 2 and rows[0]["id"] != rows[1]["id"]
    assert {r["phase"] for r in rows} == {"p2", "p7"}
    assert (tmp_path / "jev-decisions.md").exists()
    model = from_dict(JevDecisions, data)
    assert isinstance(model.decisions[0], JevDecision)
    for key in ("id", "question", "primitive", "options", "levels", "answer", "probability",
                "distribution", "confidence", "modelVersion", "stateDigest", "consumer"):
        assert key in model.decisions[0].to_dict()


def test_shared_answer_is_one_decision_many_consumers(tmp_path):
    stub = StubTransport(lambda n, q, s: 0.7)
    with jev.override_transport(stub):
        with jev.session(tmp_path, phase="p0") as s0:
            a0 = s0.ask("file", {"in": Noul("?")}, consumer="p0_scoping/scope.json#x").answers["in"]
        with jev.session(tmp_path, phase="p1") as s1:
            a1 = s1.ask("file", {"in": Noul("?")}, consumer="p1_fingerprinting/f.json#y").answers["in"]
    assert a0.decisionId == a1.decisionId and len(stub.calls) == 1
    (rec,) = jev.load_decisions(tmp_path)
    assert rec["consumer"] == "p0_scoping/scope.json#x" and rec["phase"] == "p0"
    assert rec["consumers"] == ["p0_scoping/scope.json#x", "p1_fingerprinting/f.json#y"]


def test_rerun_upserts_by_id(tmp_path):
    stub = StubTransport(lambda n, q, s: 0.7)
    with jev.override_transport(stub):
        for _ in range(2):
            with jev.session(tmp_path, phase="p3") as s:
                s.ask("a", {"q": Noul("?")}, consumer="c")
    assert len(jev.load_decisions(tmp_path)) == 1


def test_coverage_note(tmp_path):
    assert jev.coverage_note(tmp_path) == ""
    stub = StubTransport(lambda n, q, s: 0.7)
    with jev.override_transport(stub):
        with jev.session(tmp_path) as s:
            s.ask("a", {"q": Noul("?")}, consumer="c")
    note = jev.coverage_note(tmp_path)
    assert "1 decision" in note and "not a verdict" in note


def test_fill_blank_never_clobbers():
    a = object()
    assert jev.fill_blank("owner", a, "anyone") == ("owner", False)  # type: ignore[arg-type]
    assert jev.fill_blank("", a, "anyone") == ("anyone", True)  # type: ignore[arg-type]
    assert jev.fill_blank("", None, "anyone") == ("", False)


def test_question_bounds():
    with pytest.raises(ValueError):
        Score("?", ["only"])
    with pytest.raises(ValueError):
        Choice("?", [str(i) for i in range(256)])


def test_ask_many_preserves_order(tmp_path):
    stub = StubTransport(lambda n, q, s: float(s) / 10)
    with jev.override_transport(stub):
        res = jev.session(tmp_path).ask_many([(str(i), {"q": Noul("?")}) for i in range(5)])
    assert [round(r.answers["q"].probability, 1) for r in res] == [0.0, 0.1, 0.2, 0.3, 0.4]


def test_sdk_absent_is_a_skip(monkeypatch):
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    monkeypatch.setattr(jev, "_sdk_available", lambda: False)
    res = jev.session(None).ask("s", {"q": Noul("?")})
    assert res.answers is None and "typesafe-sdk" in res.skippedReason


def test_module_imports_without_sdk():
    out = subprocess.run([sys.executable, "-c",
                          "import sys; sys.modules['typesafe_sdk']=None; import audit_core.jev"],
                         capture_output=True)
    assert out.returncode == 0, out.stderr


def test_validation_issues(tmp_path):
    (tmp_path / "p3_automated_triage").mkdir()
    (tmp_path / "p3_automated_triage" / "triage.json").write_text(json.dumps(
        {"confirmed": [{"jevDecisionId": "JEV-0123456789ab"}]}))
    issues = jev.validation_issues(tmp_path, env={})
    errs = [i for i in issues if i[0] == "error"]
    assert len(errs) == 1 and "JEV-0123456789ab" in errs[0][3]
    assert errs[0][1] == "p3_automated_triage/triage.json"
    assert errs[0][2] == "confirmed[0].jevDecisionId"


def test_validation_unconsumed_and_key_warnings(tmp_path):
    assert jev.validation_issues(tmp_path, env={}) == []
    warn = jev.validation_issues(tmp_path, env={jev.API_KEY_ENV: "k"})
    assert len(warn) == 1 and warn[0][0] == "warning"
    jev.record_decisions(tmp_path, [{"id": "JEV-aaaaaaaaaaaa", "consumer": ""}])
    w2 = jev.validation_issues(tmp_path, env={})
    assert [i[0] for i in w2] == ["warning"]


def test_validate_runs_the_jev_check(tmp_path):
    from audit_core.validate import validate_audit_output

    (tmp_path / "p7_severity_triage").mkdir()
    (tmp_path / "p7_severity_triage" / "x.json").write_text(
        json.dumps({"f": "JEV-0123456789ab"}))
    res = validate_audit_output(tmp_path)
    assert any("JEV-0123456789ab" in i["message"] for i in res["issues"]
               if i["severity"] == "error")
    # the cache is not walked as an artefact
    (tmp_path / jev.CACHE_DIR).mkdir()
    (tmp_path / jev.CACHE_DIR / "k.json").write_text(json.dumps({"x": "JEV-ffffffffffff"}))
    res2 = validate_audit_output(tmp_path)
    assert not any("JEV-ffffffffffff" in i["message"] for i in res2["issues"])


def test_tools_report_lists_jev_as_import_probe():
    from audit_core.tools_report import TOOLS

    spec = next(t for t in TOOLS if t.name == "Jev")
    assert spec.module == "typesafe_sdk" and "audit-core[jev]" in spec.install


def test_external_env_check(monkeypatch):
    from audit_core.mcp_server import check_external_server_env

    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    assert check_external_server_env("jev") == {
        "jev": {"ready": False, "missing": ["TYPESAFE_API_KEY"]}}
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    assert check_external_server_env("jev")["jev"]["ready"] is True


def test_p8_coverage_note_once(tmp_path):
    from audit_core.phases.p8_reporting.manual_report_writing import run_manual_report_writing

    out = tmp_path / "p8_reporting"
    out.mkdir()

    def run():
        return run_manual_report_writing(tmp_path, {}, {}, {}, {}, {}, {}, {}, output_dir=out)

    base = list(run().meta.coverageLimitations)
    assert not any("Jev" in n for n in base)
    jev.record_decisions(tmp_path, [{"id": "JEV-aaaaaaaaaaaa", "consumer": "c",
                                     "modelVersion": "jev-latest"}])
    once = run().meta.coverageLimitations
    assert sum("Jev" in n for n in once) == 1
    twice = run().meta.coverageLimitations
    assert sum("Jev" in n for n in twice) == 1


def test_shared_question_library_builds(tmp_path):
    from audit_core import jev_questions as jq

    (tmp_path / "A.sol").write_text("contract A { uint x; function f() external { x = 1; } }")
    for state, qs in (
        jq.in_scope_file_request(tmp_path, "A.sol"),
        jq.upgrade_family_request(tmp_path, "A.sol"),
        jq.protocol_type_request(tmp_path, ["A.sol"]),
        jq.protocol_category_request(tmp_path, ["A.sol"]),
        jq.access_request(tmp_path, "A.sol", "f"),
        jq.mev_request(tmp_path, "A.sol", "f"),
        jq.review_lane_request(tmp_path, "A.sol", "f"),
        jq.invariant_encodability_request({"id": "I-1", "description": "x"},
                                          [{"contract": "A", "members": ["x"]}]),
        jq.guard_closes_finding_request({"id": "G"}, {"id": "F", "title": "t"}),
        jq.operational_control_request(tmp_path, "A.sol"),
    ):
        assert "skippedReason" not in state and qs
        for q in qs.values():
            q.wire()


def test_shared_request_is_one_decision_across_phases(tmp_path):
    from audit_core import jev_questions as jq

    (tmp_path / "A.sol").write_text("contract A {}")
    stub = StubTransport(lambda n, q, s: 0.9)
    with jev.override_transport(stub):
        ids = []
        for phase in ("p0", "p1", "p3"):
            with jev.session(tmp_path / "out", phase=phase) as s:
                st, qs = jq.in_scope_file_request(tmp_path, "A.sol")
                ids.append(s.ask(st, qs, consumer=f"{phase}#x").answers["inScope"].decisionId)
    assert len(set(ids)) == 1 and len(stub.calls) == 1
    (rec,) = jev.load_decisions(tmp_path / "out")
    assert len(rec["consumers"]) == 3
