"""Logos answers what the deleted solvers answered (AUDIT-210).

Needs a real ``logos`` on PATH. Without one the parity part is skipped; the
client's own rules are tested with a stub.
"""

from __future__ import annotations

import json
import random

import pytest

from audit_core import logos_client
from audit_core.logic.mitigation import minimal_cut_set
from audit_core.logic.pareto import EXPLOIT_OBJECTIVES, pareto_front
from audit_core.modelcheck import ctl, driver
from tests import reference_solvers as reference

real = pytest.mark.skipif(not logos_client.available(), reason="logos not installed")


def test_logos_next_to_the_interpreter_is_found(tmp_path, monkeypatch):
    """An MCP host starts the server without the environment on PATH."""
    monkeypatch.setattr(logos_client, "which", lambda _: False)
    monkeypatch.setattr(logos_client.sys, "executable", str(tmp_path / "python"))
    assert not logos_client.available()
    (tmp_path / "logos").write_text("#!/bin/sh\n")
    (tmp_path / "logos").chmod(0o755)
    assert logos_client.available()


def _sets(rng: random.Random) -> list[set[str]]:
    leaves = [f"leaf {n}" for n in range(rng.choice([4, 9, 26]))]
    return [set(rng.sample(leaves, rng.randint(0, 4))) for _ in range(rng.randint(0, 14))]


@real
def test_cut_sets_are_identical():
    rng = random.Random(210)
    for _ in range(25):
        paths = _sets(rng)
        assert minimal_cut_set(paths) == reference.minimal_cut_set(paths)
    wide = [{f"leaf {n}", f"leaf {(n * 7) % 30}"} for n in range(30)]
    assert minimal_cut_set(wide) == reference.minimal_cut_set(wide)
    assert minimal_cut_set(wide).method == "greedy"


@real
def test_frontiers_are_identical():
    rng = random.Random(210)
    keys = [o.key for o in EXPLOIT_OBJECTIVES]
    for _ in range(25):
        rows = [{k: rng.choice([0, 1, 2.5, 7]) for k in keys if rng.random() < 0.9}
                for _ in range(rng.randint(0, 12))]
        assert pareto_front(rows, EXPLOIT_OBJECTIVES) == reference.pareto_front(
            rows, EXPLOIT_OBJECTIVES)


@real
def test_portfolios_are_equally_good():
    """The old solver took any optimum, so only the value has to agree."""
    pytest.importorskip("clingo")
    from audit_core.phases.p6_exploit_development.economic_portfolio_asp import _solve

    rng = random.Random(210)
    for _ in range(25):
        rows = [{"_margin": rng.randint(1, 50), "_upfront": rng.choice([0, rng.randint(1, 40)])}
                for _ in range(rng.randint(1, 10))]
        budget = rng.randint(0, 100)
        facts = [f"capital({budget})."] + [
            f"attack({i}). margin({i}, {r['_margin']}). upfront({i}, {r['_upfront']})."
            for i, r in enumerate(rows)]
        ours, theirs = _solve(rows, budget), reference.knapsack("\n".join(facts))
        assert sum(rows[i]["_margin"] for i in ours) == sum(rows[i]["_margin"] for i in theirs)
        assert sum(rows[i]["_upfront"] for i in ours) <= budget


def _machine(rng: random.Random, n: int) -> dict:
    names = rng.sample(["Open", "Locked", "Closed", "Paused", "Settled", "Frozen",
                        "Active", "Cancelled"], rng.randint(2, 7))
    edges = [{"fromState": rng.choice(["", *names]) if rng.random() < 0.2 else rng.choice(names),
              "toState": rng.choice(names), "function": f"f{i}"}
             for i in range(rng.randint(1, 9))]
    sources = {e["fromState"] for e in edges}
    return {"enumName": f"M{n}", "enumMembers": names, "entryState": names[0],
            "transitions": edges,
            "terminalStates": [s for s in names[1:] if s not in sources and "" not in sources]}


@real
def test_reachability_verdicts_are_identical():
    rng = random.Random(210)
    artifact = {"machines": [_machine(rng, n) for n in range(150)]}
    checked = driver.check_machines(artifact)
    assert checked.skipped_reason == "" and checked.disagreements == ()
    asked = [r for r in ctl.check_state_machines(artifact) if r.status == "run"]
    assert len(asked) > 100
    said = {r.invariant: r.status for r in checked.corroboration}
    wrong = {f"{r.property_name}:{r.machine}" for r in asked
             if said[f"{r.property_name}:{r.machine}"] != ("holds" if r.holds() else "violated")}
    assert {name for name in wrong if said[name] != "error"} == set()
    # `error` is a machine in which nothing can ever happen from the entry state.
    assert len(wrong) < len(asked) // 4


@real
def test_rule_packs_agree_with_logos_and_souffle():
    from audit_core.phases.p0_scoping.rule_equivalence import run_rule_equivalence

    result = run_rule_equivalence()
    assert result.packsFailing == 0
    assert {p.comparedBackend for p in result.packs} <= {"logos", "logos+souffle"}


# ── the client ──────────────────────────────────────────────────────────────

PROBLEM = {"contract": logos_client.OPT, "name": "p", "kind": "cutset",
           "paths": [{"id": "0", "elements": ["a"]}]}


def _receipt(document: dict, **changes) -> dict:
    body = {"contract": logos_client.RECEIPT, "status": "PROVEN_UNBOUNDED", "claims": [],
            "subject": {"digest": logos_client._digest({"content": document, "files": {}})},
            "result": {"picked": ["a"]}, "error": None, **changes}
    return {**body, "receipt_id": logos_client._digest(body)}


@pytest.fixture
def stub(tmp_path, monkeypatch):
    """A ``logos`` that prints what the test gives it."""
    def install(text: str, code: int = 0) -> None:
        (tmp_path / "out").write_text(text)
        binary = tmp_path / "logos"
        binary.write_text(f"#!/bin/sh\ncat {tmp_path / 'out'}\nexit {code}\n")
        binary.chmod(0o755)
        monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    return install


def test_an_absent_logos_says_how_to_get_it(monkeypatch):
    monkeypatch.setattr(logos_client, "_command", lambda: "")
    with pytest.raises(logos_client.LogosUnavailable, match="not installed"):
        logos_client.ask([PROBLEM])


def test_a_refuted_answer_is_an_answer(stub):
    stub(json.dumps(_receipt(PROBLEM, status="REFUTED")), code=1)
    assert logos_client.ask([PROBLEM])[0]["status"] == "REFUTED"


@pytest.mark.parametrize("text, why", [
    ("", "no receipt"),
    ("{}", "did not answer"),
    (json.dumps(_receipt({**PROBLEM, "name": "other"})), "different problem"),
    (json.dumps({**_receipt(PROBLEM), "status": "REFUTED"}), "changed after"),
    (json.dumps([_receipt(PROBLEM)] * 2), "2 receipt"),
])
def test_an_answer_that_does_not_fit_is_refused(stub, text, why):
    stub(text)
    with pytest.raises(logos_client.LogosUnavailable, match=why):
        logos_client.ask([PROBLEM])


def test_no_result_is_no_answer(stub):
    stub(json.dumps(_receipt(PROBLEM, result=None, status="UNKNOWN_OR_TIMEOUT",
                             error={"code": "TIMEOUT", "message": "too slow"})), code=3)
    with pytest.raises(logos_client.LogosUnavailable, match="TIMEOUT: too slow"):
        logos_client.solve_opt({k: v for k, v in PROBLEM.items() if k != "contract"})


def test_the_callers_skip_with_the_reason(monkeypatch):
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import build_cut_set
    from audit_core.phases.p6_exploit_development.economic_portfolio_asp import (
        run_economic_portfolio,
    )

    monkeypatch.setattr(logos_client, "_command", lambda: "")
    cut = build_cut_set({"scenarios": [{"id": "S", "leaves": ["a"]}]})
    assert (cut.status, cut.optimal, cut.fixes) == ("skipped", False, [])
    assert "logos is not installed" in cut.skippedReason
    row = {"assumption": "x", "attackCost": 1, "attackProfit": 9, "confidence": "high"}
    best = run_economic_portfolio({"entries": [row]})
    assert best.status == "skipped" and "logos" in best.skippedReason


def test_negative_space_delegates_to_logos_with_fallback(stub, monkeypatch):
    """AUDIT-210: negative_space uses logos.datalog-check-v1 and degrades cleanly when Logos is absent."""
    from audit_core.logic.negative_space import logos_document, run_family_with_logos

    facts = {"sensitive_sink": [("withdraw",)], "has_guard": []}
    doc = logos_document(facts)
    assert doc["contract"] == logos_client.DATALOG
    assert doc["name"] == "negative_space"

    # When Logos returns derived relations, those are used directly.
    stub(json.dumps(_receipt(doc, result={"derived": {"unguarded_sink": [["withdraw"]]}})))
    defects, backend, skipped = run_family_with_logos(facts)
    assert backend == "logos"
    assert skipped == ""
    assert any(d.kind == "unguarded-sink" and d.subject == "withdraw" for d in defects)

    # When Logos is absent, falls back to local EVM Datalog with skippedReason populated.
    monkeypatch.setattr(logos_client, "_command", lambda: "")
    defects_fb, backend_fb, skipped_fb = run_family_with_logos(facts)
    assert backend_fb == "python-fallback"
    assert "not installed" in skipped_fb
    assert any(d.kind == "unguarded-sink" and d.subject == "withdraw" for d in defects_fb)


def test_duplicated_souffle_and_asp_internals_are_deleted():
    """AUDIT-210: duplicated Soufflé wrapper and ASP .lp programs are removed from core."""
    import importlib

    for removed in ("audit_core.logic.souffle", "audit_core.logic.asp"):
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(removed)
