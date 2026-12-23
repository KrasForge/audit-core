"""The bounded solc repair loop and its survival gate (AUDIT-211, AUDIT-INV-05)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import audit_core.phases.p5_dynamic_analysis.invariant_suite as suite_mod
from audit_core.phases.p5_dynamic_analysis import invariant_repairs as rep
from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import build
from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
    public_members,
    run_invariant_suite,
)
from audit_core.runner import which

GOOD = "target.total() >= 0"


class Audit:
    """An audit output with one p2 and one p4 invariant, and the loop over it."""

    def __init__(self, root: Path, p2: str, p4: str = GOOD, extra: int = 0) -> None:
        self.repo, self.out = root / "repo", root / "audit-output"
        self.p5 = self.out / "p5_dynamic_analysis"
        self.p5.mkdir(parents=True)
        self.repo.mkdir()
        self.write("p2_threat_modeling/invariants.json", {"accounting": [
            {"id": "INV-001", "description": "total tracks every deposit",
             "category": "accounting", "expression": p2},
            *({"id": f"INV-1{i:02}", "description": f"distinct property number {i} {'x' * i}",
               "category": "accounting", "expression": f"target.total() + {i} >= {i}"}
              for i in range(extra))]})
        self.write("p4_manual_review/untested-invariants.json", {"invariants": [
            {"id": "UI-001", "description": "the owner alone may close the vault",
             "category": "authorization", "expression": p4}]})
        self.consolidate()

    def write(self, rel: str, data: dict) -> None:
        path = self.out / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))

    def read(self, rel: str) -> dict:
        return json.loads((self.out / rel).read_text())

    def consolidate(self) -> None:
        self.write("p5_dynamic_analysis/invariants-consolidated.json", build({
            "invariants": self.read("p2_threat_modeling/invariants.json"),
            "untested_invariants": self.read("p4_manual_review/untested-invariants.json"),
        }).to_dict())

    def suite(self) -> dict:
        result = run_invariant_suite(
            self.repo, self.read("p5_dynamic_analysis/invariants-consolidated.json"),
            target_type="Vault", output_dir=self.p5).to_dict()
        self.write("p5_dynamic_analysis/invariant-suite.json", result)
        return result

    def tasks(self) -> list[dict]:
        return rep.prepare_invariant_repairs(self.p5)["tasks"]

    def answer(self, expression: str, notes: str = "") -> dict:
        task = self.tasks()[0]
        return rep.apply_invariant_repairs(self.out, [{
            "invariantId": task["invariantId"], "expression": expression, "notes": notes}])


@pytest.fixture
def fake_solc(monkeypatch: pytest.MonkeyPatch) -> None:
    """solc rejects a harness that names a member starting with ``bad``."""
    def verify(repo: Path) -> tuple[bool, str]:
        text = "".join(p.read_text() for p in Path(repo).rglob("ConsolidatedInvariants.t.sol"))
        return ("target.bad" not in text), "Error (9582): Member not found." * ("target.bad" in text)
    monkeypatch.setattr(suite_mod, "verify_build", verify)
    monkeypatch.setattr(suite_mod, "build_check_reason", lambda repo: "")


@pytest.mark.usefixtures("fake_solc")
class TestLoop:
    def test_a_rejected_property_becomes_a_task_with_solcs_error(self, tmp_path: Path) -> None:
        a = Audit(tmp_path, "target.badTotal() >= 0")
        out = a.suite()
        assert out["compileGate"]["status"] == "repair-pending"
        [task] = a.tasks()
        assert task["expression"] == "target.badTotal() >= 0"
        assert "9582" in task["error"] and task["attempt"] == 1

    @pytest.mark.parametrize(("p2", "p4", "rel", "group"), [
        ("target.badTotal() >= 0", GOOD, "p2_threat_modeling/invariants.json", "accounting"),
        (GOOD, "target.badOwner() != address(0)",
         "p4_manual_review/untested-invariants.json", "invariants"),
    ])
    def test_the_correction_reaches_its_source_and_compiles(
        self, tmp_path: Path, p2: str, p4: str, rel: str, group: str,
    ) -> None:
        a = Audit(tmp_path, p2, p4)
        a.suite()
        assert rel in a.answer("target.total() + 7 >= 7")["applied"][0]["writtenTo"]
        assert a.read(rel)[group][0]["expression"] == "target.total() + 7 >= 7"
        a.consolidate()
        out = a.suite()
        assert out["compileGate"]["status"] == "pass"
        assert out["compileGate"]["survivalRate"] == 1.0
        assert a.tasks() == []

    def test_two_failed_repairs_drop_it_and_fail_the_gate(self, tmp_path: Path) -> None:
        a = Audit(tmp_path, "target.bad0() >= 0")
        for n in (1, 2):
            assert a.suite()["compileGate"]["repairsOpen"] == 1
            assert a.tasks()[0]["attempt"] == n
            a.answer(f"target.bad{n}() >= 0")
        out = a.suite()
        assert a.tasks() == []
        assert out["compileGate"]["status"] == "fail"
        assert "COMPILE GATE FAILED" in out["notes"]
        assert "after 2 repairs" in next(
            s["reason"] for s in out["skipped"] if "compile" in s["reason"])
        [record] = rep.load_ledger(a.p5)
        assert [x["previousError"][:12] for x in record["attempts"]] == ["Error (9582)"] * 2

    def test_the_second_task_shows_the_first_failure(self, tmp_path: Path) -> None:
        a = Audit(tmp_path, "target.bad0() >= 0")
        a.suite()
        a.answer("target.bad1() >= 0")
        a.suite()
        [task] = a.tasks()
        assert [p["expression"] for p in task["previous"]] == ["target.bad0() >= 0"]

    def test_a_correction_is_compiled_before_the_next_one(self, tmp_path: Path) -> None:
        a = Audit(tmp_path, "target.bad0() >= 0")
        pid = next(r["id"] for r in a.suite()["repairs"])
        a.answer("target.bad1() >= 0")
        assert a.tasks() == []
        again = rep.apply_invariant_repairs(a.out, {pid: "target.bad2() >= 0"})
        assert "run invariant-suite" in again["skipped"][0]["reason"]

    @pytest.mark.parametrize(("expression", "why"), [
        ("target.bad0()  >= 0", "identical"),
        ("true", "reads no contract state"),
        ("1 >= 0", "reads no contract state"),
        ("target.total( >= 0", "unbalanced"),
        ("", "no note"),
    ])
    def test_a_refused_correction_costs_no_attempt(
        self, tmp_path: Path, expression: str, why: str,
    ) -> None:
        a = Audit(tmp_path, "target.bad0() >= 0")
        a.suite()
        assert why in a.answer(expression)["skipped"][0]["reason"]
        assert a.tasks()[0]["attempt"] == 1

    def test_a_declined_repair_drops_it_with_the_reason(self, tmp_path: Path) -> None:
        a = Audit(tmp_path, "target.bad0() >= 0")
        a.suite()
        a.answer("", "needs an event-log oracle")
        out = a.suite()
        assert out["repairs"][0]["state"] == "declined"
        assert out["compileGate"]["repairsOpen"] == 0

    def test_a_regenerated_source_keeps_its_repair(self, tmp_path: Path) -> None:
        a = Audit(tmp_path, "target.bad0() >= 0")
        before = a.read("p2_threat_modeling/invariants.json")
        a.suite()
        a.answer("target.total() + 7 >= 7")
        a.write("p2_threat_modeling/invariants.json", before)
        a.consolidate()
        assert a.suite()["compileGate"]["status"] == "pass"

    def test_one_loss_in_ten_passes_and_two_do_not(self, tmp_path: Path) -> None:
        a = Audit(tmp_path / "a", "target.bad0() >= 0", extra=8)
        a.suite()
        a.answer("", "cannot be stated")
        gate = a.suite()["compileGate"]
        assert (gate["survived"], gate["attempted"], gate["status"]) == (9, 10, "pass")
        assert rep.compile_gate(8, [{"state": rep.EXHAUSTED}] * 2, compiled=True)["status"] == "fail"


def test_a_target_that_does_not_build_offers_no_repairs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(suite_mod, "verify_build", lambda repo: (False, "Error (1): own bug"))
    monkeypatch.setattr(suite_mod, "build_check_reason", lambda repo: "")
    a = Audit(tmp_path, GOOD)
    out = a.suite()
    assert "target itself does not build" in out["notes"]
    assert out["compileGate"]["status"] == "not-run"
    assert a.tasks() == []


def test_without_forge_nothing_was_compiled(tmp_path: Path) -> None:
    assert Audit(tmp_path, GOOD).suite()["compileGate"]["status"] == "not-run"


@pytest.mark.skipif(not which("forge"), reason="needs forge")
def test_the_loop_against_real_solc(tmp_path: Path) -> None:
    from tests.test_handler_coverage import STD, TARGET

    a = Audit(tmp_path, "target.totl() >= 0")
    std = STD.replace("contract Test {", "contract StdInvariant {}\ncontract Test {").replace(
        "event log_named_uint", "event log_named_string(string key, string val);\n    event log_named_uint")
    for rel, text in (
        ("foundry.toml", '[profile.default]\nsrc="src"\ntest="test"\nlibs=["lib"]\n'),
        ("src/Vault.sol", TARGET),
        ("lib/forge-std/src/Test.sol", std),
        ("lib/forge-std/src/StdInvariant.sol",
         '// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n'
         'import {StdInvariant} from "./Test.sol";\n'),
    ):
        (a.repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (a.repo / rel).write_text(text)
    out = a.suite()
    [task] = a.tasks()
    assert "totl" in task["error"], out
    assert "total" in " ".join(public_members(a.repo, "Vault"))
    a.answer("target.total() + 1 >= 1")
    a.consolidate()
    assert a.suite()["compileGate"]["survivalRate"] == 1.0
