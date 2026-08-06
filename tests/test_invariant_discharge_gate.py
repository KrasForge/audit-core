"""The p5 discharge gate: a degenerate candidate never reaches a fuzzer (#3369).

`invariant_discharge` classified every candidate and nothing consumed the
verdict, so filtering a tautology depended on the agent remembering to read the
resource. These hold the gate to enforcing it instead.
"""

from __future__ import annotations

import json

from audit_core.doctor import run_doctor
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    apply_discharge_gate,
    gate_on_discharge,
    write_harness,
)
from audit_core.phases.p5_dynamic_analysis.invariant_suite import build, gate_entries


def _discharge(*verdicts: dict) -> dict:
    return {"status": "run", "solver": "z3", "verdicts": list(verdicts)}


TAUTOLOGY = {
    "id": "erc20_balance_le_supply",
    "expression": "target.balanceOf(a) <= target.totalSupply()",
    "verdict": "tautology", "degenerate": True,
}
CONTINGENT = {
    "id": "vault_share_price",
    "expression": "target.totalAssets() >= target.totalSupply()",
    "verdict": "contingent", "degenerate": False,
}
VACUOUS = {
    "id": "impossible", "expression": "target.a() < target.a()",
    "verdict": "contradiction", "degenerate": True,
}
#: #2314: a tautology over unbounded reals whose expression subtracts is a real
#: uint256 underflow property, and discharge already says so via `degenerate`.
SUBTRACTIVE = {
    "id": "no_underflow",
    "expression": "target.totalAssets() >= target.totalAssets() - target.fees()",
    "verdict": "tautology", "degenerate": False,
    "note": "tautology only over unbounded reals",
}


class TestGate:
    def test_tautology_is_dropped_and_contingent_prioritised(self):
        gate = gate_on_discharge(
            [("a", TAUTOLOGY["expression"]), ("b", CONTINGENT["expression"])],
            _discharge(TAUTOLOGY, CONTINGENT),
        )
        assert gate.status == "run"
        assert [d.id for d in gate.dropped] == ["a"]
        assert [d.id for d in gate.prioritised] == ["b"]
        assert gate.order() == (1,)

    def test_contingent_ranks_ahead_of_an_unclassified_candidate(self):
        gate = gate_on_discharge(
            [("unknown", "target.x() > 0"), ("b", CONTINGENT["expression"])],
            _discharge(CONTINGENT),
        )
        # The unclassified one is kept (not classified != harmless) but the
        # contingent one is fuzzed first.
        assert gate.order() == (1, 0)

    def test_contradiction_is_dropped(self):
        gate = gate_on_discharge([("v", VACUOUS["expression"])], _discharge(VACUOUS))
        assert [d.id for d in gate.dropped] == ["v"]

    def test_subtractive_tautology_survives(self):
        gate = gate_on_discharge(
            [("s", SUBTRACTIVE["expression"])], _discharge(SUBTRACTIVE))
        assert gate.dropped == ()
        assert gate.order() == (0,)

    def test_matching_falls_back_to_the_id(self):
        # The consolidated set renames the entry; the expression is what carries.
        gate = gate_on_discharge(
            [("erc20_balance_le_supply", "")], _discharge(TAUTOLOGY))
        assert [d.verdictId for d in gate.dropped] == ["erc20_balance_le_supply"]

    def test_whitespace_does_not_defeat_expression_matching(self):
        gate = gate_on_discharge(
            [("x", "target.balanceOf(a)   <=  target.totalSupply()")],
            _discharge(TAUTOLOGY))
        assert len(gate.dropped) == 1

    def test_no_discharge_leaves_the_pool_untouched(self):
        gate = gate_on_discharge([("a", "x"), ("b", "y")], None)
        assert gate.status == "skipped"
        assert gate.skippedReason
        assert gate.order() == (0, 1)

    def test_skipped_discharge_reports_its_own_reason(self):
        gate = gate_on_discharge(
            [("a", "x")],
            {"status": "skipped", "skippedReason": "z3 not installed", "verdicts": []},
        )
        assert gate.status == "skipped"
        assert "z3 not installed" in gate.skippedReason
        assert gate.order() == (0,)

    def test_every_decision_is_recorded_for_the_doctor_join(self):
        gate = gate_on_discharge(
            [("a", TAUTOLOGY["expression"]), ("b", CONTINGENT["expression"])],
            _discharge(TAUTOLOGY, CONTINGENT),
        )
        ids = {d["verdictId"] for d in gate.to_dict()["decisions"]}
        assert ids == {"erc20_balance_le_supply", "vault_share_price"}


class TestHarness:
    def test_apply_drops_the_degenerate_invariant(self):
        invs = [
            Invariant("a", TAUTOLOGY["expression"]),
            Invariant("b", CONTINGENT["expression"]),
        ]
        kept, gate = apply_discharge_gate(invs, _discharge(TAUTOLOGY, CONTINGENT))
        assert [i.id for i in kept] == ["b"]
        assert gate.status == "run"

    def test_write_harness_does_not_emit_the_near_tautology(self, tmp_path):
        invs = [
            Invariant("a", TAUTOLOGY["expression"]),
            Invariant("b", CONTINGENT["expression"]),
        ]
        manifest = write_harness(
            tmp_path, "Vault", "src/Vault.sol",
            [EntryPoint("poke", ("uint256",))], invs,
            discharge=_discharge(TAUTOLOGY, CONTINGENT), seed_ghosts=False)
        assert "a" not in manifest["invariants"]
        assert "b" in manifest["invariants"]
        assert manifest["dischargeGate"]["droppedCount"] == 1
        suite = (tmp_path / "test" / "audit-core" / "Invariants.t.sol").read_text()
        assert TAUTOLOGY["expression"] not in suite

    def test_write_harness_without_discharge_is_unchanged(self, tmp_path):
        invs = [Invariant("a", TAUTOLOGY["expression"])]
        manifest = write_harness(
            tmp_path, "Vault", "src/Vault.sol", [EntryPoint("poke", ("uint256",))],
            invs, seed_ghosts=False)
        assert manifest["invariants"] == ["a"]
        assert manifest["dischargeGate"]["status"] == "skipped"


class TestSuite:
    ENTRIES = [
        {"id": "INV-1", "description": "balance under supply",
         "expression": TAUTOLOGY["expression"], "locus": "Vault"},
        {"id": "INV-2", "description": "assets cover shares",
         "expression": CONTINGENT["expression"], "locus": "Vault"},
    ]

    def test_gate_entries_drops_and_reorders(self):
        kept, gate = gate_entries(self.ENTRIES, _discharge(TAUTOLOGY, CONTINGENT))
        assert [e["id"] for e in kept] == ["INV-2"]
        assert gate.dropped[0].id == "INV-1"

    def test_build_records_the_drop_as_a_skip_with_its_reason(self):
        result, sources = build(
            {"invariants": self.ENTRIES}, discharge=_discharge(TAUTOLOGY, CONTINGENT))
        assert result.encoded == 1
        dropped = [s for s in result.skipped if s["id"] == "INV-1"]
        assert dropped and "invariant discharge" in dropped[0]["reason"]
        assert result.dischargeGate["droppedCount"] == 1
        joined = "".join(sources.values())
        assert TAUTOLOGY["expression"] not in joined

    def test_build_without_discharge_encodes_both(self):
        result, _sources = build({"invariants": self.ENTRIES})
        assert result.encoded == 2
        assert result.dischargeGate["status"] == "skipped"


class TestDoctorJoin:
    def test_the_discharge_to_harness_join_resolves(self, tmp_path):
        p5 = tmp_path / "p5_dynamic_analysis"
        p5.mkdir(parents=True)
        (p5 / "invariant-discharge.json").write_text(
            json.dumps(_discharge(TAUTOLOGY, CONTINGENT)))
        result, _sources = build(
            {"invariants": TestSuite.ENTRIES},
            discharge=_discharge(TAUTOLOGY, CONTINGENT))
        (p5 / "invariant-suite.json").write_text(json.dumps(result.to_dict()))
        report = run_doctor(tmp_path)
        broken = [
            f for f in report["findings"]
            if f["check"] in ("id-join", "dead-output")
            and "discharge" in f["message"]
        ]
        assert not broken, broken
