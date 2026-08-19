"""Phase 4C — the invariant-expression author cycle Phase 4 never had (#3705).

Phase 2 has ``prepare_invariant_expressions`` → author → ``apply`` and reached
**70 of 72** machine-checkable expressions on the reference engagement. Phase 4
had no equivalent and reached **0 of 20**, on the phase whose properties are
best evidenced: a review lane writes an invariant down only after understanding
the code well enough to know what breaks it. Some of those 20 said so out loud
("this is the encodable form of F-001/F-004/F-005/F-006, for p5 to fuzz") and
still arrived at the harness generator as prose, because the ``expression`` field
did not exist on the record and nothing ever asked for it.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.phases.p4_manual_review.manual_findings import (
    add_untested_invariant,
)
from audit_core.phases.p4_manual_review.untested_invariant_expressions import (
    APPLY_FILE,
    TASKS_FILE,
    apply_untested_invariant_expressions,
    prepare_untested_invariant_expression_tasks,
)


def _read(p4: Path) -> dict:
    return json.loads((p4 / "untested-invariants.json").read_text())


class TestTheRecorderCarriesAnExpression:
    def test_an_expression_is_recorded(self, tmp_path: Path):
        add_untested_invariant(
            tmp_path, description="vault backs the token",
            expression="target.totalAssets() >= target.totalSupply()")
        row = _read(tmp_path)["invariants"][0]
        assert row["expression"] == "target.totalAssets() >= target.totalSupply()"
        assert row["expressionLang"] == "solidity"

    def test_an_expression_is_optional(self, tmp_path: Path):
        """A property needing an event-log oracle is honestly untestable, and
        must stay recordable with a reason rather than be refused."""
        add_untested_invariant(
            tmp_path, description="every claim emits exactly one Claimed event",
            notes="needs an event-log oracle; no fixture can assert it")
        row = _read(tmp_path)["invariants"][0]
        assert row["expression"] == ""
        assert "event-log oracle" in row["notes"]

    def test_filling_the_expression_later_keeps_the_rest_of_the_record(
        self, tmp_path: Path,
    ):
        add_untested_invariant(
            tmp_path, description="only the vault may mint", category="authorization")
        add_untested_invariant(
            tmp_path, invariant_id="UI-001",
            expression="vm.prank(bob); vm.expectRevert(); target.mint(1);")
        row = _read(tmp_path)["invariants"][0]
        assert row["description"] == "only the vault may mint"
        assert row["category"] == "authorization"
        assert row["expression"].startswith("vm.prank(bob)")


class TestPrepareAsksOnlyForWhatIsMissing:
    def test_one_task_per_expressionless_invariant(self, tmp_path: Path):
        untested = {"invariants": [
            {"id": "UI-001", "description": "a", "expression": ""},
            {"id": "UI-002", "description": "b", "expression": "target.f() > 0"},
        ]}
        result = prepare_untested_invariant_expression_tasks(untested)
        assert result["taskCount"] == 1
        assert result["alreadyEncoded"] == 1
        assert result["tasks"][0]["invariantId"] == "UI-001"

    def test_the_task_carries_the_members_an_expression_may_name(
        self, tmp_path: Path,
    ):
        result = prepare_untested_invariant_expression_tasks(
            {"invariants": [{"id": "UI-001", "description": "a"}]},
            public_members=["totalAssets", "totalSupply"])
        assert result["tasks"][0]["context"]["publicMembers"] == [
            "totalAssets", "totalSupply"]

    def test_an_empty_member_list_says_so_rather_than_inviting_a_guess(self):
        result = prepare_untested_invariant_expression_tasks(
            {"invariants": [{"id": "UI-001", "description": "a"}]})
        assert "publicMembers is EMPTY" in result["tasks"][0]["instructions"]

    def test_the_locus_comes_from_where_the_reviewer_saw_it(self):
        result = prepare_untested_invariant_expression_tasks(
            {"invariants": [
                {"id": "UI-001", "description": "a", "source": "Vault.sol:42"}]})
        assert result["tasks"][0]["locus"] == "Vault.sol:42"

    def test_the_tasks_file_is_written(self, tmp_path: Path):
        prepare_untested_invariant_expression_tasks(
            {"invariants": [{"id": "UI-001", "description": "a"}]},
            output_dir=tmp_path)
        assert (tmp_path / TASKS_FILE).is_file()


class TestApplyWritesBackOntoTheArtefact:
    def test_the_expression_reaches_untested_invariants_json(self, tmp_path: Path):
        """The p2 pair's own worst failure was applying 67 expressions into a
        dict that was never written back. (#3506)"""
        add_untested_invariant(tmp_path, description="only the vault may mint")
        apply_untested_invariant_expressions(
            tmp_path, [{"invariantId": "UI-001",
                        "expression": "target.minter() == address(target)"}])
        assert _read(tmp_path)["invariants"][0]["expression"] == \
            "target.minter() == address(target)"

    def test_the_terse_shape_an_agent_reaches_for_first_is_accepted(
        self, tmp_path: Path,
    ):
        add_untested_invariant(tmp_path, description="a")
        apply_untested_invariant_expressions(
            tmp_path, {"UI-001": "target.f() > 0"})
        assert _read(tmp_path)["invariants"][0]["expression"] == "target.f() > 0"

    def test_an_empty_proposal_cannot_erase_a_real_expression(self, tmp_path: Path):
        add_untested_invariant(
            tmp_path, description="a", expression="target.f() > 0")
        result = apply_untested_invariant_expressions(
            tmp_path, [{"invariantId": "UI-001", "expression": "",
                        "notes": "cannot state this in code"}])
        assert _read(tmp_path)["invariants"][0]["expression"] == "target.f() > 0"
        assert "cannot state this in code" in result["skipped"][0]["reason"]

    def test_an_existing_expression_is_not_clobbered_without_replace(
        self, tmp_path: Path,
    ):
        add_untested_invariant(
            tmp_path, description="a", expression="target.f() > 0")
        apply_untested_invariant_expressions(
            tmp_path, [{"invariantId": "UI-001", "expression": "target.g() > 1"}])
        assert _read(tmp_path)["invariants"][0]["expression"] == "target.f() > 0"

    def test_replace_records_what_it_overwrote(self, tmp_path: Path):
        add_untested_invariant(
            tmp_path, description="a", expression="target.f() > 0")
        result = apply_untested_invariant_expressions(
            tmp_path, [{"invariantId": "UI-001", "expression": "target.g() > 1"}],
            replace=True)
        assert _read(tmp_path)["invariants"][0]["expression"] == "target.g() > 1"
        assert result["applied"][0]["previousExpression"] == "target.f() > 0"

    def test_a_placeholder_is_rejected_rather_than_stored(self, tmp_path: Path):
        """Storing it counts the invariant as encoded and takes it off the
        prepare worklist forever, so the handshake cannot self-heal. (#3643)"""
        add_untested_invariant(tmp_path, description="a")
        result = apply_untested_invariant_expressions(
            tmp_path, [{"invariantId": "UI-001",
                        "expression": "target.stake(<the caller's stake>) > 0"}])
        assert _read(tmp_path)["invariants"][0]["expression"] == ""
        assert "not machine-checkable" in result["skipped"][0]["reason"]
        # And it is still asked about.
        tasks = prepare_untested_invariant_expression_tasks(_read(tmp_path))
        assert tasks["taskCount"] == 1

    def test_an_id_no_lane_recorded_is_inserted_when_it_carries_a_statement(
        self, tmp_path: Path,
    ):
        """Capping the recordable set to what the automated half wrote down
        inverts the pipeline: the reasoning layer is the stronger producer.
        (#3472)"""
        result = apply_untested_invariant_expressions(
            tmp_path, [{"invariantId": "UI-900",
                        "statement": "a reward stays locked for a full bucket",
                        "expression": "target.locked(0) > 0"}])
        assert result["inserted"][0]["invariantId"] == "UI-900"
        assert _read(tmp_path)["invariants"][0]["description"] == \
            "a reward stays locked for a full bucket"

    def test_an_unknown_id_with_no_statement_is_skipped_with_a_reason(
        self, tmp_path: Path,
    ):
        result = apply_untested_invariant_expressions(
            tmp_path, [{"invariantId": "UI-900", "expression": "target.f() > 0"}])
        assert result["applied"] == []
        assert "needs a statement" in result["skipped"][0]["reason"]

    def test_the_receipt_is_written(self, tmp_path: Path):
        add_untested_invariant(tmp_path, description="a")
        apply_untested_invariant_expressions(
            tmp_path, [{"invariantId": "UI-001", "expression": "target.f() > 0"}])
        assert (tmp_path / APPLY_FILE).is_file()


class TestTheExpressionSurvivesIntoPhase5:
    def test_consolidation_carries_the_p4_expression(self):
        """It was dropped on the floor here too, so the field and its reader had
        to arrive together or neither would have mattered."""
        from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import (
            from_p4_untested,
        )

        cands = from_p4_untested({"invariants": [{
            "id": "UI-001", "description": "only the vault may mint",
            "expression": "target.minter() == address(target)",
        }]})
        assert cands[0].expression == "target.minter() == address(target)"

    def test_a_p4_invariant_with_an_expression_becomes_an_assertion(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import build

        result, sources = build({"invariants": [{
            "id": "INV-001", "description": "only the vault may mint",
            "expression": "target.minter() == address(target)",
            "evidence": "hand-recorded", "locus": "Vault",
        }]})
        assert result.encoded == 1
        assert "assertTrue(target.minter() == address(target)" in \
            sources["ConsolidatedInvariants.t.sol"]


def test_both_prepare_steps_demand_a_cast_for_a_cross_contract_receiver():
    """Measured on TCG-VAULT: 69 of 166 invariants were well-formed Solidity
    naming another contract BARE, and all 69 were dropped as unbindable. With
    casts added the same set yields 26 more encoded properties. The generator
    can only resolve a receiver the protocol declares with a CONTRACT type, so
    on a protocol storing its edges as `address` the cast is the author's half
    of the contract -- which makes this instruction load-bearing, not
    decoration. (#3705)"""
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        _INSTRUCTIONS as P2,
    )
    from audit_core.phases.p4_manual_review.untested_invariant_expressions import (
        _INSTRUCTIONS as P4,
    )

    assert "CAST A CROSS-CONTRACT RECEIVER" in P2
    for text in (P2, P4):
        assert "cast" in text.lower()


class TestPublicMembersResolvePerLocus:
    """#3745 — the p4 half carried the same one-contract list as the p2 half.

    This module was written to be the same shape as the p2 pair, so it
    inherited the defect too: `public_members(repo, fingerprint.primaryContract)`
    once per run, handed unchanged to every task, under an instruction telling
    the author to "name only members that exist". A lane records `source`, so
    the contract each task is about was on the task all along.
    """

    def _repo(self, tmp_path: Path) -> Path:
        for pkg, name, member in (("alpha", "Alpha", "alphaOnly"),
                                  ("beta", "Beta", "betaOnly")):
            d = tmp_path / "contracts" / pkg / "contracts"
            d.mkdir(parents=True)
            (d / f"{name}.sol").write_text(
                f"pragma solidity 0.8.20;\ncontract {name} {{\n"
                f"    function {member}() external {{}}\n}}\n")
        return tmp_path

    def _tasks(self, tmp_path: Path) -> dict:
        result = prepare_untested_invariant_expression_tasks(
            {"invariants": [
                {"id": "UI-001", "description": "a",
                 "source": "contracts/alpha/contracts/Alpha.sol:12"},
                {"id": "UI-002", "description": "b", "source": "Beta.sol:3"},
                {"id": "UI-003", "description": "c",
                 "source": "the withdrawal path"},
            ]},
            repo=self._repo(tmp_path))
        return {t["invariantId"]: t for t in result["tasks"]}

    def test_each_task_gets_the_members_of_the_contract_it_names(
        self, tmp_path: Path,
    ):
        tasks = self._tasks(tmp_path)
        assert tasks["UI-001"]["context"]["publicMembers"] == ["alphaOnly"]
        assert tasks["UI-002"]["context"]["publicMembers"] == ["betaOnly"]
        assert tasks["UI-001"]["context"]["publicMembersOf"] == "Alpha"

    def test_an_unresolvable_source_says_so_instead_of_substituting(
        self, tmp_path: Path,
    ):
        task = self._tasks(tmp_path)["UI-003"]
        assert task["context"]["publicMembers"] == []
        assert "No other contract's members have been substituted" in (
            task["instructions"])
