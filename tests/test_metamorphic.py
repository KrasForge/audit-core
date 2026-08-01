"""Metamorphic relations — split-equivalence. (#3303)

Two halves are tested with equal weight. The relation must *fire* on code whose
per-call math favours one path, and it must *not* fire on the documented
legitimate exceptions — a minimum on the amount, or a tiered fee. A relation that
fires on correct code is worse than no relation, which is why the exceptions get
as many tests as the detection.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p5_dynamic_analysis.metamorphic import (
    ENABLED_BY_DEFAULT,
    IMPLEMENTED,
    RELATIONS,
    applicability_report,
    derive_split_relations,
    find_split_candidates,
    generate_metamorphic_suite,
    parse_violations,
    run_metamorphic,
    run_metamorphic_harness,
    split_relation,
)

ROUNDING = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

contract RoundingVault {
    mapping(address => uint256) public credited;

    function deposit(uint256 amount) external {
        uint256 fee = amount * 3 / 1000;
        credited[msg.sender] += amount - fee;
    }
}
"""

EXACT = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

contract ExactVault {
    mapping(address => uint256) public credited;

    function deposit(uint256 amount) external {
        credited[msg.sender] += amount;
    }
}
"""

WITH_MINIMUM = """\
pragma solidity ^0.8.13;
contract MinVault {
    mapping(address => uint256) public credited;
    function deposit(uint256 amount) external {
        require(amount >= 1e18, "min");
        credited[msg.sender] += amount;
    }
}
"""

WITH_TIER = """\
pragma solidity ^0.8.13;
contract TieredVault {
    mapping(address => uint256) public credited;
    function deposit(uint256 amount) external {
        uint256 fee = 50;
        if (amount > 1e21) { fee = 10; }
        credited[msg.sender] += amount - (amount * fee / 10000);
    }
}
"""

NO_LEDGER = """\
pragma solidity ^0.8.13;
contract Emitter {
    event Deposited(uint256 amount);
    function deposit(uint256 amount) external { emit Deposited(amount); }
}
"""


class TestPrecondition:
    def test_selects_an_amount_that_reaches_a_ledger(self) -> None:
        cands, _ = find_split_candidates(EXACT)
        assert [c.function for c in cands] == ["deposit"]
        assert cands[0].amount_param == "amount"
        assert cands[0].ledger == "credited"

    def test_an_amount_that_reaches_no_ledger_is_not_a_candidate(self) -> None:
        """Nothing whose split could differ — the relation has no subject."""
        cands, rejections = find_split_candidates(NO_LEDGER)
        assert cands == []
        assert rejections == []

    def test_a_view_function_is_not_a_candidate(self) -> None:
        src = EXACT.replace("external {", "external view {")
        assert find_split_candidates(src)[0] == []

    def test_precondition_is_recorded_on_the_relation(self) -> None:
        rel = split_relation(find_split_candidates(EXACT)[0][0])
        assert "credited" in rel.precondition
        assert "no minimum" in rel.precondition


class TestDocumentedExceptions:
    def test_a_minimum_refuses_the_relation(self) -> None:
        """`deposit(1) x N` reverts under a minimum, and that is the protocol
        working as designed — not a divergence."""
        cands, rejections = find_split_candidates(WITH_MINIMUM)
        assert cands == []
        assert len(rejections) == 1
        assert "minimum" in rejections[0].reason
        assert "amount >= 1e18" in rejections[0].evidence

    def test_a_tiered_fee_refuses_the_relation(self) -> None:
        """The per-unit cost depends on the op size, so splitting legitimately
        changes the total."""
        cands, rejections = find_split_candidates(WITH_TIER)
        assert cands == []
        assert len(rejections) == 1
        assert "tiered" in rejections[0].reason

    def test_a_rejection_carries_the_source_that_decided_it(self) -> None:
        for src in (WITH_MINIMUM, WITH_TIER):
            _, rejections = find_split_candidates(src)
            assert rejections[0].evidence.strip()


class TestSpecIRExpression:
    def test_the_relation_is_a_ground_specir_term(self) -> None:
        """The acceptance bar: expressed as a SpecIR ground term and lowered, not
        hand-written Solidity."""
        rel = split_relation(find_split_candidates(EXACT)[0][0])
        assert "bulkTotal" in rel.pretty_term
        assert "splitTotal" in rel.pretty_term

    def test_the_term_lowers_to_a_foundry_assertion(self) -> None:
        rel = split_relation(find_split_candidates(EXACT)[0][0])
        assert rel.expression.startswith("assert(")
        assert "==" in rel.expression

    def test_handler_accessors_are_emitted_for_both_runs(self) -> None:
        rel = split_relation(find_split_candidates(EXACT)[0][0])
        joined = "\n".join(rel.handler_accessors)
        assert "bulkTotal" in joined and "splitTotal" in joined


class TestShippingDiscipline:
    def test_nothing_is_enabled_by_default(self) -> None:
        """The acceptance bar is a false-positive rate measured by execution
        across the corpus; that measurement does not exist yet."""
        assert ENABLED_BY_DEFAULT == frozenset()

    def test_only_one_relation_is_implemented(self) -> None:
        """One at a time, each gated on its own measured false-positive rate."""
        assert IMPLEMENTED == ("split-equivalence",)
        assert set(RELATIONS) - set(IMPLEMENTED) == {
            "order-independence", "replay-idempotence",
        }

    def test_report_separates_applicability_from_false_positive_rate(self) -> None:
        relations, rejections = derive_split_relations(EXACT)
        report = applicability_report(relations, rejections)
        notes = " ".join(report["summary"]["notes"])
        assert "precondition applicability is not that number" in notes
        assert report["enabledByDefault"] is False
        assert report["notImplemented"]

    def test_disabled_run_derives_but_asserts_nothing(self, tmp_path: Path) -> None:
        result = run_metamorphic_harness(
            tmp_path, target_contract="ExactVault", import_path="src/E.sol",
            source_text=EXACT, enabled=False,
        )
        assert result["relations"], "relations must still be derived and reported"
        assert result["generated"] is False
        assert not (tmp_path / "test" / "audit-core").exists()
        assert "opt-in" in result["skippedReason"]
        assert result["summary"]["verdict"].startswith("not run")


class TestSuiteGeneration:
    def _suite(self, src: str, contract: str) -> str:
        relations, _ = derive_split_relations(src)
        candidates, _ = find_split_candidates(src)
        return generate_metamorphic_suite(
            target_contract=contract, import_path="src/X.sol",
            relations=relations, candidates=candidates, source_text=src,
        )

    def test_emits_a_test_per_relation(self) -> None:
        assert "testMetamorphic_split_deposit" in self._suite(EXACT, "ExactVault")

    def test_amount_is_divisible_by_the_part_count(self) -> None:
        """The harness must not introduce rounding of its own — any divergence
        that shows up has to be the protocol's."""
        suite = self._suite(EXACT, "ExactVault")
        assert "uint256 amount = part * 4;" in suite

    def test_a_revert_on_either_side_is_not_reported_as_a_divergence(self) -> None:
        suite = self._suite(EXACT, "ExactVault")
        assert "if (!okBulk || !okSplit) return;" in suite


class TestParsing:
    def test_parses_the_tagged_violation(self) -> None:
        out = "[FAIL: AUDITCORE-METAMORPHIC split-equivalence in deposit]"
        parsed = parse_violations(out)
        assert len(parsed) == 1
        assert parsed[0]["relation"] == "split-equivalence"
        assert parsed[0]["function"] == "deposit"

    def test_deduped(self) -> None:
        line = "AUDITCORE-METAMORPHIC split-equivalence in deposit"
        assert len(parse_violations(f"{line}\n{line}")) == 1

    def test_clean_output_yields_nothing(self) -> None:
        assert parse_violations("Suite result: ok. 1 passed") == []


class TestHonestDegradation:
    def test_absent_suite_is_not_run_not_a_pass(self, tmp_path: Path) -> None:
        result = run_metamorphic(tmp_path)
        assert result["ran"] is False and result["ok"] is False
        assert result["skippedReason"]

    def test_no_candidate_is_reported_as_such(self, tmp_path: Path) -> None:
        result = run_metamorphic_harness(
            tmp_path, target_contract="Emitter", import_path="src/E.sol",
            source_text=NO_LEDGER, enabled=True,
        )
        assert result["relations"] == []
        assert "precondition" in result["skippedReason"]


# ── end-to-end, needs Foundry ───────────────────────────────────────────


def _foundry_project(tmp_path: Path, name: str, source: str) -> Path:
    repo = tmp_path / "proj"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / f"src/{name}.sol").write_text(source)
    (repo / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\ntest = "test"\n'
    )
    std = Path.home() / ".foundry" / "forge-std-cache"
    lib = repo / "lib" / "forge-std"
    lib.parent.mkdir(parents=True, exist_ok=True)
    if std.is_dir():
        shutil.copytree(std, lib)
    else:
        subprocess.run(
            ["forge", "install", "foundry-rs/forge-std", "--no-git"],
            cwd=repo, capture_output=True, timeout=300, check=False,
        )
    return repo


needs_forge = pytest.mark.skipif(
    shutil.which("forge") is None, reason="forge not installed",
)


@needs_forge
def test_fires_on_per_call_truncating_fee(tmp_path: Path) -> None:
    """Splitting one deposit into four pays less fee, because the fee truncates
    per call — the rounding-favours-one-path class."""
    repo = _foundry_project(tmp_path, "Rounding", ROUNDING)
    result = run_metamorphic_harness(
        repo, target_contract="RoundingVault", import_path="src/Rounding.sol",
        source_text=ROUNDING, enabled=True,
    )
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    assert [v["function"] for v in result["violations"]] == ["deposit"]


@needs_forge
def test_stays_silent_on_exactly_equivalent_code(tmp_path: Path) -> None:
    """The half that matters most: no fire on correct code."""
    repo = _foundry_project(tmp_path, "Exact", EXACT)
    result = run_metamorphic_harness(
        repo, target_contract="ExactVault", import_path="src/Exact.sol",
        source_text=EXACT, enabled=True,
    )
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    assert result["violations"] == []
    assert result["summary"]["verdict"] == "relation holds"


@needs_forge
def test_writes_the_artifact(tmp_path: Path) -> None:
    repo = _foundry_project(tmp_path, "Exact", EXACT)
    out = tmp_path / "out"
    run_metamorphic_harness(
        repo, target_contract="ExactVault", import_path="src/Exact.sol",
        source_text=EXACT, enabled=True, execute=False, output_dir=out,
    )
    data = json.loads((out / "metamorphic.json").read_text())
    assert data["suite"] == "test/audit-core/Metamorphic.t.sol"
    assert data["relations"][0]["id"] == "met-split-deposit"
