"""interval_scan — the sound interval/bounds pass over arithmetic sites (#2103).

#2103 shipped the interval *domain* but never the pass that uses it, so
``prove_no_overflow`` had no caller and no arithmetic site in any audit was ever
proven safe. These tests pin both halves of the contract the pass restores: the
proofs it must deliver, and the guesses it must refuse to make. (#3080)
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.interval_scan import (
    classify_sites,
    coverage,
    find_interval_issues,
    fold_into_static_analysis,
    scan_findings,
)


def _verdicts(src: str) -> dict[str, str]:
    """expr -> verdict for a single source, keyed by the site's expression."""
    return {v.expr: v.verdict for v in classify_sites([("T.sol", src)])}


PROVEN = """
pragma solidity ^0.8.20;

contract Bounded {
    uint256 public constant CAP = 1000;

    function scaled(uint256 x) external pure returns (uint256) {
        require(x <= CAP);
        unchecked { return x + 10; }
    }

    function guardedSub(uint256 x) external pure returns (uint256) {
        require(x >= 50);
        unchecked { return x - 50; }
    }
}
"""


def test_prove_no_overflow_actually_runs_on_source_sites():
    # #2103 landed the interval domain but not the pass that uses it: nothing in
    # the tree called prove_no_overflow, so an auditor's triage queue never
    # shrank by a single site. A bounded `x + 10` under `require(x <= CAP)` must
    # come back proven-safe. (#3080)
    verdicts = _verdicts(PROVEN)
    assert verdicts["x + 10"] == "proven-safe"


def test_guard_proves_the_subtraction_cannot_underflow():
    # The `require(x >= 50); unchecked { x - 50; }` idiom is the whole reason
    # the wrapped-interval domain exists — reading the guard must discharge the
    # underflow rather than leave it in the manual queue. (#3080)
    assert _verdicts(PROVEN)["x - 50"] == "proven-safe"


VIOLABLE = """
pragma solidity ^0.8.20;

contract Wraps {
    function scale(uint256 x) external pure returns (uint256) {
        require(x <= 1e30);
        unchecked { return x * 1e60; }
    }
}
"""


def test_violable_unchecked_site_is_reported_with_its_ranges():
    # A site the domain bounded and *still* cannot discharge, inside an
    # `unchecked` block, is a silent wrap — the finding an auditor needs, with
    # the proven operand ranges so the verdict can be checked. (#3080)
    issues = find_interval_issues([("T.sol", VIOLABLE)])
    assert [i.expr for i in issues] == ["x * 1e60"]
    assert issues[0].verdict == "violable" and issues[0].silent
    assert "1000000000000000000000000000000" in issues[0].detail

    findings = scan_findings([("T.sol", VIOLABLE)])
    assert [f.detector for f in findings] == ["interval-wraparound"]
    assert findings[0].file == "T.sol" and findings[0].line == 7


CHECKED = """
pragma solidity ^0.8.20;

contract Checked {
    function scale(uint256 x) external pure returns (uint256) {
        require(x <= 1e30);
        return x * 1e60;
    }
}
"""


def test_checked_arithmetic_is_reported_as_a_revert_not_a_wrap():
    # Under 0.8 the same multiplication reverts instead of wrapping. That was
    # read as "not reportable", and the AND of `violable and silent` dropped it
    # — which on a real 0.8 target meant the pass decided exactly one site out
    # of 28 and threw that one away, reporting `[]`. A liveness/DoS bug is a
    # different severity, not a non-finding: `interval_scan` is the only pass
    # that can say "reachable within these proven ranges". (#3646)
    assert _verdicts(CHECKED)["x * 1e60"] == "violable"
    findings = scan_findings([("T.sol", CHECKED)])
    assert [f.detector for f in findings] == ["interval-revert"]
    assert findings[0].severity == "low"
    assert "reverts rather than wrapping" in findings[0].description


PRE_08 = """
pragma solidity >=0.7.0 <0.9.0;

contract Legacy {
    function scale(uint256 x) external pure returns (uint256) {
        require(x <= 1e30);
        return x * 1e60;
    }
}
"""


def test_pre_08_pragma_makes_the_wrap_silent():
    # A pragma that admits a pre-0.8 compiler has no built-in checked
    # arithmetic, so the wrap is silent with no `unchecked` block in sight.
    # Reading only `unchecked` would miss every legacy contract. (#3080)
    assert [f.line for f in scan_findings([("T.sol", PRE_08)])] == [7]


UNBOUNDED = """
pragma solidity ^0.8.20;

contract Opaque {
    function add(uint256 a, uint256 b) external pure returns (uint256) {
        unchecked { return a + b; }
    }

    function bump(uint256 t) external pure returns (uint256) {
        unchecked { return t + 1; }
    }
}
"""


def test_unbounded_operands_are_unknown_not_violable():
    # Every full-range pair "overflows" in the abstract, and a bare literal
    # beside an unconstrained variable bounds nothing either. Calling those
    # violable would turn `unchecked` into a finding generator, so the signal is
    # withheld and the sites stay in the manual queue. (#3080)
    verdicts = _verdicts(UNBOUNDED)
    assert verdicts["a + b"] == "unknown"
    assert verdicts["t + 1"] == "unknown"
    assert scan_findings([("T.sol", UNBOUNDED)]) == []


CONDITIONAL = """
pragma solidity ^0.8.20;

contract Guarded {
    function f(uint256 x) external pure returns (uint256) {
        if (x > 0) { require(x <= 10); }
        unchecked { return x + 5; }
    }
}
"""


def test_a_require_inside_a_branch_does_not_narrow_the_operand():
    # A bound that only holds on one path is not a fact about the function. If
    # the pass folded it in anyway it would report `x + 5` as proven-safe while
    # x can still be 2^256-1 — a proof that is simply wrong, which is worse than
    # no proof at all. (#3080)
    assert _verdicts(CONDITIONAL)["x + 5"] == "unknown"


LOOP = """
pragma solidity ^0.8.20;

contract Counter {
    function run(uint256 n) external pure returns (uint256) {
        uint256 t = 0;
        for (uint256 i = 0; i < n; i++) {
            t = t + 1;
        }
        unchecked { return t + 1; }
    }
}
"""


def test_a_value_mutated_in_a_loop_is_not_proven_from_its_seed():
    # `t = 0` before the loop must not survive the loop body: the fixpoint's
    # back edge re-joins the mutated state, so the post-loop `t + 1` analyses
    # against an unbounded t. Without the back edge the pass would "prove" a
    # site safe from the first iteration only. (#3080)
    assert _verdicts(LOOP)["t + 1"] == "unknown"


SIGNED = """
pragma solidity ^0.8.20;

contract Signed {
    function f(int256 s) external pure returns (int256) {
        require(s <= 10);
        unchecked { return s - 50; }
    }
}
"""


def test_signed_operands_are_refused_rather_than_analysed_unsigned():
    # The domain is a *wrapped unsigned* interval; running an int256 through it
    # would report a bogus underflow on perfectly legal negative arithmetic.
    # A refusal is the honest verdict. (#3080)
    assert _verdicts(SIGNED)["s - 50"] == "unknown"
    assert scan_findings([("T.sol", SIGNED)]) == []


def test_coverage_reports_the_residual_manual_queue():
    # The point of a sound pass is that `proven-safe` shrinks the queue and the
    # `unknown` residue *is* what is left to read by hand — so both have to be
    # countable, not just the findings. (#3080)
    counts = coverage(classify_sites([("T.sol", PROVEN)]))
    assert counts == {"sites": 2, "proven-safe": 2, "violable": 0, "unknown": 0}


def test_malformed_source_degrades_instead_of_raising():
    # Graceful degradation: a truncated / non-compiling source (a diff hunk, a
    # partial file) must yield no verdicts, never an exception that sinks the
    # triage run. (#3080)
    for junk in ("", "contract A {", "function f() { unchecked { a + ", "\x00\x01"):
        assert classify_sites([("T.sol", junk)]) == []
        assert scan_findings([("T.sol", junk)]) == []


def test_fold_into_static_analysis_appends_one_named_run():
    # The pass folds in alongside arithmetic_scan rather than replacing it, so
    # its findings have to arrive as their own named run in the artefact. (#3080)
    findings = scan_findings([("T.sol", VIOLABLE)])
    data = fold_into_static_analysis({"runs": [{"tool": "arithmetic-scan"}]}, findings)
    assert [r["tool"] for r in data["runs"]] == ["arithmetic-scan", "interval-scan"]
    assert len(data["runs"][1]["findings"]) == 1


COMPOUND = """
pragma solidity ^0.8.4;

contract C {
    uint128 public shares;

    function burn(uint128 n) external {
        unchecked { shares -= n; }
    }
}
"""


def test_a_compound_assignment_is_an_arithmetic_site():
    # `a -= b` IS `a = a - b`, and under 0.8 it is the dominant spelling of a
    # deliberate wrap — `unchecked { shares -= n; }`. The site regex excluded
    # every compound form on the grounds that `i++` is a mutation, so ~20 wrap
    # sites on a real target (including the audit's flagship bug) were never
    # sites, never classified, and never in coverage()'s denominator. "Not a
    # site" was indistinguishable from "no site here". (#3646)
    verdicts = classify_sites([("T.sol", COMPOUND)])
    assert [v.expr for v in verdicts] == ["shares - n"]
    assert verdicts[0].silent
    assert coverage(verdicts)["sites"] == 1


def test_the_increment_exclusion_still_holds():
    # The half of the old reasoning that was right: `i++` on a loop counter is
    # a mutation, and `a ** b` is exponentiation. Neither is a binary site.
    src = ("pragma solidity ^0.8.4;\ncontract C { function f(uint256 n) external "
           "pure returns (uint256) { uint256 t; for (uint256 i; i < n; i++) "
           "{ t = n ** 2; } return t; } }")
    assert [v.expr for v in classify_sites([("T.sol", src)])] == []


def test_the_undecided_residue_reaches_the_artifact(tmp_path):
    # 24 of 28 sites came back `unknown` and the row read `status: ok,
    # coverageLimitation: ""`. A sound pass that could bound almost nothing
    # must not present as one that proved everything safe. (#3646)
    from audit_core.phases.p3_automated_triage.interval_scan import (
        coverage_limitation_for,
    )

    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "T.sol").write_text(
        "pragma solidity ^0.8.4;\ncontract C {\n"
        "  function f(uint256 a, uint256 b) external pure returns (uint256) {\n"
        "    unchecked { return a + b; }\n  }\n}\n")
    note = coverage_limitation_for(tmp_path)
    assert "reached no verdict on 1 of 1" in note
    assert "UNKNOWN, not proven safe" in note


def test_a_fully_decided_target_states_no_limitation(tmp_path):
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "T.sol").write_text(PROVEN)
    from audit_core.phases.p3_automated_triage.interval_scan import (
        coverage_limitation_for,
    )
    assert coverage_limitation_for(tmp_path) == ""


def test_curated_clean_contracts_raise_no_interval_alarm():
    # The clean corpus is the repo's false-positive floor: a sound pass that
    # fires on idiomatic, correct code is worth less than no pass at all. (#3080)
    from tests.evm_clean import CLEAN

    for idx, src in enumerate(CLEAN):
        alarms = scan_findings([(f"Clean{idx}.sol", src)])
        assert alarms == [], f"CLEAN[{idx}] tripped interval_scan: {alarms}"
