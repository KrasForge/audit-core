"""Tests for the Phase 5.10 mutation-testing pass."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt
from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
    _apply_verdicts,
    _load_verdicts,
    run_mutation_testing,
)
from audit_core.render import render

_CONTRACT = """\
pragma solidity ^0.8.0;

contract C {
    function f(uint a, uint b) public pure returns (uint) {
        require(a > 0);
        uint c = a + b;
        bool ok = a == b;
        bool z = ok && true;
        if (a >= b) { return c; }
        return c;
    }
}
"""


def _repo(tmp_path: Path, rel: str = "src/C.sol", body: str = _CONTRACT) -> Path:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body)
    return tmp_path


def _no_tools(monkeypatch) -> None:
    monkeypatch.setattr(mt.runner, "which", lambda name: False)


# ── static plan generation ───────────────────────────────────────────────


def test_plan_generates_each_operator(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    repo = _repo(tmp_path)
    res = run_mutation_testing(repo, skip_tools=True)

    assert res["status"] == "planned"
    assert res["engineAvailable"] is False
    assert res["mutationScore"] is None
    ops = {m["operator"] for m in res["mutants"]}
    assert ops == {
        "AOR", "ROR", "BOR", "LOR", "guard-removal", "literal-flip", "LVR"}
    # 10 = guard-removal + ROR + BOR + LVR on `require(a > 0)`, AOR on `a + b`,
    # ROR on `a == b`, LOR + literal on `ok && true`, ROR + BOR on `a >= b`.
    assert res["totalMutants"] == 10
    assert res["filesAnalyzed"] == 1


def test_guard_line_mutates_relational_and_boundary(tmp_path, monkeypatch):
    """Regression for #1134: a `require(a >= b)` guard must yield its
    relational (ROR) and boundary (BOR) mutants alongside guard-removal — the
    condition inside the guard is the highest-signal place to mutate, and was
    previously skipped by an early return."""
    _no_tools(monkeypatch)
    repo = _repo(tmp_path, body=(
        "contract C {\n"
        "    function f(uint a, uint b) public pure {\n"
        "        require(a >= b);\n"
        "    }\n}\n"
    ))
    res = run_mutation_testing(repo, skip_tools=True)
    muts = res["mutants"]
    assert [m["operator"] for m in muts] == ["guard-removal", "ROR", "BOR"]
    ror = next(m for m in muts if m["operator"] == "ROR")
    bor = next(m for m in muts if m["operator"] == "BOR")
    assert ror["original"] == ">=" and ror["mutated"] == "<="  # relational flip
    assert bor["original"] == ">=" and bor["mutated"] == ">"   # boundary shift


def test_aor_swaps_operator(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    repo = _repo(tmp_path, body=(
        "contract C {\n"
        "    function f(uint a, uint b) public pure returns (uint) {\n"
        "        return a + b;\n"
        "    }\n}\n"
    ))
    res = run_mutation_testing(repo, skip_tools=True)
    aor = [m for m in res["mutants"] if m["operator"] == "AOR"]
    assert aor and aor[0]["original"] == "+" and aor[0]["mutated"] == "-"


def test_operators_ignore_inline_comments_and_strings(tmp_path, monkeypatch):
    """Regression for #1826: operator matching must skip inline comments and
    string literals. A trailing `// note - a > b && keep true` and a
    `"x + y > z && w false"` literal are not code, so they must not seed AOR /
    ROR / BOR / LOR / literal-flip mutants (plan over-generation)."""
    _no_tools(monkeypatch)
    body = (
        "contract C {\n"
        "    function f(uint a, uint b) public pure returns (uint) {\n"
        "        uint c = a; // note - subtract a > b && later, keep true\n"
        "        string memory s = \"x + y > z && w false\";\n"
        "        return c;\n"
        "    }\n}\n"
    )
    repo = _repo(tmp_path, body=body)
    res = run_mutation_testing(repo, skip_tools=True)
    # Nothing in the comment or string is code, so no mutant is generated.
    assert res["totalMutants"] == 0
    assert res["mutants"] == []

    # Control: the *same* operators in real code still generate mutants, proving
    # the stripping is targeted and did not break matching.
    _repo(tmp_path, rel="src/D.sol", body=(
        "contract D {\n"
        "    function g(uint a, uint b) public pure returns (uint) {\n"
        "        return a - b;\n"
        "    }\n}\n"
    ))
    res2 = run_mutation_testing(
        tmp_path, scope={"inScope": ["src/D.sol"]}, skip_tools=True,
    )
    assert any(m["operator"] == "AOR" for m in res2["mutants"])


def test_skips_out_of_source_dirs(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    _repo(tmp_path, rel="src/C.sol")
    _repo(tmp_path, rel="test/CTest.sol")
    _repo(tmp_path, rel="lib/Dep.sol")
    res = run_mutation_testing(tmp_path, skip_tools=True)
    assert res["filesAnalyzed"] == 1  # only src/C.sol


def test_scope_filter_applies(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    _repo(tmp_path, rel="src/A.sol")
    _repo(tmp_path, rel="src/B.sol")
    res = run_mutation_testing(
        tmp_path, scope={"inScope": ["src/A.sol"]}, skip_tools=True,
    )
    assert res["filesAnalyzed"] == 1
    assert all(m["file"] == "src/A.sol" for m in res["mutants"])


def test_a_scope_miss_that_excludes_everything_is_loud(tmp_path, monkeypatch):
    """Regression for #3698: an empty selection must not read as an empty plan.

    `scope.inScope` naming `contracts/*.sol` against a harness that restructured
    its sources under `src/` excludes every candidate, and the pass then reports
    "0 candidate mutants" — which presents as a clean pass. The reason survived
    only in `excludedFiles`, which no summary layer carries.
    """
    _no_tools(monkeypatch)
    _repo(tmp_path, rel="src/A.sol")
    res = run_mutation_testing(
        tmp_path, scope={"inScope": ["contracts/A.sol"]}, skip_tools=True,
    )
    assert res["filesAnalyzed"] == 0
    assert res["totalMutants"] == 0
    assert "SAW NO IN-SCOPE SOLIDITY" in res["notes"]
    assert "not listed in scope.inScope" in res["notes"]

    # A pass that DID read files says nothing of the kind, even at 0 mutants.
    _repo(tmp_path, rel="src/B.sol", body="contract B {\n}\n")
    clean = run_mutation_testing(
        tmp_path, scope={"inScope": ["src/B.sol"]}, skip_tools=True,
    )
    assert clean["totalMutants"] == 0
    assert "SAW NO IN-SCOPE SOLIDITY" not in clean["notes"]


def test_per_file_cap_reports_truncation(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    lines = "\n".join(f"        uint x{i} = a + b;" for i in range(6))
    body = (
        "contract C {\n"
        "    function f(uint a, uint b) public pure {\n"
        f"{lines}\n"
        "    }\n}\n"
    )
    repo = _repo(tmp_path, body=body)
    res = run_mutation_testing(repo, skip_tools=True, max_per_file=3)
    assert res["totalMutants"] == 3
    assert res["truncatedFiles"] == [
        {"file": "src/C.sol", "generated": 6, "dropped": 3}
    ]


def test_mutant_ids_are_unique_and_stable(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    repo = _repo(tmp_path)
    ids = [m["id"] for m in run_mutation_testing(repo, skip_tools=True)["mutants"]]
    assert ids == sorted(set(ids))
    assert ids[0] == "M0001"


# ── verdict folding ──────────────────────────────────────────────────────


def test_apply_verdicts_by_id_and_location():
    from audit_core.models import Mutant

    muts = [
        Mutant(id="M0001", file="src/C.sol", line=5, operator="ROR"),
        Mutant(id="M0002", file="src/C.sol", line=6, operator="AOR"),
    ]
    # id addressing for the first, file:line:operator addressing for the second.
    applied = _apply_verdicts(
        muts, {"M0001": "killed", "src/C.sol:6:AOR": "survived"},
    )
    assert applied == 2
    assert muts[0].status == "killed"
    assert muts[1].status == "survived"


def test_apply_verdicts_ignores_bare_file_line():
    """A line-only verdict must not stamp a mutant: it would fold onto every
    mutant sharing the line (issue #1133). Only id / file:line:operator score."""
    from audit_core.models import Mutant

    muts = [Mutant(id="M0001", file="src/C.sol", line=6, operator="AOR")]
    applied = _apply_verdicts(muts, {"src/C.sol:6": "survived"})
    assert applied == 0
    assert muts[0].status == "candidate"


def test_load_verdicts_reads_interchange_file(tmp_path):
    p5 = tmp_path / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    (p5 / "mutation-verdicts.json").write_text(json.dumps({
        "verdicts": [
            {"id": "M0001", "status": "killed"},
            {"file": "src/C.sol", "line": 6, "operator": "AOR",
             "status": "survived"},
            {"file": "src/C.sol", "line": 7, "status": "killed"},  # no op → dropped
            {"id": "M0003", "status": "bogus"},  # invalid status dropped
        ]
    }))
    v = _load_verdicts(tmp_path)
    assert v["M0001"] == "killed"
    assert v["src/C.sol:6:AOR"] == "survived"
    assert "src/C.sol:7" not in v  # bare file:line is never a scoring key
    assert "M0003" not in v


def test_same_line_mutants_scored_independently(tmp_path, monkeypatch):
    """Lock-in for #1133: two mutants on the *same* file:line receive distinct
    verdicts (addressed by operator) instead of one folded status.

    `require(a >= b)` generates guard-removal + ROR + BOR all on line 3. Killing
    the ROR while the BOR survives must count *both* — the score must reflect
    1 killed / 1 survived (0.5), not collapse the line to a single verdict."""
    body = (
        "contract C {\n"
        "    function f(uint a, uint b) public pure {\n"
        "        require(a >= b);\n"
        "    }\n}\n"
    )
    repo = _repo(tmp_path, body=body)
    out = repo
    monkeypatch.setattr(mt.runner, "which", lambda name: True)
    monkeypatch.setattr(mt.runner, "run", lambda *a, **k: None)

    p5 = out / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    (p5 / "mutation-verdicts.json").write_text(json.dumps({
        "verdicts": [
            {"file": "src/C.sol", "line": 3, "operator": "ROR", "status": "killed"},
            {"file": "src/C.sol", "line": 3, "operator": "BOR", "status": "survived"},
        ]
    }))

    res = run_mutation_testing(repo, output_dir=out, skip_tools=False)
    assert res["status"] == "run"
    assert res["killed"] == 1 and res["survived"] == 1
    # The score divides by the WHOLE plan, not just the verdicted mutants: a
    # partial run that verdicted one mutant out of forty used to report 100%
    # test adequacy. An unverdicted mutant is not a kill. (#2271)
    assert res["mutationScore"] == round(1 / res["totalMutants"], 4)
    assert "PARTIAL" in res["notes"]
    # the two same-line mutants carry different statuses — not collapsed.
    by_op = {m["operator"]: m["status"] for m in res["mutants"]}
    assert by_op["ROR"] == "killed"
    assert by_op["BOR"] == "survived"


def test_run_folds_verdicts_into_score(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = repo  # output dir == repo root for the test
    # engine + forge "present"; the engine subprocess is a no-op.
    monkeypatch.setattr(mt.runner, "which", lambda name: True)
    monkeypatch.setattr(mt.runner, "run", lambda *a, **k: None)

    # Pre-seed verdicts for the first three generated mutant ids.
    p5 = out / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    (p5 / "mutation-verdicts.json").write_text(json.dumps({
        "verdicts": [
            {"id": "M0001", "status": "killed"},
            {"id": "M0002", "status": "killed"},
            {"id": "M0003", "status": "survived"},
        ]
    }))

    res = run_mutation_testing(repo, output_dir=out, skip_tools=False)
    assert res["status"] == "run"
    assert res["toolInvoked"] is True
    assert res["killed"] == 2 and res["survived"] == 1
    # 2 killed out of the full plan — not 2/3 of the verdicted subset. (#2271)
    assert res["mutationScore"] == round(2 / res["totalMutants"], 4)
    assert "PARTIAL" in res["notes"]
    assert len(res["survivors"]) == 1
    assert res["survivors"][0]["id"] == "M0003"


def test_engine_invoked_by_binary_and_subcommand(tmp_path, monkeypatch):
    """Regression for #1826: the engine is invoked by its *binary* with an
    engine-appropriate subcommand — never by its display name, and never a
    hard-coded `run`. universalmutator's binary is `mutate` (the old
    `["universalmutator", "run"]` was both a non-existent command and a wrong
    subcommand); gambit's subcommand is `mutate`, not `run`."""
    repo = _repo(tmp_path)
    captured: list = []
    monkeypatch.setattr(mt.runner, "run", lambda cmd, **k: captured.append(list(cmd)))

    # universalmutator only: binary `mutate`, no `run` subcommand.
    monkeypatch.setattr(
        mt.runner, "which", lambda name: name in ("mutate", "forge"),
    )
    res = run_mutation_testing(repo, skip_tools=False)
    assert res["engine"] == "universalmutator"  # display name preserved
    assert res["toolInvoked"] is True
    assert captured[-1][0] == "mutate"  # the binary, not the display name
    assert captured[-1] != ["universalmutator", "run"]

    # gambit only: subcommand is `mutate`, not `run`.
    captured.clear()
    monkeypatch.setattr(
        mt.runner, "which", lambda name: name in ("gambit", "forge"),
    )
    run_mutation_testing(repo, skip_tools=False)
    assert captured[-1] == ["gambit", "mutate"]


def test_skip_tools_never_invokes_engine(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    calls: list = []
    monkeypatch.setattr(mt.runner, "which", lambda name: True)
    monkeypatch.setattr(mt.runner, "run", lambda *a, **k: calls.append(a))
    res = run_mutation_testing(repo, skip_tools=True)
    assert calls == []
    assert res["toolInvoked"] is False


# ── render ───────────────────────────────────────────────────────────────


def test_render_markdown(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    res = run_mutation_testing(_repo(tmp_path), skip_tools=True)
    md = render("mutation-results.json", res)
    assert "# Mutation Testing" in md
    assert "Mutants by File" in md


# ── CLI wiring ───────────────────────────────────────────────────────────


def test_cli_mutation_test(tmp_path, monkeypatch, capsys):
    from audit_core.cli import main

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(mt.runner, "which", lambda name: False)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "mutation-test", str(repo), "--output-dir", str(out),
         "--skip-tools", "--markdown"],
    )
    main()
    artefact = out / "p5_dynamic_analysis" / "mutation-results.json"
    assert artefact.is_file()
    data = json.loads(artefact.read_text())
    assert data["totalMutants"] == 10
    assert (out / "p5_dynamic_analysis" / "mutation-results.md").is_file()


# ── validate ─────────────────────────────────────────────────────────────


def test_artefact_passes_validate(tmp_path, monkeypatch):
    from audit_core.validate import validate_audit_output

    _no_tools(monkeypatch)
    out = tmp_path / "out"
    p5 = out / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    res = run_mutation_testing(_repo(tmp_path), skip_tools=True)
    (p5 / "mutation-results.json").write_text(json.dumps(res, indent=2))

    report = validate_audit_output(out)
    bad = [
        i for i in report["issues"]
        if i["artefact"].endswith("mutation-results.json") and i["severity"] == "error"
    ]
    assert bad == []


# ── fold into test-results (#1277) ───────────────────────────────────────


def test_fold_into_test_results_sets_mutation_summary(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    res = run_mutation_testing(_repo(tmp_path), skip_tools=True)
    folded = mt.fold_into_test_results(None, res)
    summary = folded["mutationSummary"]
    assert summary is not None
    assert summary["totalMutants"] == res["totalMutants"] == 10
    assert summary["status"] == res["status"]
    assert "topSurvivors" in summary


def test_fold_into_test_results_absent_is_noop():
    # Absent/empty mutation results must not inject a summary or crash.
    assert mt.fold_into_test_results(None, {}) == {
        "testRuns": [], "violations": [], "provenProperties": [],
        "notes": "", "mutationSummary": None, "gasDosSummary": None,
        "forkSummary": None, "degraded": False,
        # A lane's "decided nothing" verdict now has a schema owner, so a
        # rebuild cannot silently delete another producer's. (#3597)
        "undecidedLanes": [],
    }
    existing = {"testRuns": [{"tool": "x"}], "mutationSummary": None}
    assert mt.fold_into_test_results(existing, {}) == existing


def test_cli_mutation_test_folds_into_test_results(tmp_path, monkeypatch):
    from audit_core.cli import main

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(mt.runner, "which", lambda name: False)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "mutation-test", str(repo), "--output-dir", str(out),
         "--skip-tools"],
    )
    main()
    tr = json.loads(
        (out / "p5_dynamic_analysis" / "test-results.json").read_text())
    assert tr["mutationSummary"]["totalMutants"] == 10


# ── Phase 5 review: mutation-planner regressions ─────────────────────────


class TestPlannerPhantoms:
    def test_block_comment_body_is_not_mutated(self, tmp_path):
        # `_strip_noncode` is single-line and `_SKIP_LINE_RE` only skips lines
        # that *start* with a comment marker, so the body of a multi-line
        # `/* … */` was mutated as code — including guard-removal on a
        # `require(` that does not exist in the compiled contract. Under the
        # per-file cap those phantoms evicted real mutants. (#2319)
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "C.sol").write_text(
            "contract C {\n"
            "    /*\n"
            "    if (a >= b) { total = total + fee; }\n"
            '    require(x > 0, "bad");\n'
            "    */\n"
            "    function f(uint256 a, uint256 b) external pure returns (uint256) {\n"
            "        return a + b;\n"
            "    }\n"
            "}\n")
        res = run_mutation_testing(repo, skip_tools=True)
        lines = {m["line"] for m in res["mutants"]}
        assert lines == {7}       # only the real `a + b`
        assert "guard-removal" not in {m["operator"] for m in res["mutants"]}

    def test_mapping_arrow_is_not_a_relational_operator(self):
        # `mapping(address => uint256) public balances;` has no comparison, but
        # the bare `code.find(">")` matched the `=>` arrow and emitted ROR + BOR
        # phantoms on every mapping declaration. (#2342)
        assert mt._mutants_for_line(
            "a.sol", 1, "mapping(address => uint256) public balances;") == []
        assert mt._mutants_for_line(
            "a.sol", 1,
            "mapping(address => mapping(address => uint256)) public allow;") == []
        # a real comparison on the same line is still mutated
        ops = [m.operator for m in mt._mutants_for_line(
            "a.sol", 1, "if (balances[a] > 0) { x = 1; }")]
        assert "ROR" in ops

    def test_block_comment_blanking_preserves_line_numbers(self):
        src = "a\n/*\nb\n*/\nc\n"
        blanked = mt._blank_block_comments(src)
        assert blanked.count("\n") == src.count("\n")
        assert blanked.splitlines()[4] == "c"


class TestNumericLiteralsAreMutable3697:
    """Regression for #3697: no operator could mutate a NUMERIC literal.

    `literal-flip` only ever flipped `true`/`false`, so a wrong constant —
    `uint256 private constant _percentBurnMultiplier = 1;`, the headline finding
    of a real engagement — generated no candidate mutant at all and was
    structurally unscoreable by mutation testing. Raising the plan budget could
    not help: it was an operator-vocabulary gap, not a sampling artefact.
    """

    def test_a_numeric_constant_declaration_yields_a_mutant(self):
        muts = mt._mutants_for_line(
            "lockquidity.sol", 1400,
            "    uint256 private constant _percentBurnMultiplier = 1;")
        lvr = [m for m in muts if m.operator == "LVR"]
        assert len(lvr) == 1
        assert lvr[0].original == "1" and lvr[0].mutated == "0"

    def test_a_zero_literal_is_mutated_to_one(self):
        lvr = [m for m in mt._mutants_for_line("a.sol", 1, "uint x = 0;")
               if m.operator == "LVR"]
        assert len(lvr) == 1
        assert lvr[0].original == "0" and lvr[0].mutated == "1"

    def test_type_widths_and_hex_are_not_literals(self):
        # `uint256`, `bytes32`, `int128` and the `1F` of `0x1F` are identifier
        # text, not numeric literals: mutating them yields a compile error that
        # would score as a killed mutant.
        for line in (
            "    uint256 public total;",
            "    bytes32 private slot;",
            "    int128 delta;",
            "    address a = 0x1F;",
        ):
            assert [m for m in mt._mutants_for_line("a.sol", 1, line)
                    if m.operator == "LVR"] == [], line

    def test_underscored_and_exponent_literals_match_whole(self):
        for src, tok in (("uint x = 1_000_000;", "1_000_000"),
                         ("uint y = 1e18;", "1e18")):
            lvr = [m for m in mt._mutants_for_line("a.sol", 1, src)
                   if m.operator == "LVR"]
            assert len(lvr) == 1 and lvr[0].original == tok, src

    def test_an_ambiguous_literal_is_skipped_not_mispatched(self):
        # `applied_mutant` patches the FIRST occurrence of `original` in the raw
        # line, so a literal whose digits repeat earlier in the line (inside the
        # type, or inside a string the operator scan blanked) cannot be applied
        # faithfully and must not be planned.
        assert [m for m in mt._mutants_for_line("a.sol", 1, "uint256 x = 256;")
                if m.operator == "LVR"] == []
        assert [m for m in mt._mutants_for_line(
            "a.sol", 1, 'string memory s = "7"; uint y = 7;')
            if m.operator == "LVR"] == []

    def test_a_planned_mutant_patches_the_literal_it_named(self, tmp_path):
        src = tmp_path / "C.sol"
        src.write_text("contract C {\n"
                       "    uint256 private constant M = 1;\n"
                       "}\n")
        mut = next(m for m in mt._mutants_for_line(
            "C.sol", 2, "    uint256 private constant M = 1;")
            if m.operator == "LVR")
        with mt.applied_mutant(tmp_path, mut) as applied:
            assert applied
            assert "constant M = 0;" in src.read_text()
        assert "constant M = 1;" in src.read_text()   # restored


class TestEngineInvocationIsHonest2320:
    def test_failed_engine_run_is_surfaced(self, tmp_path, monkeypatch):
        # The campaign command carries no target, config or output path, so the
        # engine fails immediately — and the outcome was swallowed by a bare
        # `except: pass` while `toolInvoked: true` implied a meaningful attempt.
        # (#2320)
        class _Proc:
            returncode = 2
            stdout = ""
            stderr = "error: no target specified"

        repo = _repo(tmp_path)
        monkeypatch.setattr(mt.runner, "which", lambda name: True)
        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Proc())
        res = run_mutation_testing(repo, output_dir=tmp_path / "out")
        assert res["toolInvoked"] is True
        assert res["status"] == "planned"
        assert "exited 2" in res["notes"]
        assert "no target specified" in res["notes"]
        assert "does not pass the engine a target" in res["notes"]


class TestFoundryCampaign:
    """The pass must MEASURE adequacy, not only plan it. (#3348)

    `mutation_testing` invoked the engine with no target and no output path,
    then asked the auditor to hand-author `mutation-verdicts.json`. So it
    reported "N mutants enumerated, 0 executed" on every target it ever ran
    against, and test-suite adequacy was never measured.
    """

    def _mut(self, **kw):
        from audit_core.models import Mutant
        base = {"id": "M0001", "file": "src/V.sol", "line": 1,
                "operator": "AOR", "original": "+", "mutated": "-",
                "snippet": "a + b"}
        base.update(kw)
        return Mutant(**base)

    def test_a_baseline_that_failed_unreadably_blocks_the_campaign(
            self, tmp_path, monkeypatch):
        """A non-zero exit with no readable failing test is a BUILD failure, not
        a red suite: every mutant fails the same way and would be scored killed
        for the compiler's work. A red suite whose failures ARE readable is
        scored on the delta instead — see TestRedButDiffableBaseline3769."""
        from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt

        class _Red:
            returncode = 1
            stdout = stderr = ""

        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Red())
        verdicts, note, _ = mt._run_foundry_campaign(tmp_path, [self._mut()], 10)
        assert verdicts == {}
        assert "not usable" in note
        assert "NOT ONE failing test name" in note

    def test_generated_harnesses_are_excluded_from_the_baseline(self, tmp_path):
        """p5 regression properties and p6 PoCs are SUPPOSED to fail, so leaving
        them in makes the suite permanently red and the campaign never runs."""
        from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
            _forge_test_cmd,
        )
        (tmp_path / "test").mkdir()
        (tmp_path / "test" / "Vault.t.sol").write_text("contract VaultTest {}\n")
        (tmp_path / "test" / "audit-core").mkdir()
        (tmp_path / "test" / "audit-core" / "P5.t.sol").write_text("contract P {}\n")
        cmd = _forge_test_cmd(tmp_path)
        assert "--no-match-path" in cmd
        assert any("audit-core" in part for part in cmd)

    def test_exclusion_is_dropped_when_it_would_leave_no_tests_at_all(
            self, tmp_path):
        """A target whose ONLY suite is audit-core's generated one must still be
        scorable. Excluding `*/audit-core/*` unconditionally left forge matching
        zero files, so the baseline read "0 tests executed" and the campaign
        refused: 828 mutants planned, none run. The generated harnesses are a
        known-red baseline, which #3769's per-mutant failure-set subtraction
        already handles. (#3778)"""
        from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
            _forge_test_cmd,
            target_has_own_foundry_tests,
        )
        generated = tmp_path / "test" / "audit-core"
        generated.mkdir(parents=True)
        (generated / "Invariants.t.sol").write_text("contract I {}\n")
        assert target_has_own_foundry_tests(tmp_path) is False
        cmd = _forge_test_cmd(tmp_path)
        assert "--no-match-path" not in cmd, (
            "excluding the generated dir here selects nothing at all"
        )
        assert cmd == ["forge", "test"]

    def test_generated_only_target_reaches_a_real_score(self, tmp_path, monkeypatch):
        """End to end for #3778: the campaign must run — and produce real
        killed/survived tallies — on a target whose whole suite lives under
        test/audit-core/, instead of degrading to notRun with a 0 baseline."""
        from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt

        generated = tmp_path / "test" / "audit-core"
        generated.mkdir(parents=True)
        (generated / "Invariants.t.sol").write_text("contract I {}\n")
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V { uint256 x = a + b; }\n")
        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsrc = "src"\ntest = "test"\n')

        # A red-but-diffable baseline: one property already fails unmutated.
        baseline_out = (
            "Ran 91 tests for test/audit-core/Invariants.t.sol:I\n"
            "[FAIL: bridge inventory] invariant_P1_bridge()\n"
        )
        mutant_out = baseline_out + "[FAIL: new] test_deposit()\n"
        seen: list[list[str]] = []

        class _Proc:
            def __init__(self, out):
                self.returncode, self.stdout, self.stderr = 1, out, ""

        def _run(cmd, **kw):
            seen.append(list(cmd))
            return _Proc(baseline_out if len(seen) == 1 else mutant_out)

        monkeypatch.setattr(mt.runner, "run", _run)
        verdicts, note, baseline_tests = mt._run_foundry_campaign(
            tmp_path,
            [self._mut(file="src/V.sol", line=1)],
            10,
        )
        assert all("--no-match-path" not in cmd for cmd in seen), (
            "the generated dir is this target's whole suite"
        )
        assert baseline_tests == 91, "the baseline must not be zeroed"
        assert verdicts == {"M0001": "killed"}
        assert "not usable" not in note
        assert "NO Foundry test of the target's own" in note, (
            "the score is real but it is not the project's, and must say so "
            "-- scoped to what was actually looked for, since a Hardhat suite "
            "is invisible to `forge test` rather than absent (#3882)"
        )

    def test_mutants_outside_the_foundry_build_are_not_scored_as_survivors(
            self, tmp_path, monkeypatch):
        """A mutation in a tree `forge build` never compiles cannot reach a test,
        so scoring it `survived` reports a 0% kill rate for mutations the
        compiler never saw. A target staged as pristine explorer sources plus a
        buildable harness puts the WHOLE plan there. (#3778)"""
        from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt

        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsrc = "harness"\ntest = "test"\n')
        (tmp_path / "harness").mkdir()
        pristine = tmp_path / "contracts"
        pristine.mkdir()
        (pristine / "V.sol").write_text("contract V { uint256 x = a + b; }\n")
        (tmp_path / "test" / "audit-core").mkdir(parents=True)
        (tmp_path / "test" / "audit-core" / "I.t.sol").write_text("contract I {}\n")

        class _Green:
            returncode, stdout, stderr = 0, "Ran 12 tests for test/I.t.sol:I\n", ""

        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Green())
        verdicts, note, baseline_tests = mt._run_foundry_campaign(
            tmp_path, [self._mut(file="contracts/V.sol", line=1)], 10)
        assert verdicts == {}, "an uncompiled mutant has no verdict to give"
        assert baseline_tests == 12
        assert "does not compile" in note
        assert "SURVIVED" in note

    def test_refusal_names_a_scope_value_that_would_work(
            self, tmp_path, monkeypatch):
        """The refusal tells the operator to scope the plan, so it must name the
        mechanism in a runnable form. It said "Scope the plan to the tree the
        Foundry profile actually builds" and stopped there, and the flag that
        reads like the way to do that (`--scope <dir>`) takes a scope.json
        artefact instead. (#3779)"""
        from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt

        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsrc = "harness"\ntest = "test"\nlibs = ["lib"]\n')
        (tmp_path / "harness" / "veno").mkdir(parents=True)
        (tmp_path / "harness" / "veno" / "S.sol").write_text("contract S {}\n")
        (tmp_path / "lib").mkdir()
        pristine = tmp_path / "contracts"
        pristine.mkdir()
        (pristine / "V.sol").write_text("contract V { uint256 x = a + b; }\n")
        (tmp_path / "test" / "audit-core").mkdir(parents=True)
        (tmp_path / "test" / "audit-core" / "I.t.sol").write_text("contract I {}\n")

        class _Green:
            returncode, stdout, stderr = 0, "Ran 12 tests for test/I.t.sol:I\n", ""

        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Green())
        _verdicts, note, _baseline = mt._run_foundry_campaign(
            tmp_path, [self._mut(file="contracts/V.sol", line=1)], 10)
        # the refusal itself is unchanged
        assert "does not compile" in note and "SURVIVED" in note
        assert '`inScope` is ["harness/veno"]' in note, (
            "the bare root 'harness' is not a path needle and silently keeps "
            "every contracts/ file, so the suggestion goes one level deeper"
        )
        assert "not a source path" in note, (
            "--scope <dir> is a silent no-op; the message must say so"
        )
        assert "lib" not in note.split("`inScope` is")[1], (
            "libs are dependency roots, never a mutation plan's scope"
        )

        # The suggestion is only worth printing if it RESTRICTS. Pinned against
        # the selector itself, so a change to what counts as a path needle
        # breaks this rather than quietly making the advice a no-op again.
        from audit_core.sol_scope import select_sol_sources
        suggested = json.loads(note.split("`inScope` is ", 1)[1].split(" and pass")[0])
        kept = [
            f.as_posix() if hasattr(f, "as_posix") else str(f)
            for f in select_sol_sources(tmp_path, {"inScope": suggested}).files
        ]
        assert kept and all(not k.startswith("contracts/") for k in kept), (
            f"the suggested scope must drop the unbuilt tree, kept {kept}"
        )

    def test_source_is_restored_even_when_the_run_raises(self, tmp_path):
        """A mutated contract left behind would corrupt every later phase."""
        from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt
        src = tmp_path / "src"
        src.mkdir()
        original = "contract V { uint256 x = a + b; }\n"
        (src / "V.sol").write_text(original)

        calls = {"n": 0}

        class _Green:
            returncode = 0
            stdout = stderr = ""

        def _run(cmd, **kw):
            calls["n"] += 1
            if calls["n"] == 1:      # the baseline green check
                return _Green()
            raise RuntimeError("engine exploded")

        mt_run = mt.runner.run
        mt.runner.run = _run
        try:
            with pytest.raises(RuntimeError):
                mt._run_foundry_campaign(
                    tmp_path, [self._mut(file="src/V.sol", line=1)], 10)
        finally:
            mt.runner.run = mt_run
        assert (src / "V.sol").read_text() == original, (
            "the source must be restored even when the campaign raises"
        )

    def test_sampling_is_stated_not_silent(self, tmp_path, monkeypatch):
        """A capped campaign is an estimate over a sample, and must say so."""
        from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V { uint256 x = a + b; }\n")

        class _Green:
            returncode = 0
            stdout = stderr = ""

        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Green())
        muts = [self._mut(id=f"M{i:04d}", file="src/V.sol", line=1)
                for i in range(10)]
        _, note, _ = mt._run_foundry_campaign(tmp_path, muts, 3)
        assert "SAMPLED" in note
        assert "max_mutants=0" in note

    def test_campaign_is_off_by_default_in_the_library(self, tmp_path):
        """It edits the target's working tree, so the library default is off;
        the CLI and MCP entry points turn it on."""
        import inspect

        from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
            run_mutation_testing,
        )
        sig = inspect.signature(run_mutation_testing)
        assert sig.parameters["run_campaign"].default is False


# ── #3424: tool scratch is not the target ───────────────────────────────────


class TestToolScratchIsNotMutated:
    """`certora_prep` runs earlier in the same phase and leaves full copies.

    213 of 264 planned mutants (81%) landed in `.certora_internal/…/
    .certora_sources/.post_autofinders.0/contracts/*.sol`, and all 60 executed
    mutants were in that scratch — nothing compiles those files, so no mutant in
    them can ever be killed. The run reported `mutationScore: 0.0`, the single
    most alarming thing a mutation report can say, as an artefact. (#3424)
    """

    def _select(self, repo, scope=None):
        from audit_core.sol_scope import select_sol_sources

        return select_sol_sources(repo, scope)

    def test_certora_scratch_is_excluded(self, tmp_path):
        real = tmp_path / "contracts" / "Auction.sol"
        real.parent.mkdir(parents=True)
        real.write_text("contract Auction {}")
        scratch = (tmp_path / ".certora_internal" / "26_08_06_run"
                   / ".certora_sources" / ".post_autofinders.0" / "contracts")
        scratch.mkdir(parents=True)
        (scratch / "Auction.sol").write_text("contract Auction {}")

        sel = self._select(tmp_path)
        assert sel.files == ["contracts/Auction.sol"]
        assert any(".certora_internal" in p for p in sel.excluded)

    def test_any_dot_directory_is_scratch(self, tmp_path):
        # Stated as a rule, so the next tool that writes a `.something/` copy of
        # the target cannot reintroduce this.
        for name in (".certora_internal", ".hardhat", ".deps", ".forge-cache"):
            d = tmp_path / name / "contracts"
            d.mkdir(parents=True)
            (d / "C.sol").write_text("contract C {}")
        real = tmp_path / "contracts"
        real.mkdir()
        (real / "C.sol").write_text("contract C {}")
        assert self._select(tmp_path).files == ["contracts/C.sol"]

    def test_an_inscope_entry_cannot_resurrect_the_scratch(self, tmp_path):
        # The scratch copy matches an inScope entry by substring; the generated
        # tree is excluded unconditionally, before the override.
        scratch = tmp_path / ".certora_internal" / "contracts"
        scratch.mkdir(parents=True)
        (scratch / "Basket.sol").write_text("contract Basket {}")
        real = tmp_path / "contracts"
        real.mkdir()
        (real / "Basket.sol").write_text("contract Basket {}")

        sel = self._select(tmp_path, {"inScope": ["contracts/Basket.sol"]})
        assert sel.files == ["contracts/Basket.sol"]

    def test_the_scribble_instrumented_copy_stays_excluded(self, tmp_path):
        d = tmp_path / "scribble" / "contracts"
        d.mkdir(parents=True)
        (d / "Basket.sol").write_text("contract Basket {}")
        assert self._select(tmp_path).files == []


# ── #3660: the per-file cap was the only budget ────────────────────────────


def test_truncation_is_visible_in_the_headline_counts(tmp_path, monkeypatch):
    """`totalMutants` is the POST-truncation number, and the pre-truncation
    figure survived only inside `truncatedFiles`, which nothing surfaces. A
    consumer read a 40-mutant plan with no indication that 78% of the
    candidates had been discarded by a default. (#3660)"""
    _no_tools(monkeypatch)
    lines = "\n".join(f"        uint x{i} = a + b;" for i in range(6))
    body = ("contract C {\n"
            "    function f(uint a, uint b) public pure {\n"
            f"{lines}\n"
            "    }\n}\n")
    repo = _repo(tmp_path, body=body)
    res = run_mutation_testing(repo, skip_tools=True, max_per_file=3)
    assert res["totalMutants"] == 3
    assert res["candidateMutants"] == 6
    assert "dropped by the per-file cap" in res["notes"]


def test_a_single_file_target_gets_the_whole_budget(tmp_path, monkeypatch):
    """The per-file cap WAS the total plan on a one-file target, so the budget
    scaled with file count and the smallest target got the smallest sample.
    With no explicit cap the budget now decides. (#3660)"""
    _no_tools(monkeypatch)
    lines = "\n".join(f"        uint x{i} = a + b;" for i in range(60))
    body = ("contract C {\n"
            "    function f(uint a, uint b) public pure {\n"
            f"{lines}\n"
            "    }\n}\n")
    repo = _repo(tmp_path, body=body)
    res = run_mutation_testing(repo, skip_tools=True)
    assert res["totalMutants"] == 60, "the 40-per-file default must not bind"
    assert res["truncatedFiles"] == []


def test_an_explicit_cap_still_wins(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    lines = "\n".join(f"        uint x{i} = a + b;" for i in range(60))
    body = ("contract C {\n"
            "    function f(uint a, uint b) public pure {\n"
            f"{lines}\n"
            "    }\n}\n")
    repo = _repo(tmp_path, body=body)
    res = run_mutation_testing(repo, skip_tools=True, max_per_file=5)
    assert res["totalMutants"] == 5


# ── #3769: a red baseline is scored on the DELTA, not refused ──────────────


_RED_BASELINE = (
    "Ran 2 tests for test/V.t.sol:VTest\n"
    "[FAIL: a confirmed protocol divergence] test_known_red() (gas: 11)\n"
    "[PASS] test_sensitive() (gas: 12)\n"
    "\n"
    "Failing tests:\n"
    "Encountered 1 failing test in test/V.t.sol:VTest\n"
    "[FAIL: a confirmed protocol divergence] test_known_red() (gas: 11)\n"
    "\n"
    "Encountered a total of 1 failing test, 1 test succeeded\n"
)

#: The same suite under a mutant the tests DO catch: the known-red test still
#: fails, and `test_sensitive` joins it.
_RED_PLUS_NEW = _RED_BASELINE.replace(
    "[PASS] test_sensitive() (gas: 12)",
    "[FAIL: balance changed under the mutant: 1 != 2] test_sensitive() (gas: 12)",
)

_GREEN_BASELINE = (
    "Ran 2 tests for test/V.t.sol:VTest\n"
    "[PASS] test_known_red() (gas: 11)\n"
    "[PASS] test_sensitive() (gas: 12)\n"
)


class _Proc:
    def __init__(self, returncode: int, stdout: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = ""


#: What `forge config --json` answers in a test. `run_mutation_testing` reads
#: the campaign's intensity from it (#3880), so a mock that returns the next
#: queued `forge test` output for ANY command hands the baseline's output to the
#: config read and then runs out. Dispatch on the command instead.
_FORGE_CONFIG_JSON = (
    '{"fuzz": {"runs": 256}, "invariant": {"runs": 256, "depth": 500}}'
)


def _queued_runner(outputs):
    """A `runner.run` stand-in: `forge config` is answered, the rest is queued."""
    def _run(cmd, *a, **k):
        if list(cmd)[:2] == ["forge", "config"]:
            return _Proc(0, _FORGE_CONFIG_JSON)
        return outputs.pop(0)
    return _run


class TestRedButDiffableBaseline3769:
    """A suite with known-red tests still distinguishes a mutant. (#3769)

    The campaign gated on the baseline `forge test` exiting 0, so an ERC-4337
    EntryPoint whose own 21-file audit suite records 43 confirmed protocol
    divergences — over 183 executed tests — could never be scored: every run
    reported `status: planned`, `mutationScore: null`, 207 mutants planned and
    0 executed. The verdict is now the difference between the mutant's set of
    FAILING test names and the baseline's.
    """

    def _mut(self, **kw):
        from audit_core.models import Mutant
        base = {"id": "M0001", "file": "src/V.sol", "line": 1,
                "operator": "AOR", "original": "+", "mutated": "-",
                "snippet": "a + b"}
        base.update(kw)
        return Mutant(**base)

    def _repo_with_two_lines(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text(
            "uint256 x = a + b;\n"
            "uint256 y = c + d;\n"
        )
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        return [self._mut(id="M0001", line=1),
                self._mut(id="M0002", line=2, original="+", mutated="-")]

    def test_failing_names_are_suite_qualified_and_deduped(self):
        """Forge prints every failure twice (per-suite, then in the closing
        roll-up), and two suites may hold a test of the same name — an
        unqualified set would let one suite's baseline failure mask a NEW
        failure in the other."""
        names = mt.failing_test_names(_RED_BASELINE)
        assert names == {"test/V.t.sol:VTest::test_known_red()"}

    def test_a_fuzz_counterexample_does_not_hide_the_test_name(self):
        """The FAIL reason embeds its own brackets, so a non-greedy match to the
        first `]` drops the test from the set — and a dropped baseline failure
        reads as a NEW failure under every mutant, i.e. a 100% kill rate."""
        out = (
            "Ran 1 test for test/V.t.sol:VTest\n"
            "[FAIL: assertion failed; counterexample: calldata=0xab, "
            "args=[1234, 5678]] testFuzz_x(uint256,uint256) "
            "(runs: 1, \u03bc: 0, ~: 0)\n"
        )
        assert mt.failing_test_names(out) == {
            "test/V.t.sol:VTest::testFuzz_x(uint256,uint256)"}

    def test_an_invariant_failure_names_its_test_lines_later(self):
        """Forge reports an invariant failure across several lines, with the
        test named after the shrunk call sequence. A same-line-only parser drops
        every one of them, and a mutant killed ONLY by an invariant is then
        scored as a survivor. Both of the ERC-4337 target's invariant failures
        were lost this way (41 names parsed against forge's own count of 43)."""
        out = (
            "Ran 3 tests for test/I.t.sol:InvTest\n"
            "[FAIL: the deposit row stays empty: 1784 != 0]\n"
            "\t[Sequence] (original: 11, shrunk: 1)\n"
            "\t\tsender=0x4337 addr=[test/H.sol:Handler]0x2e23 "
            "calldata=depositTo(uint256) args=[1784]\n"
            " invariant_depositRowIsEmpty() (runs: 3, calls: 192, reverts: 0)\n"
        )
        assert mt.failing_test_names(out) == {
            "test/I.t.sol:InvTest::invariant_depositRowIsEmpty()"}

    def test_a_red_baseline_is_scored_on_the_delta(self, tmp_path, monkeypatch):
        muts = self._repo_with_two_lines(tmp_path)
        outputs = [_Proc(1, _RED_BASELINE),     # baseline: 1 known failure
                   _Proc(1, _RED_PLUS_NEW),     # M0001: a NEW test fails
                   _Proc(1, _RED_BASELINE)]     # M0002: same failures as before
        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: outputs.pop(0))

        verdicts, note, tests = mt._run_foundry_campaign(tmp_path, muts, 10)
        assert verdicts == {"M0001": "killed", "M0002": "survived"}, (
            "a mutant is killed by the failure it ADDS, and the pre-existing "
            "failure must not kill everything"
        )
        assert tests == 2
        assert "baseline suite is RED" in note
        assert "1 test(s) already fail" in note

    def test_the_score_reaches_the_artefact(self, tmp_path, monkeypatch):
        """The reported symptom was `mutationScore: null` on every run."""
        self._repo_with_two_lines(tmp_path)
        outputs = [_Proc(1, _RED_BASELINE), _Proc(1, _RED_PLUS_NEW),
                   _Proc(1, _RED_BASELINE)]
        monkeypatch.setattr(mt.runner, "run", _queued_runner(outputs))
        monkeypatch.setattr(mt.runner, "which", lambda n: "/usr/bin/forge")
        # No engine on PATH: an installed vertigo would run first and eat the
        # queued baseline output.
        monkeypatch.setattr(mt, "_detect_engine",
                            lambda: ("vertigo-rs", "vertigo", False))

        res = run_mutation_testing(tmp_path, output_dir=tmp_path / "out",
                                   run_campaign=True, max_mutants=2)
        assert res["status"] == "run"
        assert res["mutationScore"] == 0.5
        assert (res["killed"], res["survived"]) == (1, 1)
        assert res["baselineTestsExecuted"] == 2

    def test_a_green_baseline_is_the_same_rule(self, tmp_path, monkeypatch):
        """With an empty baseline failure set, any failure is a new failure —
        the pre-#3769 behaviour, reached by the new rule."""
        muts = self._repo_with_two_lines(tmp_path)
        outputs = [_Proc(0, _GREEN_BASELINE),
                   _Proc(1, _RED_PLUS_NEW.replace(
                       "[FAIL: a confirmed protocol divergence] "
                       "test_known_red() (gas: 11)",
                       "[PASS] test_known_red() (gas: 11)")),
                   _Proc(0, _GREEN_BASELINE)]
        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: outputs.pop(0))

        verdicts, note, _ = mt._run_foundry_campaign(tmp_path, muts, 10)
        assert verdicts == {"M0001": "killed", "M0002": "survived"}
        assert "baseline suite is RED" not in note

    def test_a_mutant_that_does_not_build_is_still_killed(
            self, tmp_path, monkeypatch):
        """Non-zero exit with no readable failure under a red baseline is the
        compiler rejecting the mutation, which has always scored as a kill."""
        muts = self._repo_with_two_lines(tmp_path)
        outputs = [_Proc(1, _RED_BASELINE),
                   _Proc(1, "Error: compiler error: type mismatch"),
                   _Proc(1, _RED_BASELINE)]
        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: outputs.pop(0))

        verdicts, _, _ = mt._run_foundry_campaign(tmp_path, muts, 10)
        assert verdicts == {"M0001": "killed", "M0002": "survived"}

    def test_each_mutant_starts_from_the_baseline_counterexamples(
            self, tmp_path, monkeypatch):
        """Forge REPLAYS a persisted invariant counterexample on the next run,
        so a failure one mutant exposes would be replayed against every later
        mutant and cascade into kills nothing earned. Each run gets its own copy
        of the baseline's persisted failures, under scratch the campaign deletes
        when it ends."""
        muts = self._repo_with_two_lines(tmp_path)
        seen: list[dict] = []
        outputs = [_Proc(1, _RED_BASELINE), _Proc(1, _RED_PLUS_NEW),
                   _Proc(1, _RED_BASELINE)]

        def _run(cmd, **kw):
            env = kw.get("env") or {}
            seen.append(env)
            persist = Path(env["FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR"])
            persist.mkdir(parents=True, exist_ok=True)
            (persist / "counterexample").write_text("seq")
            return outputs.pop(0)

        monkeypatch.setattr(mt.runner, "run", _run)
        mt._run_foundry_campaign(tmp_path, muts, 10)

        assert len(seen) == 3
        assert all(e.get("FOUNDRY_FUZZ_SEED") for e in seen), (
            "a per-run random fuzz seed is noise in a comparison, and a fuzz "
            "test that flips on it reads as a kill the mutation did not earn"
        )
        persists = [e["FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR"] for e in seen]
        assert persists[1] == persists[2] != persists[0]
        assert not (tmp_path / mt._CAMPAIGN_CACHE_DIRNAME).exists(), (
            "the campaign's scratch must not be left in the target"
        )
        assert not (tmp_path / "cache" / "invariant").exists(), (
            "the target's own persisted counterexamples are the auditor's "
            "reproduction data, not the campaign's to write or delete"
        )

    def test_a_disappearing_baseline_failure_is_a_survivor_and_is_counted(
            self, tmp_path, monkeypatch):
        """The suite saw a difference, but not a new detection. Scoring it as a
        kill would credit adequacy to a baseline that moved under us (a fuzz
        seed, a timestamp), so it survives and the count is reported."""
        muts = self._repo_with_two_lines(tmp_path)
        outputs = [_Proc(1, _RED_BASELINE),
                   _Proc(0, _GREEN_BASELINE),
                   _Proc(1, _RED_BASELINE)]
        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: outputs.pop(0))

        verdicts, note, _ = mt._run_foundry_campaign(tmp_path, muts, 10)
        assert verdicts == {"M0001": "survived", "M0002": "survived"}
        assert "1 mutant(s) a baseline failure stopped failing" in note


class TestBaselineCeilingAndIntensity3880:
    """A fixed 180s ceiling silently changed what was measured. (#3880)

    Two halves of one defect, both observed on a 198-test Phase-5 baseline:

    * the ceiling was ALSO the hang detector, so a suite that is merely large
      timed out and the whole pass reported `status: planned` /
      `mutationScore: null` for a healthy suite;
    * the workaround an operator reaches for — drive the campaign at a reduced
      intensity through the environment — scores a different suite than the
      project ships, and NOTHING in the artefact said so. Reproduced on a
      scratch Foundry target: the same tree and the same 8-mutant plan scored
      62.5% at the configured 64 fuzz runs and 37.5% under
      `FOUNDRY_FUZZ_RUNS=1`, and the two artefacts differed only in the results.
    """

    def _mut(self, **kw):
        from audit_core.models import Mutant
        base = {"id": "M0001", "file": "src/V.sol", "line": 1,
                "operator": "AOR", "original": "+", "mutated": "-",
                "snippet": "uint256 x = a + b;"}
        base.update(kw)
        return Mutant(**base)

    def _repo(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("uint256 x = a + b;\n")
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        return [self._mut()]

    # ── the ceiling ──────────────────────────────────────────────────────

    def test_the_baseline_is_not_capped_at_the_hang_detector(self):
        """The baseline runs UNMUTATED, so no mutation can hang it: capping it
        at the per-mutant hang threshold turned "this suite is large" into "the
        baseline is not usable"."""
        assert mt.run_timeout() > mt._FORGE_TEST_TIMEOUT
        assert mt.run_timeout() >= 1800, (
            "a 198-test suite at the project's configured invariant intensity "
            "needs more than the 180s that refused to score it"
        )

    def test_a_mutant_ceiling_is_derived_from_the_measured_baseline(self):
        """"Hung" is a claim about THIS tree: a mutant is hung relative to how
        long the same tests take unmutated, not relative to a constant."""
        assert mt.run_timeout(400.0) == 1200            # 3x the baseline
        assert mt.run_timeout(0.5) == mt._FORGE_TEST_TIMEOUT   # never below the floor
        assert mt.run_timeout(10_000.0) == 1800, (
            "one run may not consume more than its share of the campaign's "
            "own wall-clock budget"
        )

    def test_the_operator_can_override_the_ceiling(self, monkeypatch):
        monkeypatch.setenv(mt.TEST_TIMEOUT_VAR, "900")
        assert mt.run_timeout() == 900 and mt.run_timeout(1.0) == 900
        # Never "no ceiling": 0 and junk mean "derive it".
        monkeypatch.setenv(mt.TEST_TIMEOUT_VAR, "0")
        assert mt.run_timeout(400.0) == 1200
        monkeypatch.setenv(mt.TEST_TIMEOUT_VAR, "soon")
        assert mt.run_timeout(400.0) == 1200

    def test_the_baseline_run_is_given_the_derived_ceiling(
            self, tmp_path, monkeypatch):
        muts = self._repo(tmp_path)
        seen: list[int] = []

        def _run(cmd, **kw):
            seen.append(kw.get("timeout"))
            return _Proc(0, _GREEN_BASELINE)

        monkeypatch.setattr(mt.runner, "run", _run)
        mt._run_foundry_campaign(tmp_path, muts, 10)
        assert seen and seen[0] == mt.run_timeout(), (
            "the baseline was still being run under the hang detector's cap"
        )

    def test_a_timed_out_baseline_names_the_ceiling_not_the_intensity(
            self, tmp_path, monkeypatch):
        """The operator's own workaround is the second half of the defect, so
        the refusal must not send them towards it."""
        muts = self._repo(tmp_path)
        proc = _Proc(124, "")
        proc.skipped_reason = "timed out after 1800s"
        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: proc)

        _verdicts, note, _tests = mt._run_foundry_campaign(tmp_path, muts, 10)
        assert "runs UNMUTATED" in note
        assert mt.TEST_TIMEOUT_VAR in note
        assert "rather than reducing the fuzz" in note

    # ── the intensity ────────────────────────────────────────────────────

    def test_the_intensity_the_campaign_ran_at_reaches_the_artefact(
            self, tmp_path, monkeypatch):
        """Without it a score cannot be compared with the next run's."""
        self._repo(tmp_path)
        outputs = [_Proc(0, _GREEN_BASELINE), _Proc(0, _GREEN_BASELINE)]
        monkeypatch.setattr(mt.runner, "run", _queued_runner(outputs))
        monkeypatch.setattr(mt.runner, "which", lambda n: "/usr/bin/forge")
        monkeypatch.setattr(mt, "_detect_engine",
                            lambda: ("vertigo-rs", "vertigo", False))

        res = run_mutation_testing(tmp_path, output_dir=tmp_path / "out",
                                   run_campaign=True, max_mutants=1)
        intensity = res["campaignIntensity"]
        assert intensity["fuzzRuns"] == 256
        assert (intensity["invariantRuns"], intensity["invariantDepth"]) == (256, 500)
        assert intensity["source"] == "forge config --json"
        assert "measured at fuzz 256 run(s), invariant 256x500" in res["notes"]

    def test_an_environment_imposed_intensity_is_flagged_as_not_the_projects(
            self, tmp_path, monkeypatch):
        """The load-bearing half. A campaign driven at 16x25 to fit a ceiling
        makes every survivor a lower bound and every kill one earned against a
        weaker suite than the project ships."""
        self._repo(tmp_path)
        outputs = [_Proc(0, _GREEN_BASELINE), _Proc(0, _GREEN_BASELINE)]
        monkeypatch.setattr(mt.runner, "run", _queued_runner(outputs))
        monkeypatch.setattr(mt.runner, "which", lambda n: "/usr/bin/forge")
        monkeypatch.setattr(mt, "_detect_engine",
                            lambda: ("vertigo-rs", "vertigo", False))
        # Exactly how an operator gets these to forge: the intensity variables
        # are NOT on the child-environment allowlist by themselves.
        monkeypatch.setenv("FOUNDRY_INVARIANT_RUNS", "16")
        monkeypatch.setenv("FOUNDRY_INVARIANT_DEPTH", "25")
        monkeypatch.setenv("AUDIT_CORE_ENV_PASSTHROUGH",
                           "FOUNDRY_INVARIANT_RUNS,FOUNDRY_INVARIANT_DEPTH")

        res = run_mutation_testing(tmp_path, output_dir=tmp_path / "out",
                                   run_campaign=True, max_mutants=1)
        assert res["campaignIntensity"]["envOverrides"] == [
            "FOUNDRY_INVARIANT_DEPTH", "FOUNDRY_INVARIANT_RUNS",
        ]
        assert "imposed from the ENVIRONMENT" in res["notes"]
        assert "making every SURVIVOR a lower bound" in res["notes"]
        md = render("mutation-results.json", res)
        assert "came from the ENVIRONMENT" in md

    def test_an_intensity_variable_that_never_reaches_forge_is_not_an_override(
            self, tmp_path, monkeypatch):
        """A variable set in the operator's shell but stopped by the allowlist
        changed nothing, and reporting it would cry wolf on a clean run."""
        self._repo(tmp_path)
        outputs = [_Proc(0, _GREEN_BASELINE), _Proc(0, _GREEN_BASELINE)]
        monkeypatch.setattr(mt.runner, "run", _queued_runner(outputs))
        monkeypatch.setattr(mt.runner, "which", lambda n: "/usr/bin/forge")
        monkeypatch.setattr(mt, "_detect_engine",
                            lambda: ("vertigo-rs", "vertigo", False))
        monkeypatch.delenv("AUDIT_CORE_ENV_PASSTHROUGH", raising=False)
        monkeypatch.delenv("AUDIT_CORE_ENV_INHERIT", raising=False)
        monkeypatch.setenv("FOUNDRY_INVARIANT_RUNS", "16")

        res = run_mutation_testing(tmp_path, output_dir=tmp_path / "out",
                                   run_campaign=True, max_mutants=1)
        assert res["campaignIntensity"]["envOverrides"] == []

    def test_audit_cores_own_campaign_settings_are_not_operator_overrides(self):
        """The fixed fuzz seed and the failure-persist dir make one run
        comparable with the next; they do not change the suite's power."""
        env = mt._campaign_env(Path("/tmp/persist"))
        assert set(env) <= mt._AUDIT_CORE_SET_ENV
        with_seed = mt.runner.child_env(env)
        assert "FOUNDRY_FUZZ_SEED" in with_seed
        assert [n for n in mt._INTENSITY_ENV
                if n in with_seed and n not in mt._AUDIT_CORE_SET_ENV
                and n != "FOUNDRY_PROFILE"] == []

    def test_an_unreadable_intensity_is_a_caveat_not_a_claimed_default(
            self, tmp_path, monkeypatch):
        """Recording "256x500" for a `forge config` that never answered would
        put a number nobody measured next to the score."""
        self._repo(tmp_path)
        broken = _Proc(1, "")
        broken.skipped_reason = "could not be executed"
        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: broken)
        got = mt.campaign_intensity(tmp_path, {})
        assert got.source == "" and got.fuzzRuns is None
        assert "could not be executed" in got.reason
        assert "could NOT be read" in mt.intensity_note(got)


class TestNoSuiteClaimIsScopedToFoundry3882:
    """"The target carries NO test suite of its own" was a false claim. (#3882)

    The campaign can only drive `forge test`, so the predicate behind that
    sentence — `target_has_own_foundry_tests` — looks for `.sol` under the
    Foundry test root and nothing else. It answered correctly on a real
    engagement (Hardhat-only target, no `.t.sol` of its own) and the note then
    turned that Foundry-scoped observation into a universal verdict about a
    project shipping a 122-test Hardhat suite at 100% statement, branch,
    function and line coverage.

    Phase 8 reads this artefact, so the sentence was one hop from a client
    report: not a missing measurement but a confident false assertion about the
    client's engineering, and one that quietly reframed "audit-core's generated
    properties caught 21%" into an implied claim about the project's own tests.
    """

    def _hardhat_shaped(self, tmp_path):
        """A target that tests in Hardhat: a real suite, no Foundry test."""
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("uint256 x = a + b;\n")
        gen = tmp_path / "test" / "audit-core"
        gen.mkdir(parents=True)
        (gen / "Gen.t.sol").write_text(
            "// Generated by audit-core\ncontract G { function test_a() public {} }\n")
        app = tmp_path / "app" / "test"
        app.mkdir(parents=True)
        (tmp_path / "app" / "hardhat.config.ts").write_text("export default {};\n")
        (app / "V.ts").write_text('describe("V", () => { it("works", () => {}); });\n')
        return [self._mut()]

    def _mut(self, **kw):
        from audit_core.models import Mutant
        base = {"id": "M0001", "file": "src/V.sol", "line": 1,
                "operator": "AOR", "original": "+", "mutated": "-",
                "snippet": "uint256 x = a + b;"}
        base.update(kw)
        return Mutant(**base)

    def test_the_note_does_not_claim_the_target_has_no_tests(
            self, tmp_path, monkeypatch):
        muts = self._hardhat_shaped(tmp_path)
        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Proc(0, _GREEN_BASELINE))

        _verdicts, note, _tests = mt._run_foundry_campaign(tmp_path, muts, 10)
        assert "carries NO test suite of its own" not in note, (
            "a Foundry-scoped look cannot support a universal claim about the "
            "project's testing, and this one lands in a client report"
        )

    def test_the_note_states_the_observation_and_where_it_looked(
            self, tmp_path, monkeypatch):
        muts = self._hardhat_shaped(tmp_path)
        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Proc(0, _GREEN_BASELINE))

        _verdicts, note, _tests = mt._run_foundry_campaign(tmp_path, muts, 10)
        assert "NO Foundry test of the target's own was found under test/" in note
        assert "neither measured nor denied" in note, (
            "the honest position is that a Hardhat/Truffle suite is invisible "
            "to `forge test`, not that it does not exist"
        )

    def test_a_real_foundry_suite_still_gets_no_such_clause(
            self, tmp_path, monkeypatch):
        """The clause must stay scoped: a target WITH its own Foundry tests is
        scored against them and the caveat does not apply."""
        muts = self._hardhat_shaped(tmp_path)
        own = tmp_path / "test" / "V.t.sol"
        own.write_text("contract VTest { function test_a() public {} }\n")
        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Proc(0, _GREEN_BASELINE))

        _verdicts, note, _tests = mt._run_foundry_campaign(tmp_path, muts, 10)
        assert "NO Foundry test of the target's own" not in note

    def test_the_kill_rate_pass_makes_no_such_claim(self):
        """`invariant_kill_rate` scores audit-core's OWN invariants by
        construction, so it never had a second copy of this sentence to fix."""
        from pathlib import Path

        text = Path(
            "src/audit_core/phases/p5_dynamic_analysis/invariant_kill_rate.py"
        ).read_text()
        assert "test suite of its own" not in text
