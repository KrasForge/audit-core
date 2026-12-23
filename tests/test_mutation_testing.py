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
        "handlerCoverage": {},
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

    def test_red_suite_blocks_the_campaign(self, tmp_path, monkeypatch):
        """Against a red suite every mutant reads as killed — a perfect score
        that measures nothing. That is worse output than no campaign."""
        from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt

        class _Red:
            returncode = 1
            stdout = stderr = ""

        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Red())
        verdicts, note, _ = mt._run_foundry_campaign(tmp_path, [self._mut()], 10)
        assert verdicts == {}
        assert "not usable" in note
        assert "red suite every mutant reads as killed" in note

    def test_generated_harnesses_are_excluded_from_the_baseline(self):
        """p5 regression properties and p6 PoCs are SUPPOSED to fail, so leaving
        them in makes the suite permanently red and the campaign never runs."""
        from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
            _forge_test_cmd,
        )
        cmd = _forge_test_cmd()
        assert "--no-match-path" in cmd
        assert any("audit-core" in part for part in cmd)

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
