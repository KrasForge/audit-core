"""Golden fixtures and wiring tests for the code-hygiene pass (class 34, #1592).

Two parts:
  * dedicated pattern-matches 34.3 (evaluation-order) and 34.6 (magic numbers),
    each with a golden bad / good pair;
  * the normalization mapping that routes wrapped Slither / Solhint / SMTChecker
    lints into the LOW-severity ``code-hygiene`` class.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.models import StaticAnalysisFinding, StaticAnalysisRun
from audit_core.phases.p3_automated_triage.code_hygiene_scan import (
    find_eval_order_issues,
    find_magic_number_issues,
    normalize_findings,
    normalize_run,
    scan_findings,
)

# ── 34.3 — evaluation-order-dependent statements ─────────────────────────────

# Bad: the classic order-dependent shapes — a var mutated twice in one
# statement, and mutated-and-read in one statement.
BAD_EVAL_ORDER = """
contract EvalOrder {
    uint256[] internal a;
    function swapish(uint256 i) external {
        a[i++] = a[i++];        // double side effect on i in one statement
        consume(i, i++);        // i read and mutated in one argument list
        uint256 x = i++ + i++;  // two increments of i in one expression
    }
    function consume(uint256 p, uint256 q) internal {}
}
"""

# Good: an ordinary loop counter (its update clause is a statement of its own),
# a lone post-increment, and single reads — nothing order-dependent.
GOOD_EVAL_ORDER = """
contract NoEvalOrder {
    uint256[] internal a;
    uint256 internal total;
    function sum(uint256 n) external {
        for (uint256 i = 0; i < n; i++) {
            total += a[i];
        }
        uint256 j = 0;
        j++;
        total += a[j];
    }
}
"""


def _eval_lines(src: str) -> list[int]:
    return sorted(i.line for i in find_eval_order_issues([("C.sol", src)]))


def test_eval_order_flags_all_three_shapes():
    issues = find_eval_order_issues([("C.sol", BAD_EVAL_ORDER)])
    assert {i.shape for i in issues} == {"code-hygiene-eval-order"}
    assert {i.row for i in issues} == {"34.3"}
    # one finding per order-dependent statement
    assert len(issues) == 3


def test_eval_order_good_is_quiet():
    assert _eval_lines(GOOD_EVAL_ORDER) == []


# ── 34.6 — hardcoded constants / magic numbers ───────────────────────────────

# Bad: an inline 20-byte address and inline magic thresholds / scaling factors.
BAD_MAGIC = """
contract Magic {
    IERC20 internal token;
    function pay(uint256 amount) external {
        require(amount < 86400, "too big");
        token.transfer(
            0x1111111111111111111111111111111111111111,
            amount * 1e18 / 10000
        );
    }
}
"""

# Good: every threshold / factor / address is a named constant or immutable.
GOOD_MAGIC = """
contract NoMagic {
    uint256 public constant MAX_AMOUNT = 86400;
    uint256 public constant SCALE = 1e18;
    uint256 public constant BPS_DENOMINATOR = 10000;
    address public immutable treasury;
    IERC20 internal token;
    constructor(address t) { treasury = t; }
    function pay(uint256 amount) external {
        require(amount < MAX_AMOUNT, "too big");
        token.transfer(treasury, amount * SCALE / BPS_DENOMINATOR);
    }
}
"""


def _magic_shapes(src: str) -> set[str]:
    return {i.shape for i in find_magic_number_issues([("C.sol", src)])}


def test_magic_flags_address_and_numbers():
    issues = find_magic_number_issues([("C.sol", BAD_MAGIC)])
    shapes = {i.shape for i in issues}
    assert "code-hygiene-hardcoded-address" in shapes
    assert "code-hygiene-magic-number" in shapes
    snippets = {i.snippet for i in issues}
    assert "0x1111111111111111111111111111111111111111" in snippets
    assert {"86400", "1e18", "10000"} <= snippets
    assert {i.row for i in issues} == {"34.6"}


def test_magic_good_is_quiet():
    # named constants / immutables and small structural numbers do not fire
    assert _magic_shapes(GOOD_MAGIC) == set()


def test_small_and_structural_numbers_not_magic():
    src = """
    contract S {
        uint256 x = 1 ether;
        function f(address a, uint128 y) external {
            uint256 z = uint256(y);
            if (a == address(0)) revert();
            for (uint256 i = 0; i < 100; i++) {}
        }
    }
    """
    assert _magic_shapes(src) == set()


def test_scan_findings_all_low_severity():
    findings = scan_findings([("Bad.sol", BAD_EVAL_ORDER + BAD_MAGIC)])
    assert findings, "expected dedicated pattern findings"
    assert all(f.severity == "low" for f in findings)
    assert all(f.description.startswith("[code-hygiene ") for f in findings)


# ── #1857 — string-aware stripping (FP + FN) and ternary / dead-code fixes ───

def test_magic_number_inside_string_not_flagged():
    """FP: a number inside a require/revert reason string is not a magic number.

    The old string-unaware stripper left string literals intact, so ``10000``
    inside ``"min 10000 tokens"`` was flagged. String-aware ``strip_noncode``
    blanks the literal first.
    """
    src = (
        "contract C {\n"
        "    function f(uint256 a) external {\n"
        '        require(a >= 1, "min 10000 tokens");\n'
        "    }\n"
        "}\n"
    )
    # only number outside a string is the single-digit ``1`` (not magic)
    assert find_magic_number_issues([("C.sol", src)]) == []


def test_hardcoded_address_inside_string_not_flagged():
    """FP: an address literal embedded in a revert/log string is not live code."""
    src = (
        "contract C {\n"
        "    function f() external pure {\n"
        '        revert("bad addr 0x1111111111111111111111111111111111111111");\n'
        "    }\n"
        "}\n"
    )
    shapes = {i.shape for i in find_magic_number_issues([("C.sol", src)])}
    assert "code-hygiene-hardcoded-address" not in shapes


def test_string_embedded_comment_markers_do_not_hide_code():
    """FN: ``/*`` and ``*/`` in two different string literals must not span and
    blank the real code between them.

    The old two-pass stripper ran a raw block-comment regex first, so the ``/*``
    in one string and the ``*/`` in another spanned the ``1000000`` on the line
    between and dropped it. Single-pass string-aware stripping blanks each string
    literal on its own, leaving the magic number visible.
    """
    src = (
        "contract C {\n"
        '    string a = "/*";\n'
        "    uint256 big = 1000000;\n"
        '    string b = "*/";\n'
        "}\n"
    )
    snippets = {i.snippet for i in find_magic_number_issues([("C.sol", src)])}
    assert "1000000" in snippets


def test_identifier_embedded_digits_not_magic():
    """A digit run inside an identifier (``uint256`` / ``uint2048`` / ``bytes32``)
    is never a magic number — the ``\\b`` anchor already excludes it, which is why
    the removed adjacency guard was dead code."""
    src = (
        "contract S {\n"
        "    function f(uint256 x, uint2048 y, bytes32 h) external pure {\n"
        "        uint256 z = uint256(x) + uint2048(y);\n"
        "        bytes32 k = keccak256(abi.encode(h));\n"
        "    }\n"
        "}\n"
    )
    assert find_magic_number_issues([("C.sol", src)]) == []


def test_ternary_branches_not_double_counted():
    """FP: ``++`` in mutually-exclusive then / else branches is not a double side
    effect — only one branch runs."""
    src = (
        "contract T {\n"
        "    uint256[] a;\n"
        "    uint256[] b;\n"
        "    function f(uint256 i, bool cond) external {\n"
        "        uint256 x = cond ? a[i++] : b[i++];\n"
        "    }\n"
        "}\n"
    )
    assert find_eval_order_issues([("C.sol", src)]) == []


def test_ternary_same_branch_still_flagged():
    """A genuine double side effect *within one* ternary branch is still caught —
    the branch-splitting must not suppress real order-dependence."""
    src = (
        "contract T {\n"
        "    uint256[] a;\n"
        "    function f(uint256 i, bool cond) external {\n"
        "        uint256 x = cond ? a[i++] + a[i++] : 0;\n"
        "    }\n"
        "}\n"
    )
    issues = find_eval_order_issues([("C.sol", src)])
    assert len(issues) == 1
    assert issues[0].shape == "code-hygiene-eval-order"
    # the hazard is on the 4th line (the ternary statement)
    assert issues[0].line == 4


def test_named_argument_colon_does_not_split_statement():
    """FN: named-argument / struct-initializer colons must not split a statement.

    ``_ternary_segments`` split on *every* ``:``, so a named-argument call
    ``g({a: i++, b: i++})`` was cut at its ``a:`` / ``b:`` separators and the two
    ``i++`` landed in different segments — each looked like a single, innocent
    side effect and the real double side effect (argument evaluation order is
    unspecified) went unreported. Only ternary ``?:`` pairs may split, so the
    whole argument list is analysed together and the hazard is flagged."""
    src = (
        "contract C {\n"
        "    function f(uint256 i) external {\n"
        "        g({a: i++, b: i++});\n"
        "    }\n"
        "    function g(uint256 a, uint256 b) internal {}\n"
        "}\n"
    )
    issues = find_eval_order_issues([("C.sol", src)])
    assert len(issues) == 1
    assert issues[0].shape == "code-hygiene-eval-order"
    # the double-increment statement is on line 3
    assert issues[0].line == 3


def test_named_argument_single_side_effect_stays_quiet():
    """The colon-split fix must not over-flag: a named-argument list with only one
    side effect (``i`` mutated once, every other arg an independent read) is not
    evaluation-order dependent and stays quiet."""
    src = (
        "contract C {\n"
        "    function f(uint256 i, uint256 j) external {\n"
        "        g({a: i++, b: j});\n"
        "    }\n"
        "    function g(uint256 a, uint256 b) internal {}\n"
        "}\n"
    )
    assert find_eval_order_issues([("C.sol", src)]) == []


# ── part (a) — normalization of wrapped-tool lints ───────────────────────────

def _wrapped_runs() -> list[StaticAnalysisRun]:
    return [
        StaticAnalysisRun(tool="slither", findings=[
            StaticAnalysisFinding(
                detector="dead-code", severity="Informational",
                file="A.sol", line=5, description="dead code", confidence="High"),
            StaticAnalysisFinding(
                detector="unused-return", severity="Medium",
                file="A.sol", line=8, description="unused return"),
            StaticAnalysisFinding(
                detector="events-access", severity="Low",
                file="A.sol", line=12, description="missing event on owner change"),
            StaticAnalysisFinding(
                detector="deprecated-standards", severity="Informational",
                file="A.sol", line=1, description="suicide is deprecated"),
            StaticAnalysisFinding(
                detector="assert-state-change", severity="Medium",
                file="A.sol", line=20, description="assert modifies state"),
        ]),
        StaticAnalysisRun(tool="solhint", findings=[
            # same line as slither dead-code → must dedupe into one 34.4 finding
            StaticAnalysisFinding(
                detector="no-unused-vars", severity="Low",
                file="A.sol", line=5, description="unused variable"),
            StaticAnalysisFinding(
                detector="func-param-name-mixedcase", severity="Low",
                file="A.sol", line=7, description="param not mixedCase"),
            StaticAnalysisFinding(
                detector="custom-errors", severity="Low",
                file="A.sol", line=9, description="use custom errors"),
        ]),
        StaticAnalysisRun(tool="smtchecker", findings=[
            StaticAnalysisFinding(
                detector="", severity="",
                file="A.sol", line=30,
                description="Assertion violation happens here."),
        ]),
        StaticAnalysisRun(tool="slither", findings=[
            # an unrelated detector must NOT be routed into code-hygiene
            StaticAnalysisFinding(
                detector="reentrancy-eth", severity="High",
                file="A.sol", line=40, description="reentrancy"),
        ]),
    ]


def test_normalization_maps_expected_rows():
    findings = normalize_findings(_wrapped_runs())
    shapes = {f.detector for f in findings}
    assert shapes == {
        "code-hygiene-dead-code",          # 34.4
        "code-hygiene-missing-event",      # 34.2
        "code-hygiene-deprecated-construct",  # 34.7
        "code-hygiene-reachable-assert",   # 34.8 (assert-state-change + SMTChecker)
        "code-hygiene-unnamed-parameter",  # 34.5
        "code-hygiene-misused-custom-error",  # 34.1
    }
    # rows every finding carries the tag + are all LOW severity
    assert all(f.severity == "low" for f in findings)
    assert all(f.description.startswith("[code-hygiene 34.") for f in findings)


def test_normalization_dedupes_same_site():
    findings = normalize_findings(_wrapped_runs())
    # slither dead-code (A.sol:5) and solhint no-unused-vars (A.sol:5) → one 34.4
    dead = [f for f in findings if f.file == "A.sol" and f.line == 5]
    assert len(dead) == 1
    assert dead[0].detector == "code-hygiene-dead-code"


def test_normalization_smtchecker_assert_routed_to_348():
    findings = normalize_findings(_wrapped_runs())
    asserts = [f for f in findings if f.detector == "code-hygiene-reachable-assert"]
    # slither's assert-state-change (line 20) still routes: it has no stable
    # detector id for this shape. The `smtchecker` run (line 30) does not, since
    # #3313 moved `smtcheck` into p3 and its rows now arrive already classified
    # -- high with a counterexample, medium without. Re-normalizing them would
    # publish the same defect twice at two severities.
    assert {f.line for f in asserts} == {20}


def test_normalization_skips_the_smtchecker_run():
    # #3313: the producer owns its own severity; the hygiene pass must not
    # shadow it with a LOW duplicate at the same file:line.
    findings = normalize_findings(_wrapped_runs())
    assert all(f.line != 30 for f in findings)


def test_normalization_ignores_unrelated_detectors():
    findings = normalize_findings(_wrapped_runs())
    assert all(f.line != 40 for f in findings)  # reentrancy-eth not routed


def test_normalization_is_idempotent():
    run = normalize_run(_wrapped_runs())
    assert run.tool == "code-hygiene"
    # re-normalizing a set that already contains the code-hygiene run must not
    # re-route its own findings.
    again = normalize_findings([run])
    assert again == []


def test_normalize_run_empty_when_no_hygiene_lints():
    clean = [StaticAnalysisRun(tool="slither", findings=[
        StaticAnalysisFinding(detector="reentrancy-eth", file="A.sol", line=1),
    ])]
    assert normalize_run(clean).findings == []


# ── CLI / MCP wiring (mirrors erc3009) ───────────────────────────────────────

def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Bad.sol").write_text(BAD_EVAL_ORDER + BAD_MAGIC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "code-hygiene-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "code-hygiene-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "code-hygiene-eval-order" in detectors
    assert "code-hygiene-magic-number" in detectors
    assert all(f["severity"] == "low" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import code_hygiene_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(code_hygiene_scan(str(repo), str(out)))
    assert any(r["tool"] == "code-hygiene-scan" for r in payload["runs"])
