"""Regression fixtures for the gas-parameter detector (issue #1915).

Covers comment/string stripping (no raw-text false positives) and the
whole-file match that catches a brace ``gas:`` split across lines.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.gasparam_scan import (
    find_gasparam_issues,
    scan_findings,
)


def _issues(src: str):
    return find_gasparam_issues([("C.sol", src)])


def _shapes(src: str) -> set[str]:
    return {i.shape for i in _issues(src)}


# -- Medium: comment / string false positives (strip_noncode) ----------------

LINE_COMMENT_CALL_GAS = """
contract C {
    function poke(address t) external {
        // legacy: t.call{gas: 100000}("");
        t.transfer(1);
    }
}
"""

BLOCK_COMMENT_CALL_GAS = """
contract C {
    /* t.call{gas: 100000}(""); */
    function poke() external pure {}
}
"""

LINE_COMMENT_GASLEFT = """
contract C {
    function run() external pure {
        // if (gasleft() > 100000) revert();
        return;
    }
}
"""

STRING_LITERAL_GAS = """
contract C {
    function note() external pure returns (string memory) {
        return "t.call{gas: 100000}()";
    }
}
"""


def test_line_comment_call_gas_quiet():
    assert "hardcoded-call-gas" not in _shapes(LINE_COMMENT_CALL_GAS)


def test_block_comment_call_gas_quiet():
    assert _shapes(BLOCK_COMMENT_CALL_GAS) == set()


def test_line_comment_gasleft_quiet():
    assert "gasleft-branch" not in _shapes(LINE_COMMENT_GASLEFT)


def test_string_literal_gas_quiet():
    assert "hardcoded-call-gas" not in _shapes(STRING_LITERAL_GAS)


# -- Low: brace call whose gas: sits on a different line ----------------------

MULTILINE_BRACE_GAS = """
contract C {
    function poke(address t) external {
        (bool ok, ) = t.call{
            gas: 100000
        }("");
        require(ok);
    }
}
"""


def test_multiline_brace_gas_flagged():
    assert "hardcoded-call-gas" in _shapes(MULTILINE_BRACE_GAS)


def test_multiline_brace_gas_anchored_to_call_line():
    issues = [i for i in _issues(MULTILINE_BRACE_GAS)
              if i.shape == "hardcoded-call-gas"]
    assert len(issues) == 1
    # the finding anchors to the `.call{` line, not the later `gas:` line
    assert "t.call{" in issues[0].snippet


# -- live code still fires, comments on adjacent lines do not -----------------

MIXED = """
contract C {
    function poke(address t) external {
        // t.call{gas: 1}("");  a comment, must NOT fire
        (bool ok, ) = t.call{gas: 100000}("");
        require(ok);
    }
    function run() external view {
        require(gasleft() > 100000, "oog");
    }
}
"""


def test_mixed_flags_only_live_code():
    issues = _issues(MIXED)
    hardcoded = [i for i in issues if i.shape == "hardcoded-call-gas"]
    gasleft = [i for i in issues if i.shape == "gasleft-branch"]
    assert len(hardcoded) == 1
    assert len(gasleft) == 1
    assert "//" not in hardcoded[0].snippet


def test_scan_findings_shape_stable():
    findings = scan_findings([("C.sol", MIXED)])
    detectors = {f.detector for f in findings}
    assert detectors == {"hardcoded-call-gas", "gasleft-branch"}
    for f in findings:
        assert f.description.startswith("[gas-parameter]")


# -- live single-line forms still fire (guards against over-stripping) --------

def test_live_single_line_call_gas_flagged():
    src = 'contract C { function f(address t) external { t.call{gas: 100000}(""); } }'
    assert "hardcoded-call-gas" in _shapes(src)


def test_live_gasleft_branch_flagged():
    src = "contract C { function f() external view { require(gasleft() > 100000); } }"
    assert "gasleft-branch" in _shapes(src)
