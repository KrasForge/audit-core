"""Regression fixtures for the gas / griefing detector (issue #1876).

Primary fix: the ``unbounded-returndata-copy`` (`_RETURNDATA_RE`) match was run
one ``splitlines()`` line at a time, so a low-level call whose bytes capture is
split across lines was missed. It now matches over the whole (comment/string-
stripped) body, mirroring the stipend loop above it. Also locks in the existing
comment/string stripping and the single-argument stipend logic.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.gas_scan import (
    find_gas_issues,
    scan_findings,
)


def _issues(src: str):
    return find_gas_issues([("C.sol", src)])


def _shapes(src: str) -> set[str]:
    return {i.shape for i in _issues(src)}


# -- Nit / FN: returndata copy split across lines (the issue #1876 fix) --------

MULTILINE_RETURNDATA = """
contract C {
    function poke(address t) external {
        (bool ok, bytes memory ret) =
            t.call("");
        require(ok);
    }
}
"""

SINGLELINE_RETURNDATA = """
contract C {
    function poke(address t) external {
        (bool ok, bytes memory ret) = t.call("");
        require(ok);
    }
}
"""


def test_multiline_returndata_copy_flagged():
    # This is the regression: before the fix, splitting the call across lines
    # dropped the finding (0 vs 1). It must now fire.
    assert "unbounded-returndata-copy" in _shapes(MULTILINE_RETURNDATA)


def test_multiline_returndata_copy_single_finding():
    issues = [i for i in _issues(MULTILINE_RETURNDATA)
              if i.shape == "unbounded-returndata-copy"]
    assert len(issues) == 1


def test_multiline_returndata_anchored_to_capture_line():
    issue = next(i for i in _issues(MULTILINE_RETURNDATA)
                 if i.shape == "unbounded-returndata-copy")
    # anchors to the `bytes memory ret) =` line, not the later `.call` line
    assert issue.line == 4
    # snippet is collapsed to a single line and carries the capture
    assert "\n" not in issue.snippet
    assert "bytes memory ret" in issue.snippet
    assert "call" in issue.snippet


def test_singleline_returndata_copy_still_flagged():
    # guard against the fix regressing the original single-line form
    assert "unbounded-returndata-copy" in _shapes(SINGLELINE_RETURNDATA)


# -- comment / string stripping (must not false-positive) ---------------------

COMMENT_RETURNDATA = """
contract C {
    function poke(address t) external {
        // (bool ok, bytes memory ret) = t.call("");
        t.transfer(1);
    }
}
"""

BLOCK_COMMENT_RETURNDATA = """
contract C {
    /* (bool ok, bytes memory ret) =
           t.call(""); */
    function poke() external pure {}
}
"""

COMMENT_STIPEND = """
contract C {
    function poke(address payable t) external {
        // t.transfer(1 ether);
        uint256 x = 1;
    }
}
"""


def test_comment_returndata_copy_quiet():
    assert "unbounded-returndata-copy" not in _shapes(COMMENT_RETURNDATA)


def test_block_comment_returndata_copy_quiet():
    assert "unbounded-returndata-copy" not in _shapes(BLOCK_COMMENT_RETURNDATA)


def test_comment_stipend_quiet():
    assert "fixed-gas-stipend" not in _shapes(COMMENT_STIPEND)


# -- fixed-gas-stipend: single-arg send fires, two-arg ERC20 transfer does not -

STIPEND_SEND = """
contract C {
    function pay(address payable t) external {
        t.transfer(1 ether);
    }
}
"""

ERC20_TRANSFER = """
contract C {
    function pay(IERC20 tok, address to) external {
        tok.transfer(to, 1 ether);
    }
}
"""


def test_single_arg_stipend_flagged():
    assert "fixed-gas-stipend" in _shapes(STIPEND_SEND)


def test_two_arg_erc20_transfer_not_flagged():
    assert "fixed-gas-stipend" not in _shapes(ERC20_TRANSFER)


# -- static-analysis output shape (imported by scan_all/mcp/cli) --------------

MIXED = """
contract C {
    function poke(address payable t) external {
        (bool ok, bytes memory ret) =
            address(t).call("");
        require(ok);
        t.transfer(1 ether);
    }
}
"""


def test_scan_findings_shape_stable():
    findings = scan_findings([("C.sol", MIXED)])
    detectors = {f.detector for f in findings}
    assert detectors == {"fixed-gas-stipend", "unbounded-returndata-copy"}
    for f in findings:
        assert f.description.startswith("[gas-griefing]")
    sev = {f.detector: (f.severity, f.confidence) for f in findings}
    assert sev["fixed-gas-stipend"] == ("medium", "medium")
    assert sev["unbounded-returndata-copy"] == ("low", "low")


# -- #3703: a named-argument ERC20 transfer is not a 2300-gas ETH send --------

NAMED_ARG_ERC20_TRANSFER = """
contract C {
    function pay(bytes32 token, address to, uint256 amount) external {
        IERC20(address(uint160(uint256(token)))).transfer({ to: to, amount: amount });
    }
    function sweep(address payable t) external {
        t.transfer(1 ether);
    }
}
"""


def test_named_argument_erc20_transfer_is_not_a_stipend_send():
    """Solidity's named-argument call form puts the whole list in one brace
    group, and the private arg counter read that group as a single positional
    argument -- so a two-argument ERC20 token transfer, which moves no ether at
    all, was reported as a fixed-2300-gas ETH send. (#3703)"""
    issues = find_gas_issues([("C.sol", NAMED_ARG_ERC20_TRANSFER)])
    stipends = [i for i in issues if i.shape == "fixed-gas-stipend"]
    # The real `payable(x).transfer(v)` still fires; only the token call is gone.
    assert [i.line for i in stipends] == [7]
