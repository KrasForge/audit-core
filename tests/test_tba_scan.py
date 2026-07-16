"""Golden fixtures and wiring tests for the ERC-6551 tba-scan pass."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.tba_scan import find_tba_issues

# Bad: execute makes an arbitrary call with no owner gate, owner() returns a
# cached address, and isValidSignature returns the magic value with no owner
# check.
BAD = """
contract BadAccount is IERC6551Account {
    address public cachedOwner;

    function owner() public view returns (address) {
        return cachedOwner;
    }

    function execute(address to, uint256 value, bytes calldata data)
        external payable returns (bytes memory result)
    {
        (bool ok, bytes memory r) = to.call{value: value}(data);
        require(ok);
        return r;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig)
        external view returns (bytes4)
    {
        return 0x1626ba7e;
    }
}
"""

# Good: owner() reads the live NFT holder, execute gates on _isValidSigner, and
# isValidSignature binds to ownerOf.
GOOD = """
contract GoodAccount is IERC6551Account {
    function token() public view returns (uint256, address, uint256) {}

    function owner() public view returns (address) {
        (, address tokenContract, uint256 tokenId) = token();
        return IERC721(tokenContract).ownerOf(tokenId);
    }

    function _isValidSigner(address signer) internal view returns (bool) {
        return signer == owner();
    }

    function execute(address to, uint256 value, bytes calldata data)
        external payable returns (bytes memory result)
    {
        require(_isValidSigner(msg.sender), "not owner");
        (bool ok, bytes memory r) = to.call{value: value}(data);
        require(ok);
        return r;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig)
        external view returns (bytes4)
    {
        (, address tokenContract, uint256 tokenId) = token();
        if (SignatureChecker.isValidSignatureNow(
            IERC721(tokenContract).ownerOf(tokenId), hash, sig)) {
            return 0x1626ba7e;
        }
        return 0xffffffff;
    }
}
"""

# Not an ERC-6551 account at all.
NOT_TBA = """
contract Token {
    address _owner;
    function transfer(address to, uint256 a) external { bal[to] += a; }
    function owner() external view returns (address) { return _owner; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_tba_issues([("A.sol", src)])}


def test_execute_unauthorized_flagged():
    assert "tba-execute-unauthorized" in _shapes(BAD)


def test_cached_owner_flagged():
    assert "tba-cached-owner" in _shapes(BAD)


def test_signer_no_owner_check_flagged():
    assert "tba-signer-no-owner-check" in _shapes(BAD)


def test_good_account_quiet():
    assert _shapes(GOOD) == set()


def test_non_tba_ignored():
    assert _shapes(NOT_TBA) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Account.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "tba-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "tba-scan")
    assert any(f["detector"] == "tba-execute-unauthorized" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import tba_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(tba_scan(str(repo), str(out)))
    assert any(r["tool"] == "tba-scan" for r in payload["runs"])


# -- regression: tokens in comments must not suppress / invent findings ---------

# owner() returns cached state; a comment mentions ownerOf. Previously the raw
# `"ownerOf" not in body` substring test saw the comment token and suppressed
# tba-cached-owner (a false negative); it must now still fire.
OWNER_OF_IN_COMMENT = """
contract CommentOwner is IERC6551Account {
    address public cachedOwner;

    function owner() public view returns (address) {
        // live holder is IERC721(tokenContract).ownerOf(tokenId), TODO wire it
        return cachedOwner;
    }
}
"""

# isValidSignature returns the magic value; a comment mentions ownerOf. Previously
# the comment token satisfied `"ownerOf" not in body` = False and suppressed
# tba-signer-no-owner-check; it must now still fire.
SIGNER_OWNER_OF_IN_COMMENT = """
contract CommentSigner is IERC6551Account {
    function isValidSignature(bytes32 hash, bytes calldata sig)
        external view returns (bytes4)
    {
        // should bind to ownerOf(tokenId) but does not yet
        return 0x1626ba7e;
    }
}
"""

# execute makes an arbitrary call with no real owner gate; a commented-out
# `onlyOwner` note previously satisfied _OWNER_CHECK_RE and suppressed
# tba-execute-unauthorized. It must now still fire.
ONLY_OWNER_IN_COMMENT = """
contract CommentGate is IERC6551Account {
    function execute(address to, uint256 value, bytes calldata data)
        external payable returns (bytes memory result)
    {
        // require(msg.sender == owner()) / onlyOwner gate goes here — MISSING
        (bool ok, bytes memory r) = to.call{value: value}(data);
        require(ok);
        return r;
    }
}
"""

# execute makes no outbound call at all, but a comment contains `.call{`.
# Previously _CALL_OUT_RE matched the comment token and (with no owner check)
# invented a tba-execute-unauthorized false positive; it must now stay quiet.
CALL_IN_COMMENT = """
contract CommentCall is IERC6551Account {
    event Noted(address to);

    function execute(address to, uint256 value, bytes calldata data)
        external
    {
        // a real account would do to.call{value: value}(data) here
        emit Noted(to);
    }
}
"""


def test_cached_owner_comment_ownerof_does_not_suppress():
    assert "tba-cached-owner" in _shapes(OWNER_OF_IN_COMMENT)


def test_signer_comment_ownerof_does_not_suppress():
    assert "tba-signer-no-owner-check" in _shapes(SIGNER_OWNER_OF_IN_COMMENT)


def test_execute_comment_owner_gate_does_not_suppress():
    assert "tba-execute-unauthorized" in _shapes(ONLY_OWNER_IN_COMMENT)


def test_execute_comment_call_not_a_false_positive():
    assert "tba-execute-unauthorized" not in _shapes(CALL_IN_COMMENT)
