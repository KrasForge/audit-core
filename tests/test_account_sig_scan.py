"""Golden fixtures and wiring tests for the ERC-6492/7739 account-sig-scan pass."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.account_sig_scan import (
    find_account_sig_issues,
)

# Bad: ERC-1271 impl recovers over the raw hash with no account-domain binding
# (cross-account replay, ERC-7739).
BAD_7739 = """
contract BadAccount {
    address owner;
    function isValidSignature(bytes32 hash, bytes calldata sig)
        external view returns (bytes4)
    {
        if (ECDSA.recover(hash, sig) == owner) return 0x1626ba7e;
        return 0xffffffff;
    }
}
"""

# Bad: validates a smart-account (EntryPoint context) signature via ERC-1271 with
# no ERC-6492 support — a counterfactual signer cannot validate.
BAD_6492 = """
contract BadVerifier {
    IEntryPoint public entryPoint;
    function checkOrder(address signer, bytes32 hash, bytes calldata sig)
        external view
    {
        require(SignatureChecker.isValidSignatureNow(signer, hash, sig), "bad sig");
    }
}
"""

# Good: ERC-1271 impl binds the hash to this account's domain before recovery.
GOOD_7739 = """
contract GoodAccount {
    address owner;
    function isValidSignature(bytes32 hash, bytes calldata sig)
        external view returns (bytes4)
    {
        bytes32 bound = _hashTypedDataV4(hash);
        if (ECDSA.recover(bound, sig) == owner) return 0x1626ba7e;
        return 0xffffffff;
    }
}
"""

# Good: same EntryPoint verifier, but supports ERC-6492 (0x6492 wrapper). The
# marker lives in real code (the detection suffix constant), not just a comment,
# so it survives comment stripping.
GOOD_6492 = """
contract GoodVerifier {
    IEntryPoint public entryPoint;
    // ERC-6492 detection suffix for counterfactual signers.
    bytes32 constant ERC6492_SUFFIX =
        0x6492649264926492649264926492649264926492649264926492649264926492;
    function checkOrder(address signer, bytes32 hash, bytes calldata sig)
        external view
    {
        require(SignatureChecker.isValidSignatureNow(signer, hash, sig)
            || _valid6492(signer, hash, sig), "bad sig");
    }
    function _valid6492(address s, bytes32 h, bytes calldata sig)
        internal view returns (bool) {}
}
"""

# Not a signature-validation contract at all.
NOT_SIG = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""

# Bad: recovers over the raw hash with no binding; a comment merely *mentions*
# the binding tokens (address(this) / DOMAIN_SEPARATOR / block.chainid) while the
# code binds nothing. The comment must not suppress the cross-account-replay
# finding (false negative before comment stripping).
COMMENT_BINDING = """
contract CommentBoundAccount {
    address owner;
    function isValidSignature(bytes32 hash, bytes calldata sig)
        external view returns (bytes4)
    {
        // TODO: bind to DOMAIN_SEPARATOR / address(this) / block.chainid here.
        if (ECDSA.recover(hash, sig) == owner) return 0x1626ba7e;
        return 0xffffffff;
    }
}
"""

# Not a finding: no signature recovery at all (an approval map is consulted). A
# stale comment mentions ECDSA.recover( , which must not fabricate the recover
# signal (false positive before comment stripping).
COMMENT_RECOVER = """
contract StubAccount {
    mapping(bytes32 => bool) approved;
    function isValidSignature(bytes32 hash, bytes calldata sig)
        external view returns (bytes4)
    {
        // Legacy path used ECDSA.recover(hash, sig); now uses an approval map.
        if (approved[hash]) return 0x1626ba7e;
        return 0xffffffff;
    }
}
"""

# Good: proper ERC-7739 defensive rehash. The account rebinds the hash by nesting
# it under an EIP-712 type descriptor passed as a *string literal argument*
# ("PersonalSign(bytes prefixed)"). _DOMAIN_BIND_RE keys off the PersonalSign /
# TypedDataSign markers, which live only inside that string literal — so the
# literal must survive comment stripping or the pass fakes a cross-account-replay
# finding over code that actually binds the signature. (regression: strings=False)
NESTED_REHASH_BOUND = """
contract NestedRehashAccount {
    address owner;
    function isValidSignature(bytes32 hash, bytes calldata sig)
        external view returns (bytes4)
    {
        bytes32 digest = _nestedRehash(hash, "PersonalSign(bytes prefixed)");
        if (ECDSA.recover(digest, sig) == owner) return 0x1626ba7e;
        return 0xffffffff;
    }
}
"""

# Good: same, using the TypedDataSign type descriptor as the string argument.
TYPEDDATASIGN_REHASH_BOUND = """
contract TypedRehashAccount {
    address owner;
    function isValidSignature(bytes32 hash, bytes calldata sig)
        external view returns (bytes4)
    {
        bytes32 digest = _rehash(hash, "TypedDataSign(Contents contents)");
        if (ECDSA.recover(digest, sig) == owner) return 0x1626ba7e;
        return 0xffffffff;
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_account_sig_issues([("S.sol", src)])}


def test_cross_account_replay_flagged():
    assert "sig-7739-cross-account-replay" in _shapes(BAD_7739)


def test_counterfactual_unsupported_flagged():
    assert "sig-6492-counterfactual-unsupported" in _shapes(BAD_6492)


def test_bound_1271_quiet():
    assert _shapes(GOOD_7739) == set()


def test_erc6492_supported_quiet():
    assert _shapes(GOOD_6492) == set()


def test_non_sig_ignored():
    assert _shapes(NOT_SIG) == set()


def test_comment_domain_binding_does_not_suppress_replay():
    # Binding tokens sitting only in a comment must not mask the raw-hash recover.
    assert "sig-7739-cross-account-replay" in _shapes(COMMENT_BINDING)


def test_comment_recover_does_not_fabricate():
    # A ".recover(" reference living only in a comment must not raise a finding.
    assert _shapes(COMMENT_RECOVER) == set()


def test_nested_rehash_string_binding_quiet():
    # The ERC-7739 defensive rehash writes its EIP-712 type descriptor as a
    # string-literal argument ("PersonalSign(...)"). That literal is the only
    # account-binding evidence, so it must survive comment stripping — otherwise
    # the pass fakes a cross-account-replay finding over correctly bound code.
    assert _shapes(NESTED_REHASH_BOUND) == set()


def test_typeddatasign_string_binding_quiet():
    # Same, for the TypedDataSign type descriptor passed as a string argument.
    assert _shapes(TYPEDDATASIGN_REHASH_BOUND) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Account.sol").write_text(BAD_7739)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "account-sig-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "account-sig-scan")
    assert any(
        f["detector"] == "sig-7739-cross-account-replay" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import account_sig_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(account_sig_scan(str(repo), str(out)))
    assert any(r["tool"] == "account-sig-scan" for r in payload["runs"])
