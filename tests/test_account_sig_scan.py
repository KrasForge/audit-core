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

# Good: same EntryPoint verifier, but supports ERC-6492 (0x6492 wrapper).
GOOD_6492 = """
contract GoodVerifier {
    IEntryPoint public entryPoint;
    // Supports the ERC-6492 0x6492 wrapper for counterfactual signers.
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
