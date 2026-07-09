"""Golden fixtures and wiring tests for the ERC-7540 async-vault pass (#545)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.async_vault_scan import (
    find_async_vault_issues,
)

# Bad: claim pays out without zeroing claimable, no operator check, live pricing.
BAD = """
contract AsyncVault is IERC7540 {
    mapping(address => uint256) claimableDepositRequest;
    mapping(address => uint256) pendingDepositRequest;
    function requestDeposit(uint256 assets, address controller, address owner) external {
        pendingDepositRequest[controller] += assets;
    }
    function deposit(uint256 assets, address receiver, address controller)
        external returns (uint256 shares) {
        shares = convertToShares(claimableDepositRequest[controller]);
        _mint(receiver, shares);
    }
}
"""

# Bad: fulfil moves pending into claimable without decrementing pending.
FULFIL = """
contract V is IERC7540 {
    mapping(address => uint256) claimableRedeemRequest;
    mapping(address => uint256) pendingRedeemRequest;
    function fulfill(address u) external {
        uint256 amt = pendingRedeemRequest[u];
        claimableRedeemRequest[u] += amt;
    }
}
"""

# Good: operator check, request-time rate, claimable decremented.
GOOD = """
contract AsyncVaultSafe is IERC7540 {
    mapping(address => uint256) claimableDepositRequest;
    mapping(address => uint256) requestRate;
    function requestDeposit(uint256 assets, address controller, address owner) external {
        require(msg.sender == owner || isOperator[owner][msg.sender]);
    }
    function deposit(uint256 assets, address receiver, address controller)
        external returns (uint256 shares) {
        require(msg.sender == controller || isOperator[controller][msg.sender]);
        shares = assets * requestRate[controller] / 1e18;
        claimableDepositRequest[controller] -= assets;
        _mint(receiver, shares);
    }
}
"""

NOT_ASYNC = """
contract Vault is ERC4626 {
    function deposit(uint256 a) external returns (uint256) { return a; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_async_vault_issues([("V.sol", src)])}


def test_double_claim_flagged():
    assert "double-claim" in _shapes(BAD)


def test_unauthorized_controller_flagged():
    assert "unauthorized-controller" in _shapes(BAD)


def test_price_at_claim_flagged():
    assert "price-at-claim" in _shapes(BAD)


def test_pending_claimable_accounting_flagged():
    assert "pending-claimable-accounting" in _shapes(FULFIL)


def test_good_async_vault_quiet():
    assert _shapes(GOOD) == set()


def test_non_async_vault_ignored():
    assert _shapes(NOT_ASYNC) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "AsyncVault.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "async-vault-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "async-vault-scan")
    assert any(f["detector"] == "double-claim" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import async_vault_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(async_vault_scan(str(repo), str(out)))
    assert any(r["tool"] == "async-vault-scan" for r in payload["runs"])
