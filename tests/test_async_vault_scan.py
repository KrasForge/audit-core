"""Golden fixtures and wiring tests for the ERC-7540 async-vault pass (#545)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.async_vault_scan import (
    find_async_vault_issues,
    scan_findings,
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


# ---------------------------------------------------------------------------
# Regression fixtures for issue #1894.
# ---------------------------------------------------------------------------

# A compliant 4626/7540 claim whose only owner-ish operand is a `receiver`
# recipient. Depositing to any receiver needs no authorization, so this must NOT
# raise `unauthorized-controller` (the pre-fix `_OWNER_PARAM_RE` matched
# `address receiver` and false-positived on this mandatory 2-arg shape).
RECEIVER_ONLY = """
contract V is IERC7540 {
    mapping(address => uint256) claimableDepositRequest;
    function requestDeposit(uint256 assets, address controller) external {
        require(msg.sender == controller);
        claimableDepositRequest[controller] += assets;
    }
    function deposit(uint256 assets, address receiver) public returns (uint256 shares) {
        shares = convertToShares(assets);
        _mint(receiver, shares);
    }
}
"""

# A claim that acts on a bare `controller` operand with no auth — the genuine
# positive the check must keep firing after `receiver` is dropped.
CONTROLLER_UNAUTH = """
contract V is IERC7540 {
    mapping(address => uint256) claimableDepositRequest;
    function deposit(uint256 assets, address controller) public returns (uint256 shares) {
        shares = claimableDepositRequest[controller];
        _mint(controller, shares);
    }
}
"""

# A compliant 7540 vault that overrides convertToShares to read a request-time
# rate; the claim calling it is NOT live pricing → no `price-at-claim`.
OVERRIDE_PRICE = """
contract V is IERC7540 {
    mapping(address => uint256) claimableDepositRequest;
    mapping(address => uint256) requestRate;
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * requestRate[msg.sender] / 1e18;
    }
    function deposit(uint256 assets, address controller) public returns (uint256 shares) {
        require(msg.sender == controller);
        claimableDepositRequest[controller] -= assets;
        shares = convertToShares(claimableDepositRequest[controller]);
        _mint(controller, shares);
    }
}
"""

# Even with an override present, a live *global* read (totalSupply) is still a
# live-pricing signal → `price-at-claim` must still fire.
OVERRIDE_BUT_GLOBAL = """
contract V is IERC7540 {
    mapping(address => uint256) claimableRedeemRequest;
    function convertToAssets(uint256 shares) public view returns (uint256) {
        return shares;
    }
    function redeem(uint256 shares, address controller) public returns (uint256 assets) {
        require(msg.sender == controller);
        assets = shares * 1e18 / totalSupply();
        claimableRedeemRequest[controller] -= shares;
    }
}
"""

# A convertToShares override whose OWN body reads a live global
# (totalSupply()/totalAssets()) is itself live pricing. A claim that delegates
# to it must still raise `price-at-claim`. The pre-fix file-wide "any override
# present" flag downgraded every claim to a global-only regex, so a claim that
# only *calls* convertToShares (with the live reads hidden inside the override)
# produced ZERO findings — a fix-introduced false negative.
LIVE_OVERRIDE = """
contract V is IERC7540 {
    mapping(address => uint256) claimableDepositRequest;
    function convertToShares(uint256 a) public view returns (uint256) {
        return a * totalSupply() / totalAssets();
    }
    function deposit(uint256 assets, address controller) public returns (uint256 shares) {
        require(msg.sender == controller);
        claimableDepositRequest[controller] -= assets;
        shares = convertToShares(claimableDepositRequest[controller]);
        _mint(controller, shares);
    }
}
"""

# Isolation control (B): the same totalSupply()/totalAssets() pricing inlined
# directly into the claim body (no override anywhere) must fire — the plain
# live-pricing baseline.
LIVE_INLINE = """
contract V is IERC7540 {
    mapping(address => uint256) claimableDepositRequest;
    function deposit(uint256 assets, address controller) public returns (uint256 shares) {
        require(msg.sender == controller);
        shares = claimableDepositRequest[controller] * totalSupply() / totalAssets();
    }
}
"""

# An `isOperator` token that lives only in a comment must not be mistaken for a
# real authorization check — the claim below has no actual auth.
COMMENT_AUTH = """
contract V is IERC7540 {
    mapping(address => uint256) claimableDepositRequest;
    function deposit(uint256 assets, address controller) public returns (uint256 shares) {
        // caller must be controller or isOperator[controller][msg.sender]
        claimableDepositRequest[controller] -= assets;
        shares = assets;
        _mint(controller, shares);
    }
}
"""


def test_receiver_param_not_unauthorized_controller():
    # A `receiver` recipient is not an owner operand; compliant vaults must stay
    # quiet (pre-fix this raised a false unauthorized-controller).
    assert "unauthorized-controller" not in _shapes(RECEIVER_ONLY)


def test_controller_operand_still_flagged():
    # Dropping `receiver` must not weaken the real controller/owner positive.
    assert "unauthorized-controller" in _shapes(CONTROLLER_UNAUTH)


def test_price_at_claim_suppressed_when_convert_overridden():
    # A local convertToShares override can fix the rate at request time, so a
    # call to it is not by itself live pricing.
    assert "price-at-claim" not in _shapes(OVERRIDE_PRICE)


def test_price_at_claim_live_global_still_flags_when_overridden():
    # totalSupply()/totalAssets() cannot be overridden to a request-time rate, so
    # they remain a live-pricing signal even when convertTo* is overridden.
    assert "price-at-claim" in _shapes(OVERRIDE_BUT_GLOBAL)


def test_price_at_claim_fires_when_override_reads_live_global():
    # #1894 regression: an override whose own body reads totalSupply()/
    # totalAssets() is itself live pricing, so a claim that delegates to it must
    # still fire. The pre-fix file-wide override flag downgraded to a global-only
    # regex on the (globals-free) claim body and produced ZERO findings — a
    # fix-introduced false negative. The suppression must key on whether the
    # override body reads a live global, not merely on the override's presence.
    assert "price-at-claim" in _shapes(LIVE_OVERRIDE)


def test_price_at_claim_inline_live_pricing_baseline():
    # Isolation control (B): the same live pricing inlined into the claim body
    # (no override) is the plain baseline and must always fire.
    assert "price-at-claim" in _shapes(LIVE_INLINE)


def test_price_at_claim_is_advisory_confidence():
    findings = scan_findings([("V.sol", BAD)])
    price = [f for f in findings if f.detector == "price-at-claim"]
    assert price and all(f.confidence == "low" for f in price)


def test_comment_isoperator_does_not_suppress_auth():
    # An isOperator token only in a comment must not suppress the auth check
    # (comments are stripped before matching).
    assert "unauthorized-controller" in _shapes(COMMENT_AUTH)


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
