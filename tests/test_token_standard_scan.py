"""Golden fixtures and wiring tests for the token-standard-scan pass.

Covers taxonomy rows 6.17 (ERC-6909 operator/allowance model), 6.18 (ERC-2981
royalty assumed enforced / unbounded) and 6.19 (ERC-4907 rental expiry).
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.token_standard_scan import (
    find_token_standard_issues,
)

# ── 6.17 ERC-6909 ──────────────────────────────────────────────────────

# Bad: transferFrom authorizes only on the over-broad operator grant and never
# consults a per-id allowance — an operator can move any id.
BAD_6909_OPERATOR_ONLY = """
contract Claim6909 {
    mapping(address => mapping(address => bool)) public isOperator;
    mapping(address => mapping(uint256 => uint256)) public balanceOf;
    function setOperator(address op, bool ok) external { isOperator[msg.sender][op] = ok; }
    function transferFrom(address sender, address receiver, uint256 id, uint256 amount)
        public returns (bool)
    {
        require(msg.sender == sender || isOperator[sender][msg.sender], "not authorized");
        balanceOf[sender][id] -= amount;
        balanceOf[receiver][id] += amount;
        return true;
    }
}
"""

# Bad: transferFrom reads a per-id allowance but never spends/decrements it —
# the allowance is confused with an operator flag and reusable without limit.
BAD_6909_ALLOWANCE_NOT_SPENT = """
contract Claim6909Allow {
    mapping(address => mapping(address => bool)) public isOperator;
    mapping(address => mapping(address => mapping(uint256 => uint256))) public allowance;
    mapping(address => mapping(uint256 => uint256)) public balanceOf;
    function transferFrom(address sender, address receiver, uint256 id, uint256 amount)
        public returns (bool)
    {
        if (msg.sender != sender && !isOperator[sender][msg.sender]) {
            require(allowance[sender][msg.sender][id] >= amount, "insufficient allowance");
        }
        balanceOf[sender][id] -= amount;
        balanceOf[receiver][id] += amount;
        return true;
    }
}
"""

# Good: checks operator, and when not an operator spends the per-id allowance.
GOOD_6909 = """
contract Claim6909Safe {
    mapping(address => mapping(address => bool)) public isOperator;
    mapping(address => mapping(address => mapping(uint256 => uint256))) public allowance;
    mapping(address => mapping(uint256 => uint256)) public balanceOf;
    function transferFrom(address sender, address receiver, uint256 id, uint256 amount)
        public returns (bool)
    {
        if (msg.sender != sender && !isOperator[sender][msg.sender]) {
            uint256 allowed = allowance[sender][msg.sender][id];
            if (allowed != type(uint256).max) {
                allowance[sender][msg.sender][id] = allowed - amount;
            }
        }
        balanceOf[sender][id] -= amount;
        balanceOf[receiver][id] += amount;
        return true;
    }
}
"""

# ── 6.18 ERC-2981 ──────────────────────────────────────────────────────

# Bad: royaltyInfo returns a flat amount not derived from (or bounded by) salePrice.
BAD_2981_UNBOUNDED = """
contract Nft2981 {
    address public royaltyReceiver;
    uint256 public flatFee;
    function royaltyInfo(uint256 tokenId, uint256 salePrice)
        external view returns (address, uint256)
    {
        return (royaltyReceiver, flatFee);
    }
}
"""

# Bad: a marketplace reads royaltyInfo and pays out the returned amount with no
# royaltyAmount <= salePrice bound (treats advisory metadata as an enforced value).
BAD_2981_PAYOUT_UNBOUNDED = """
contract Marketplace2981 {
    address public seller;
    function buy(address nft, uint256 tokenId, uint256 salePrice) external payable {
        (address receiver, uint256 royaltyAmount) =
            IERC2981(nft).royaltyInfo(tokenId, salePrice);
        payable(receiver).transfer(royaltyAmount);
        payable(seller).transfer(salePrice - royaltyAmount);
    }
}
"""

# Good impl: royalty is a percentage of salePrice.
GOOD_2981_IMPL = """
contract Nft2981Safe {
    address public royaltyReceiver;
    uint256 public royaltyBps;
    function royaltyInfo(uint256 tokenId, uint256 salePrice)
        external view returns (address, uint256)
    {
        uint256 amount = (salePrice * royaltyBps) / 10000;
        return (royaltyReceiver, amount);
    }
}
"""

# Good consumer: bounds the royalty at the sale price before paying out.
GOOD_2981_CONSUMER = """
contract Marketplace2981Safe {
    address public seller;
    function buy(address nft, uint256 tokenId, uint256 salePrice) external payable {
        (address receiver, uint256 royaltyAmount) =
            IERC2981(nft).royaltyInfo(tokenId, salePrice);
        require(royaltyAmount <= salePrice, "royalty exceeds price");
        payable(receiver).transfer(royaltyAmount);
        payable(seller).transfer(salePrice - royaltyAmount);
    }
}
"""

# ── 6.19 ERC-4907 ──────────────────────────────────────────────────────

# Bad: userOf returns the stored user without checking expiry.
BAD_4907_USEROF = """
contract Rental4907 {
    struct UserInfo { address user; uint64 expires; }
    mapping(uint256 => UserInfo) internal _users;
    function userOf(uint256 tokenId) public view returns (address) {
        return _users[tokenId].user;
    }
    function setUser(uint256 tokenId, address user, uint64 expires) public {
        require(_isApprovedOrOwner(msg.sender, tokenId), "not owner");
        _users[tokenId].user = user;
        _users[tokenId].expires = expires;
    }
}
"""

# Bad: setUser assigns the rental user with no owner/approved gate.
BAD_4907_SETUSER = """
contract Rental4907Setter {
    struct UserInfo { address user; uint64 expires; }
    mapping(uint256 => UserInfo) internal _users;
    function userOf(uint256 tokenId) public view returns (address) {
        if (uint256(_users[tokenId].expires) >= block.timestamp) {
            return _users[tokenId].user;
        }
        return address(0);
    }
    function setUser(uint256 tokenId, address user, uint64 expires) public {
        UserInfo storage info = _users[tokenId];
        info.user = user;
        info.expires = expires;
    }
}
"""

# Good: userOf honours expiry and setUser gates on owner/approved.
GOOD_4907 = """
contract Rental4907Safe {
    struct UserInfo { address user; uint64 expires; }
    mapping(uint256 => UserInfo) internal _users;
    function userOf(uint256 tokenId) public view returns (address) {
        if (uint256(_users[tokenId].expires) >= block.timestamp) {
            return _users[tokenId].user;
        }
        return address(0);
    }
    function setUser(uint256 tokenId, address user, uint64 expires) public {
        require(_isApprovedOrOwner(msg.sender, tokenId), "not owner nor approved");
        UserInfo storage info = _users[tokenId];
        info.user = user;
        info.expires = expires;
    }
}
"""

# A plain ERC-20 that references none of the three standards' surfaces — must be
# ignored entirely (its transferFrom carries an allowance but no operator model).
NOT_TOKEN_STANDARD = """
contract Erc20 {
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public balanceOf;
    function transferFrom(address from, address to, uint256 amount) public returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_token_standard_issues([("C.sol", src)])}


# -- 6.17 -------------------------------------------------------------------

def test_erc6909_operator_only_auth_flagged():
    assert "erc6909-operator-only-auth" in _shapes(BAD_6909_OPERATOR_ONLY)


def test_erc6909_allowance_not_spent_flagged():
    assert "erc6909-allowance-not-spent" in _shapes(BAD_6909_ALLOWANCE_NOT_SPENT)


def test_erc6909_good_quiet():
    assert _shapes(GOOD_6909) == set()


# -- 6.18 -------------------------------------------------------------------

def test_erc2981_royalty_unbounded_flagged():
    assert "erc2981-royalty-unbounded" in _shapes(BAD_2981_UNBOUNDED)


def test_erc2981_royalty_payout_unbounded_flagged():
    assert "erc2981-royalty-payout-unbounded" in _shapes(BAD_2981_PAYOUT_UNBOUNDED)


def test_erc2981_good_impl_quiet():
    assert _shapes(GOOD_2981_IMPL) == set()


def test_erc2981_good_consumer_quiet():
    assert _shapes(GOOD_2981_CONSUMER) == set()


# -- 6.19 -------------------------------------------------------------------

def test_erc4907_userof_ignores_expiry_flagged():
    assert "erc4907-userof-ignores-expiry" in _shapes(BAD_4907_USEROF)


def test_erc4907_setuser_no_owner_gate_flagged():
    assert "erc4907-setuser-no-owner-gate" in _shapes(BAD_4907_SETUSER)


def test_erc4907_good_quiet():
    assert _shapes(GOOD_4907) == set()


# -- scoping ----------------------------------------------------------------

def test_non_token_standard_ignored():
    assert _shapes(NOT_TOKEN_STANDARD) == set()


# -- wiring ------------------------------------------------------------------

def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Rental.sol").write_text(BAD_4907_SETUSER)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "token-standard-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "token-standard-scan")
    assert any(
        f["detector"] == "erc4907-setuser-no-owner-gate" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import token_standard_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(token_standard_scan(str(repo), str(out)))
    assert any(r["tool"] == "token-standard-scan" for r in payload["runs"])


# -- regression: comment/string stripping (ERC-6909 classification) ----------

def _issues(src: str):
    return find_token_standard_issues([("C.sol", src)])


# Bad (operator-only), but a comment mentions "allowance". Without stripping,
# the raw substring test sets has_allowance=True and mis-classifies this as
# erc6909-allowance-not-spent instead of the true erc6909-operator-only-auth.
BAD_6909_OPERATOR_ONLY_ALLOWANCE_COMMENT = """
contract Claim6909Cmt {
    mapping(address => mapping(address => bool)) public isOperator;
    mapping(address => mapping(uint256 => uint256)) public balanceOf;
    function setOperator(address op, bool ok) external { isOperator[msg.sender][op] = ok; }
    function transferFrom(address sender, address receiver, uint256 id, uint256 amount)
        public returns (bool)
    {
        // this operator model deliberately ignores any per-id allowance
        require(msg.sender == sender || isOperator[sender][msg.sender], "not authorized");
        balanceOf[sender][id] -= amount;
        balanceOf[receiver][id] += amount;
        return true;
    }
}
"""


def test_erc6909_comment_allowance_does_not_flip_classification():
    shapes = {i.shape for i in _issues(BAD_6909_OPERATOR_ONLY_ALLOWANCE_COMMENT)}
    # The comment's "allowance" must be stripped: the true shape is operator-only.
    assert "erc6909-operator-only-auth" in shapes
    assert "erc6909-allowance-not-spent" not in shapes


# -- regression: multi-line signature line accuracy (ERC-2981 payout) --------

# The royaltyInfo call is on source line 10; a multi-line signature separates it
# from the `function` keyword on line 4. The reported line must span the sig.
MULTILINE_PAYOUT = """
contract MarketMultiline {
    address public seller;
    function buyWithRoyalty(
        address nft,
        uint256 tokenId,
        uint256 salePrice
    ) external payable {
        (address receiver, uint256 royaltyAmount) =
            IERC2981(nft).royaltyInfo(tokenId, salePrice);
        payable(receiver).transfer(royaltyAmount);
        payable(seller).transfer(salePrice - royaltyAmount);
    }
}
"""


def test_erc2981_payout_line_spans_multiline_signature():
    payout = [i for i in _issues(MULTILINE_PAYOUT)
              if i.shape == "erc2981-royalty-payout-unbounded"]
    assert len(payout) == 1
    assert payout[0].line == 10


# -- regression: _BOUND_RE only counts a bound on the royalty amount ---------

# An unrelated `<=` (a deadline guard) must not suppress the unbounded payout.
BAD_2981_PAYOUT_UNRELATED_BOUND = """
contract MarketDeadline {
    address public seller;
    function buy(address nft, uint256 tokenId, uint256 salePrice, uint256 deadline)
        external payable
    {
        require(block.timestamp <= deadline, "expired");
        (address receiver, uint256 royaltyAmount) =
            IERC2981(nft).royaltyInfo(tokenId, salePrice);
        payable(receiver).transfer(royaltyAmount);
        payable(seller).transfer(salePrice - royaltyAmount);
    }
}
"""


def test_erc2981_unrelated_bound_still_flags_payout():
    assert "erc2981-royalty-payout-unbounded" in _shapes(
        BAD_2981_PAYOUT_UNRELATED_BOUND)


# -- regression: custom modifier is recognised as an owner gate (ERC-4907) ---

# setUser gates via a custom `onlyManager` modifier (no body-level owner check).
# The old owner-gate regex only searched the body, so this false-positived.
GOOD_4907_CUSTOM_MODIFIER = """
contract Rental4907CustomMod {
    struct UserInfo { address user; uint64 expires; }
    mapping(uint256 => UserInfo) internal _users;
    address public manager;
    modifier onlyManager() {
        require(msg.sender == manager, "not manager");
        _;
    }
    function userOf(uint256 tokenId) public view returns (address) {
        if (uint256(_users[tokenId].expires) >= block.timestamp) {
            return _users[tokenId].user;
        }
        return address(0);
    }
    function setUser(uint256 tokenId, address user, uint64 expires)
        public
        onlyManager
    {
        UserInfo storage info = _users[tokenId];
        info.user = user;
        info.expires = expires;
    }
}
"""


def test_erc4907_custom_modifier_gate_quiet():
    shapes = _shapes(GOOD_4907_CUSTOM_MODIFIER)
    assert "erc4907-setuser-no-owner-gate" not in shapes
    assert shapes == set()


# A bare `override` (not a real gate) must NOT suppress the missing-gate finding.
BAD_4907_SETUSER_OVERRIDE_ONLY = """
contract Rental4907Override {
    struct UserInfo { address user; uint64 expires; }
    mapping(uint256 => UserInfo) internal _users;
    function userOf(uint256 tokenId) public view returns (address) {
        if (uint256(_users[tokenId].expires) >= block.timestamp) {
            return _users[tokenId].user;
        }
        return address(0);
    }
    function setUser(uint256 tokenId, address user, uint64 expires)
        public
        override(IERC4907)
    {
        UserInfo storage info = _users[tokenId];
        info.user = user;
        info.expires = expires;
    }
}
"""


def test_erc4907_override_only_still_flags_missing_gate():
    assert "erc4907-setuser-no-owner-gate" in _shapes(
        BAD_4907_SETUSER_OVERRIDE_ONLY)
