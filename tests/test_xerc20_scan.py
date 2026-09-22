"""Golden fixtures and wiring tests for the ERC-7281/7802 xerc20-scan pass."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.xerc20_scan import find_xerc20_issues

# Bad: mint consumes no per-bridge rate limit, and crosschainMint has no caller
# authorisation.
BAD = """
contract BadXERC20 is IXERC20 {
    mapping(address => uint256) public mintingLimit;

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function crosschainMint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
"""

# Good: mint consumes the minter limit; crosschainMint gates on the bridge.
GOOD = """
contract GoodXERC20 is IXERC20 {
    mapping(address => uint256) public mintingLimit;
    address public immutable BRIDGE;

    function mint(address to, uint256 amount) external {
        _useMinterLimits(msg.sender, amount);
        _mint(to, amount);
    }

    function crosschainMint(address to, uint256 amount) external {
        require(msg.sender == BRIDGE, "not bridge");
        _mint(to, amount);
    }
}
"""

# Not an xERC20 / ERC-7802 token at all.
NOT_XERC20 = """
contract PlainToken {
    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_xerc20_issues([("T.sol", src)])}


def test_mint_no_rate_limit_flagged():
    assert "xerc20-mint-no-rate-limit" in _shapes(BAD)


def test_crosschain_unauthorized_flagged():
    assert "erc7802-crosschain-unauthorized" in _shapes(BAD)


def test_good_xerc20_quiet():
    assert _shapes(GOOD) == set()


def test_non_xerc20_ignored():
    assert _shapes(NOT_XERC20) == set()


# --- regression: the bare `\blimit` alternative / no comment stripping (#1891) --

# A comment mentioning "limit" must NOT be read as real rate-limit consumption
# (the reproduction from the finding).
LIMIT_IN_COMMENT = """
contract CommentXERC20 is IXERC20 {
    function mint(address to, uint256 amount) external {
        // supply limit is enforced off-chain
        _mint(to, amount);
    }
}
"""

# An unrelated identifier that happens to start with "limit" must NOT suppress
# the finding (the old `\blimit` alternative matched "limitOrder").
LIMITORDER_IDENT = """
contract LimitOrderXERC20 is IXERC20 {
    function mint(address to, uint256 amount) external {
        uint256 limitOrder = 5;
        _mint(to, amount);
    }
}
"""

# A revert string mentioning "limit" must NOT suppress the finding.
LIMIT_REVERT_STRING = """
contract RevertXERC20 is IXERC20 {
    function mint(address to, uint256 amount) external {
        require(amount > 0, "exceeds limit");
        _mint(to, amount);
    }
}
"""

# A *real* limit-API token appearing only in a comment must NOT credit the
# function with consuming the per-bridge limit (needs comment stripping).
LIMIT_TOKEN_IN_COMMENT = """
contract TodoXERC20 is IXERC20 {
    function mint(address to, uint256 amount) external {
        // TODO: call mintingCurrentLimitOf(msg.sender) and decrement it
        _mint(to, amount);
    }
}
"""

# A real limit-API token appearing only in a string literal must NOT credit the
# function either (needs string stripping).
LIMIT_TOKEN_IN_STRING = """
contract StringXERC20 is IXERC20 {
    function mint(address to, uint256 amount) external {
        emit Log("mintingCurrentLimitOf");
        _mint(to, amount);
    }
}
"""

# An auth token appearing only in a comment must NOT credit the crosschain fn
# with a caller-authorisation gate (needs comment stripping).
CROSSCHAIN_AUTH_IN_COMMENT = """
contract CommentBridgeXERC20 is IXERC20 {
    function crosschainMint(address to, uint256 amount) external {
        // onlyBridge should guard this but does not
        _mint(to, amount);
    }
}
"""


def test_limit_in_comment_still_flagged():
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMIT_IN_COMMENT)


def test_limitorder_identifier_still_flagged():
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMITORDER_IDENT)


def test_limit_revert_string_still_flagged():
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMIT_REVERT_STRING)


def test_limit_token_in_comment_not_credited():
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMIT_TOKEN_IN_COMMENT)


def test_limit_token_in_string_not_credited():
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMIT_TOKEN_IN_STRING)


def test_crosschain_auth_in_comment_still_flagged():
    assert "erc7802-crosschain-unauthorized" in _shapes(CROSSCHAIN_AUTH_IN_COMMENT)


def test_real_limit_consumption_still_quiet():
    # Guard against over-stripping: genuine `mintingCurrentLimitOf` in code still
    # credits the function.
    src = """
    contract RealLimit is IXERC20 {
        function mint(address to, uint256 amount) external {
            require(amount <= mintingCurrentLimitOf(msg.sender), "over");
            _mint(to, amount);
        }
    }
    """
    assert "xerc20-mint-no-rate-limit" not in _shapes(src)


# --- regression: rate-limit check stopped at the mint/burn body (#2569) -------

# The canonical defi-wonderland XERC20 shape: `mint`/`burn` are one-line
# delegations and the per-bridge limit is consumed in `_mintWithCaller` /
# `_burnWithCaller`.
CANONICAL_XERC20 = """
contract XERC20 is IXERC20 {
    mapping(address => uint256) public mintingLimit;

    function mint(address _user, uint256 _amount) public {
        _mintWithCaller(msg.sender, _user, _amount);
    }

    function burn(address _user, uint256 _amount) public {
        _burnWithCaller(msg.sender, _user, _amount);
    }

    function _mintWithCaller(address _caller, address _user, uint256 _amount)
        internal
    {
        uint256 _currentLimit = mintingCurrentLimitOf(_caller);
        if (_currentLimit < _amount) revert IXERC20_NotHighEnoughLimits();
        _useMinterLimits(_caller, _amount);
        _mint(_user, _amount);
    }

    function _burnWithCaller(address _caller, address _user, uint256 _amount)
        internal
    {
        uint256 _currentLimit = burningCurrentLimitOf(_caller);
        if (_currentLimit < _amount) revert IXERC20_NotHighEnoughLimits();
        _useBurnerLimits(_caller, _amount);
        _burn(_user, _amount);
    }
}
"""

# The file *defines* the limit API but `mint` never reaches it — the real bug the
# detector is for, and the case a "does the file mention the limit API?" fix
# would wrongly silence.
LIMIT_API_UNREACHABLE = """
contract LooseXERC20 is IXERC20 {
    mapping(address => uint256) public mintingLimit;

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function _useMinterLimits(address _bridge, uint256 _amount) internal {
        mintingLimit[_bridge] -= _amount;
    }
}
"""

# Mutually recursive helpers on the call path — the closure walk must terminate.
MUTUAL_RECURSION = """
contract RecursiveXERC20 is IXERC20 {
    mapping(address => uint256) public mintingLimit;

    function mint(address to, uint256 amount) external {
        _a(to, amount);
    }

    function _a(address to, uint256 amount) internal {
        _b(to, amount);
    }

    function _b(address to, uint256 amount) internal {
        _a(to, amount);
        _mint(to, amount);
    }
}
"""


def test_canonical_xerc20_delegation_quiet():
    # `mint`/`burn` that delegate the per-bridge limit consumption to
    # `_mintWithCaller` / `_burnWithCaller` were flagged HIGH because only the
    # entry-point body was searched — the canonical xERC20 reference
    # implementation scored two false positives, the most expensive kind of noise
    # for an auditor triaging a real bridge token. (#2569)
    assert "xerc20-mint-no-rate-limit" not in _shapes(CANONICAL_XERC20)


def test_limit_api_defined_but_not_called_still_flagged():
    # Following the call graph must not degrade into "the file mentions the limit
    # API somewhere": a `mint` that never reaches `_useMinterLimits` mints
    # unbounded unbacked supply and must still fire. (#2569)
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMIT_API_UNREACHABLE)


def test_mutually_recursive_helpers_terminate():
    # The intra-file call-closure walk must terminate on self / mutual recursion
    # and still report the missing rate limit. (#2569)
    assert "xerc20-mint-no-rate-limit" in _shapes(MUTUAL_RECURSION)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Token.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "xerc20-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "xerc20-scan")
    assert any(
        f["detector"] == "erc7802-crosschain-unauthorized"
        for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import xerc20_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(xerc20_scan(str(repo), str(out)))
    assert any(r["tool"] == "xerc20-scan" for r in payload["runs"])


# --- regression: closed modifier allowlist read a gated fn as unguarded (#3711)

# The reproduction: the caller gate is a PROJECT-NAMED modifier, so no
# alternative in `_AUTH_RE` matches, and the `require(msg.sender == …)` that
# would match the first one lives in the modifier's body — not in the function's.
PROJECT_NAMED_MODIFIER = """
contract TetherTokenOFTExtension is TetherTokenV2, IERC7802 {
    address public oftContract;

    modifier onlyAuthorizedSender() {
        require(msg.sender == oftContract, "Only OFT can call");
        _;
    }

    function crosschainMint(address _destination, uint256 _amount)
        public override onlyAuthorizedSender
    {
        _mint(_destination, _amount);
    }

    function crosschainBurn(address _from, uint256 _amount)
        public override onlyAuthorizedSender
    {
        _burn(_from, _amount);
    }
}
"""

# The gate is delegated one further hop: the modifier calls an internal helper.
MODIFIER_CALLS_HELPER = """
contract HopXERC20 is IERC7802 {
    address public bridgeAddr;

    modifier authorized() {
        _assertBridge();
        _;
    }

    function _assertBridge() internal view {
        require(msg.sender == bridgeAddr, "not bridge");
    }

    function crosschainMint(address to, uint256 amount)
        external authorized
    {
        _mint(to, amount);
    }
}
"""

# An UNRELATED modifier is not a caller gate. Widening `_AUTH_RE` with a generic
# `only\\w+` would silence this — the finding the detector exists for.
UNRELATED_MODIFIER = """
contract PausableXERC20 is IERC7802 {
    bool public active;

    modifier onlyWhenActive() {
        require(active, "paused");
        _;
    }

    function crosschainMint(address to, uint256 amount)
        external onlyWhenActive
    {
        _mint(to, amount);
    }
}
"""

# The applied modifier is defined in a base contract in ANOTHER file, so its body
# — where the gate would be — is unreadable here.
INHERITED_MODIFIER = """
contract DerivedXERC20 is IERC7802, BridgeAuth {
    function crosschainMint(address to, uint256 amount)
        external onlyMinter
    {
        _mint(to, amount);
    }
}
"""


def test_project_named_modifier_not_flagged():
    # `onlyAuthorizedSender` is in none of `_AUTH_RE`'s alternatives, and the
    # `require(msg.sender == oftContract)` is in the MODIFIER's body, so
    # searching only the function text reported both functions HIGH/HIGH as
    # "anyone can mint or burn the token" — on a pair that is gated exactly as
    # the detector's own recommendation prescribes. (#3711)
    assert _shapes(PROJECT_NAMED_MODIFIER) == set()


def test_gate_behind_modifier_helper_not_flagged():
    # The resolved modifier body is walked through the call closure too, so a
    # gate one hop further out (`authorized` -> `_assertBridge`) still clears.
    assert _shapes(MODIFIER_CALLS_HELPER) == set()


def test_unrelated_modifier_still_flagged():
    # Resolving modifier bodies must not degrade into "the function carries some
    # modifier": `onlyWhenActive` gates on protocol state, not on the caller, so
    # anyone can still mint. A generic `only\\w+` alternative — the tempting
    # one-line "fix" — would suppress this. (#3711)
    assert "erc7802-crosschain-unauthorized" in _shapes(UNRELATED_MODIFIER)


def test_unresolvable_modifier_is_undecided_not_reported():
    # A modifier defined in a base contract in another file carries a guard this
    # pass cannot read. Calling that unguarded is the false positive above;
    # dropping it silently hides a real one. It is recorded as undecided, at
    # low/low, naming the modifier to read. (#3711)
    shapes = _shapes(INHERITED_MODIFIER)
    assert shapes == {"erc7802-crosschain-auth-undecided"}
    issue = next(
        i for i in find_xerc20_issues([("T.sol", INHERITED_MODIFIER)])
        if i.shape == "erc7802-crosschain-auth-undecided")
    assert "onlyMinter" in issue.rationale


def test_undecided_severity_is_low():
    from audit_core.phases.p3_automated_triage.xerc20_scan import scan_findings

    found = scan_findings([("T.sol", INHERITED_MODIFIER)])
    row = next(
        f for f in found if f.detector == "erc7802-crosschain-auth-undecided")
    assert (row.severity, row.confidence) == ("low", "low")
