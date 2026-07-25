"""Golden fixtures and wiring tests for the ERC-3009 erc3009-scan pass."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.erc3009_scan import find_erc3009_issues

# Bad: an integrator submits transferWithAuthorization with no try/catch —
# front-runnable griefing.
BAD_INTEGRATOR = """
contract Vault {
    function deposit(
        address token, address from, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        IERC3009(token).transferWithAuthorization(
            from, address(this), value, validAfter, validBefore, nonce, v, r, s);
        _credit(from, value);
    }
}
"""

# Bad: an ERC-3009 implementation that neither consumes the nonce nor checks the
# validity window.
BAD_IMPL = """
contract Token3009 {
    function transferWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        address signer = ecrecover(_digest(from, to, value), v, r, s);
        require(signer == from, "bad sig");
        _transfer(from, to, value);
    }
}
"""

# Good integrator: uses receiveWithAuthorization (msg.sender-bound).
GOOD_INTEGRATOR = """
contract VaultSafe {
    function deposit(
        address token, address from, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        IERC3009(token).receiveWithAuthorization(
            from, address(this), value, validAfter, validBefore, nonce, v, r, s);
        _credit(from, value);
    }
}
"""

# Good implementation: consumes the nonce and enforces the window.
GOOD_IMPL = """
contract Token3009Safe {
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    function transferWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter, "not yet valid");
        require(block.timestamp < validBefore, "expired");
        require(!authorizationState[from][nonce], "auth used");
        authorizationState[from][nonce] = true;
        address signer = ecrecover(_digest(from, to, value), v, r, s);
        require(signer == from, "bad sig");
        _transfer(from, to, value);
    }
}
"""

# Bad integrator whose body mentions entryPoint / registry — the substring "try"
# inside those words must not be mistaken for a real try/catch. (#1071)
BAD_INTEGRATOR_ENTRYPOINT = """
contract Relayer {
    address public entryPoint;
    address public registry;
    function relay(
        address token, address from, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        require(msg.sender == entryPoint, "only entryPoint");
        IERC3009(token).transferWithAuthorization(
            from, address(this), value, validAfter, validBefore, nonce, v, r, s);
    }
}
"""

# Good integrator that wraps the relay in a real try/catch.
GOOD_INTEGRATOR_TRYCATCH = """
contract VaultTry {
    function deposit(
        address token, address from, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        try IERC3009(token).transferWithAuthorization(
            from, address(this), value, validAfter, validBefore, nonce, v, r, s
        ) {
            _credit(from, value);
        } catch {
            revert("relay failed");
        }
    }
}
"""

# Not an ERC-3009 contract at all.
NOT_3009 = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""

# Good implementation using the pre-0.7 `now` alias (canonical USDC /
# FiatTokenV2, solc 0.6) for the validity window — must not raise
# missing-validity-window. (#1076)
GOOD_IMPL_NOW = """
contract FiatTokenV2 {
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    function transferWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        require(now > validAfter, "not yet valid");
        require(now < validBefore, "expired");
        require(!authorizationState[from][nonce], "auth used");
        authorizationState[from][nonce] = true;
        address signer = ecrecover(_digest(from, to, value), v, r, s);
        require(signer == from, "bad sig");
        _transfer(from, to, value);
    }
}
"""


# Bad impl: consumes the nonce but never checks the validity window; a NatSpec
# comment contains the English word "now", which the raw \bnow\b alias matched —
# suppressing erc3009-missing-validity-window until comments are stripped. (#1888)
BAD_IMPL_NOW_IN_COMMENT = """
contract Token3009NowComment {
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    function transferWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        // once submitted the authorization is now valid and permanent
        require(!authorizationState[from][nonce], "auth used");
        authorizationState[from][nonce] = true;
        address signer = ecrecover(_digest(from, to, value), v, r, s);
        require(signer == from, "bad sig");
        _transfer(from, to, value);
    }
}
"""

# Bad impl: enforces the window but never consumes the nonce; a comment mentions
# authorizationState / nonces[, which the raw _NONCE_CONSUME_RE matched —
# suppressing erc3009-auth-not-consumed until comments are stripped. (#1888)
BAD_IMPL_AUTHSTATE_IN_COMMENT = """
contract Token3009AuthComment {
    function transferWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        // a production token would record authorizationState / nonces[nonce] here
        require(block.timestamp > validAfter, "not yet valid");
        require(block.timestamp < validBefore, "expired");
        address signer = ecrecover(_digest(from, to, value), v, r, s);
        require(signer == from, "bad sig");
        _transfer(from, to, value);
    }
}
"""



# The canonical ERC-3009 layering (Circle's stablecoin-evm): the public entry
# points in FiatTokenV2.sol do nothing but forward to the EIP3009 base, which is
# where the window check and the nonce consumption actually live. (#2570)
FIAT_TOKEN_WRAPPER = """
contract FiatTokenV2 is EIP3009 {
    function transferWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external whenNotPaused notBlacklisted(from) notBlacklisted(to) {
        _transferWithAuthorization(
            from, to, value, validAfter, validBefore, nonce, v, r, s);
    }

    function receiveWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external whenNotPaused notBlacklisted(from) notBlacklisted(to) {
        _receiveWithAuthorization(
            from, to, value, validAfter, validBefore, nonce, v, r, s);
    }
}
"""

EIP3009_BASE = """
contract EIP3009 {
    mapping(address => mapping(bytes32 => bool)) private _authorizationStates;

    function _transferWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) internal {
        _requireValidAuthorization(from, nonce, validAfter, validBefore);
        _requireValidSignature(from, _digest(from, to, value), v, r, s);
        _markAuthorizationAsUsed(from, nonce);
        _transfer(from, to, value);
    }

    function _receiveWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) internal {
        require(to == msg.sender, "caller must be the payee");
        _requireValidAuthorization(from, nonce, validAfter, validBefore);
        _requireValidSignature(from, _digest(from, to, value), v, r, s);
        _markAuthorizationAsUsed(from, nonce);
        _transfer(from, to, value);
    }

    function _requireValidAuthorization(
        address authorizer, bytes32 nonce,
        uint256 validAfter, uint256 validBefore
    ) private view {
        require(now > validAfter, "authorization is not yet valid");
        require(now < validBefore, "authorization is expired");
        require(!_authorizationStates[authorizer][nonce], "authorization is used");
    }

    function _markAuthorizationAsUsed(address authorizer, bytes32 nonce) private {
        _authorizationStates[authorizer][nonce] = true;
    }
}
"""

# The same wrapper shape, but the base it forwards into never checks the window
# and never consumes the nonce — the delegation must not blanket-suppress. (#2570)
THIN_WRAPPER = """
contract Token3009Wrapper is EIP3009Bad {
    function transferWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        _transferWithAuthorization(
            from, to, value, validAfter, validBefore, nonce, v, r, s);
    }
}
"""

EIP3009_BASE_UNGUARDED = """
contract EIP3009Bad {
    function _transferWithAuthorization(
        address from, address to, uint256 value,
        uint256 validAfter, uint256 validBefore, bytes32 nonce,
        uint8 v, bytes32 r, bytes32 s
    ) internal {
        address signer = ecrecover(_digest(from, to, value), v, r, s);
        require(signer == from, "bad sig");
        _transfer(from, to, value);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_erc3009_issues([("C.sol", src)])}


def _multi_shapes(*srcs: str) -> set[str]:
    return {i.shape for i in find_erc3009_issues(
        [(f"C{n}.sol", s) for n, s in enumerate(srcs)])}


def test_transferwithauth_frontrunnable_flagged():
    assert "erc3009-transferwithauth-frontrunnable" in _shapes(BAD_INTEGRATOR)


def test_auth_not_consumed_flagged():
    assert "erc3009-auth-not-consumed" in _shapes(BAD_IMPL)


def test_missing_validity_window_flagged():
    assert "erc3009-missing-validity-window" in _shapes(BAD_IMPL)


def test_now_alias_satisfies_validity_window():
    # #1076: USDC (FiatTokenV2, solc 0.6) enforces the window via the `now`
    # alias, not block.timestamp — it must not be flagged as missing.
    assert "erc3009-missing-validity-window" not in _shapes(GOOD_IMPL_NOW)


def test_now_in_comment_still_flags_missing_window():
    # #1888: the English word "now" in a NatSpec comment must not satisfy the
    # `\bnow\b` validity alias — the impl still never checks the window.
    shapes = _shapes(BAD_IMPL_NOW_IN_COMMENT)
    assert "erc3009-missing-validity-window" in shapes
    # the mapping write is real code, so the nonce IS consumed here.
    assert "erc3009-auth-not-consumed" not in shapes


def test_authstate_in_comment_still_flags_not_consumed():
    # #1888: a comment mentioning authorizationState / nonces[ must not satisfy
    # the nonce-consume check — the impl still never records the used auth.
    shapes = _shapes(BAD_IMPL_AUTHSTATE_IN_COMMENT)
    assert "erc3009-auth-not-consumed" in shapes
    # block.timestamp is real code, so the window IS enforced here.
    assert "erc3009-missing-validity-window" not in shapes


def test_good_integrator_quiet():
    assert _shapes(GOOD_INTEGRATOR) == set()


def test_entrypoint_substring_not_trycatch():
    # #1071: "try" inside entryPoint/registry must not suppress the detector.
    assert "erc3009-transferwithauth-frontrunnable" in _shapes(
        BAD_INTEGRATOR_ENTRYPOINT)


def test_real_trycatch_quiet():
    # A genuine try/catch around the relay is not front-runnable griefing.
    assert "erc3009-transferwithauth-frontrunnable" not in _shapes(
        GOOD_INTEGRATOR_TRYCATCH)


def test_good_impl_quiet():
    assert _shapes(GOOD_IMPL) == set()


def test_non_3009_ignored():
    assert _shapes(NOT_3009) == set()


def test_delegating_entry_point_sees_the_base_implementation():
    # #2570: both absence checks read only the named entry point's own body, so
    # the canonical ERC-3009 token — Circle's FiatTokenV2 (USDC), whose entry
    # points just forward to the EIP3009 base that holds
    # _requireValidAuthorization / _markAuthorizationAsUsed — was reported four
    # times (auth-not-consumed HIGH + missing-validity-window on each of
    # transferWithAuthorization and receiveWithAuthorization). Four false alarms
    # on the most canonical implementation there is.
    assert _multi_shapes(FIAT_TOKEN_WRAPPER, EIP3009_BASE) == set()


def test_wrapper_without_its_base_withholds_absence_checks():
    # #2570: when only the wrapper is in the scanned sources the implementation
    # it forwards to is invisible, so neither absence can be established —
    # withhold rather than mint two findings off code we never saw.
    assert _shapes(FIAT_TOKEN_WRAPPER) == set()


def test_delegation_to_an_unguarded_base_still_flagged():
    # #2570: following the delegation must not blanket-suppress — an entry point
    # forwarding into a base that never consumes the nonce nor checks the window
    # is still the replayable, never-expiring authorization the auditor wants.
    shapes = _multi_shapes(THIN_WRAPPER, EIP3009_BASE_UNGUARDED)
    assert "erc3009-auth-not-consumed" in shapes
    assert "erc3009-missing-validity-window" in shapes


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(BAD_INTEGRATOR)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "erc3009-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "erc3009-scan")
    assert any(
        f["detector"] == "erc3009-transferwithauth-frontrunnable"
        for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import erc3009_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(erc3009_scan(str(repo), str(out)))
    assert any(r["tool"] == "erc3009-scan" for r in payload["runs"])
