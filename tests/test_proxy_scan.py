"""Tests for the upgradeability / proxy-safety detector (proxy_scan, #1871).

Regression coverage for the Phase-3 review sweep:

* Medium (false-negative): an ``_authorizeUpgrade`` whose body only holds a bare
  ``require(...)`` or a lone ``msg.sender`` reference is *not* access control, so
  the ``unprotected-upgrade-authorization`` finding must still fire; a real auth
  token (``onlyOwner`` / ``_checkOwner`` / ``owner()`` / ``_checkRole`` …) must
  keep it quiet.
* Medium (false-positive): comments/strings that mention ``delegatecall``,
  ``Initializable``/``initializer``, ``immutable`` or a state-var pattern must be
  stripped before matching, so a comment cannot manufacture a finding.
* Low (false-positive): a contract whose only declarations are ``constant`` /
  ``immutable`` (which occupy no proxy storage) must not be flagged
  ``missing-storage-gap``.
* Medium (false-positive): function locals and struct members are not proxy
  storage either — the state-var probe runs over body-stripped text, and an
  ERC-7201 namespaced-storage contract withholds the shape entirely (#2645).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.proxy_scan import (
    find_proxy_issues,
    fold_into_static_analysis,
    scan_findings,
)


def _shapes(src: str) -> list[str]:
    return [i.shape for i in find_proxy_issues([("C.sol", src)])]


# ── Medium · false-negative: over-permissive upgrade guard ──────────────────

AUTH_ONLY_REQUIRE = """
contract P is UUPSUpgradeable {
    function _authorizeUpgrade(address n) internal override {
        require(n != address(0), "zero");
    }
}
"""

AUTH_ONLY_MSGSENDER = """
contract P is UUPSUpgradeable {
    event AboutToUpgrade(address who, address impl);
    function _authorizeUpgrade(address n) internal override {
        emit AboutToUpgrade(msg.sender, n);
    }
}
"""

AUTH_EMPTY = """
contract P is UUPSUpgradeable {
    function _authorizeUpgrade(address) internal override {}
}
"""


def test_bare_require_body_is_not_access_control():
    # require(n != address(0)) proves nothing about who may upgrade.
    assert "unprotected-upgrade-authorization" in _shapes(AUTH_ONLY_REQUIRE)


def test_lone_msg_sender_body_is_not_access_control():
    # emit E(msg.sender, ...) references the sender but never checks it.
    assert "unprotected-upgrade-authorization" in _shapes(AUTH_ONLY_MSGSENDER)


def test_empty_authorize_body_still_flagged():
    assert "unprotected-upgrade-authorization" in _shapes(AUTH_EMPTY)


AUTH_SENDER_COMPARISON = """
contract P is UUPSUpgradeable {
    address admin;
    function _authorizeUpgrade(address n) internal override {
        require(msg.sender == admin, "not admin");
    }
}
"""

AUTH_SENDER_COMPARISON_REVERSED = """
contract P is UUPSUpgradeable {
    address admin;
    function _authorizeUpgrade(address n) internal override {
        require(admin == msg.sender, "not admin");
    }
}
"""


def test_inline_sender_comparison_is_a_guard():
    # `msg.sender == admin` is a genuine check; the *comparison* (not a bare
    # reference) is what tells it apart from `emit E(msg.sender, n)`.
    assert "unprotected-upgrade-authorization" not in _shapes(AUTH_SENDER_COMPARISON)
    assert "unprotected-upgrade-authorization" not in _shapes(AUTH_SENDER_COMPARISON_REVERSED)


def _guarded(body_or_modifier: str) -> str:
    return f"""
contract P is UUPSUpgradeable {{
    bytes32 constant UPGRADER_ROLE = keccak256("U");
    function _authorizeUpgrade(address n) internal override {body_or_modifier}
}}
"""


def test_real_guards_suppress_finding():
    for guarded in (
        "onlyOwner {}",
        "{ _checkOwner(); }",
        "{ _checkRole(UPGRADER_ROLE); }",
        '{ require(hasRole(UPGRADER_ROLE, msg.sender)); }',
        '{ require(msg.sender == owner(), "no"); }',
        "onlyRole(UPGRADER_ROLE) {}",
        "onlyGovernance {}",
    ):
        assert "unprotected-upgrade-authorization" not in _shapes(_guarded(guarded)), guarded


# ── Medium · false-positive: no comment/string stripping ────────────────────

DELEGATECALL_IN_COMMENT = """
contract Safe {
    // we intentionally avoid target.delegatecall(data) here
    uint256 x;
}
"""

INITIALIZER_AND_DELEGATECALL_IN_COMMENT = """
contract Widget {
    /// @dev not Initializable, never uses delegatecall(target, data)
    uint256 public total;
}
"""

DELEGATECALL_IN_STRING = '''
contract Note {
    string doc = "call impl.delegatecall(payload) somewhere";
    uint256 y;
}
'''


def test_delegatecall_in_comment_not_flagged():
    assert "arbitrary-delegatecall" not in _shapes(DELEGATECALL_IN_COMMENT)


def test_comment_cannot_manufacture_any_finding():
    # Initializable + a state-var + delegatecall all live only in the comment,
    # so after stripping there is nothing to report.
    assert _shapes(INITIALIZER_AND_DELEGATECALL_IN_COMMENT) == []


def test_delegatecall_in_string_not_flagged():
    assert "arbitrary-delegatecall" not in _shapes(DELEGATECALL_IN_STRING)


REAL_DELEGATECALL = """
contract Proxy {
    function _fallback(address impl) internal {
        impl.delegatecall(msg.data);
    }
    uint256 x;
}
"""


def test_real_delegatecall_still_flagged_after_stripping():
    # Stripping comments must not suppress a genuine delegatecall in live code.
    assert "arbitrary-delegatecall" in _shapes(REAL_DELEGATECALL)


# ── Low · false-positive: constant/immutable have no proxy storage ──────────

CONSTS_ONLY = """
contract Consts is Initializable {
    uint256 public constant MAX = 100;
    address public immutable factory;
    function initialize() external initializer {}
}
"""

REAL_STATE_VAR = """
contract Vault is Initializable {
    uint256 public total;
    function initialize() external initializer {}
}
"""


def test_constant_and_immutable_only_not_storage_gap():
    assert "missing-storage-gap" not in _shapes(CONSTS_ONLY)


def test_real_state_var_still_storage_gap():
    assert "missing-storage-gap" in _shapes(REAL_STATE_VAR)


def test_constant_alongside_real_var_still_flagged():
    src = """
contract Mixed is Initializable {
    uint256 public constant MAX = 100;
    uint256 public balance;
    function initialize() external initializer {}
}
"""
    assert "missing-storage-gap" in _shapes(src)


# ── Medium · false-positive: locals / struct members are not proxy storage ──

LOCALS_AND_STRUCT_ONLY = """
contract V is Initializable {
    struct S { uint256 totalAssets; address asset; }
    function f() external {
        uint256 amount = 1;
        address to = msg.sender;
    }
}
"""


def test_locals_and_struct_members_are_not_state():
    # `_STATE_VAR_RE` is only line-anchored, so a function local and a struct
    # member both read as contract storage and `missing-storage-gap` fired on a
    # contract that declares no state at all — a pure false alarm the auditor
    # has to chase. (#2645)
    assert "missing-storage-gap" not in _shapes(LOCALS_AND_STRUCT_ONLY)


def test_multiline_struct_members_are_not_state():
    # The same over a struct written one member per line, where each member sits
    # at the start of its own line and matches the anchor directly. (#2645)
    src = """
contract V is Initializable {
    struct Position {
        uint256 shares;
        address owner;
    }
    function initialize() external initializer {}
}
"""
    assert "missing-storage-gap" not in _shapes(src)


def test_constructor_and_modifier_bodies_are_not_state():
    # Constructor and modifier bodies hold locals too, not proxy storage. (#2645)
    src = """
contract V is Initializable {
    constructor() {
        uint256 seed = 7;
    }
    modifier guard() {
        bool ok = true;
        _;
    }
    function initialize() external initializer {}
}
"""
    assert "missing-storage-gap" not in _shapes(src)


def test_state_var_declared_after_a_function_still_flagged():
    # Body stripping must not swallow real storage: a state variable declared
    # *after* a function body still has to fire. (#2645)
    src = """
contract V is Initializable {
    function f() external {
        uint256 amount = 1;
    }
    uint256 public total;
}
"""
    assert "missing-storage-gap" in _shapes(src)


def test_interface_declaration_does_not_swallow_following_state():
    # An interface's `function f() external;` has no body; treating the next
    # contract's brace as its body would blank the real state variable. (#2645)
    src = """
interface I { function ping() external; }
contract V is Initializable {
    uint256 public total;
    function initialize() external initializer {}
}
"""
    assert "missing-storage-gap" in _shapes(src)


def test_erc7201_namespaced_storage_suppresses_gap():
    # ERC-7201 puts state in a struct at a computed slot, so nothing collides
    # sequentially and `__gap` does not apply — withhold rather than guess. The
    # annotation is natspec, so it must be read off the raw text. (#2645)
    src = """
contract V is Initializable {
    /// @custom:storage-location erc7201:example.main
    struct MainStorage { uint256 total; }
    bytes32 private constant LOC = 0x00;
    uint256 public legacyTotal;
    function initialize() external initializer {}
}
"""
    assert "missing-storage-gap" not in _shapes(src)


def test_unbalanced_braces_degrade_without_raising():
    # A truncated / non-compiling file (a diff hunk) must degrade, not raise.
    # (#2645)
    src = """
contract V is Initializable {
    function f() external {
        uint256 amount = 1;
"""
    assert "missing-storage-gap" not in _shapes(src)


# ── plumbing: findings shape / folding stay stable ──────────────────────────

def test_scan_findings_severity_mapping():
    findings = scan_findings([("C.sol", AUTH_EMPTY)])
    unprot = [f for f in findings if f.detector == "unprotected-upgrade-authorization"]
    assert unprot and unprot[0].severity == "high"
    assert unprot[0].description.startswith("[proxy-safety]")


def test_fold_into_static_analysis_appends_run():
    findings = scan_findings([("C.sol", REAL_DELEGATECALL)])
    data = fold_into_static_analysis(None, findings)
    tools = [r["tool"] for r in data["runs"]]
    assert "proxy-scan" in tools
