"""Tests for the flash-loan / DEX pool callback-authentication detector (#3.1.54).

Positives cover the dominant instances — an unauthenticated ERC-3156
``onFlashLoan``, an unauthenticated Aave ``executeOperation``, an unauthenticated
Uniswap-V3 swap callback and V2 flash-swap callback, and the subtler
caller-verified-but-initiator-unbound flash-loan callbacks. Negatives cover every
safe idiom the pass must stay quiet on: a fully-guarded ERC-3156 / Aave receiver,
a Uniswap-V3 callback guarded by the ``CallbackValidation.verifyCallback`` helper
(the guard lives in a library, not inline), an inline ``msg.sender == pool``
check, a caller-authority modifier, a Balancer ``receiveFlashLoan`` guarded on the
vault, an interface-only declaration, and a contract with no callback at all.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.callback_auth_scan import (
    find_callback_auth_issues,
    fold_into_static_analysis,
    scan_findings,
)

# ── positives ─────────────────────────────────────────────────────────────

# ERC-3156 onFlashLoan with no caller check. It even *uses* msg.sender (as an
# approve target), proving the pass anchors on a comparison, not a bare mention.
ERC3156_UNAUTH = """
contract Borrower {
    IERC20 public token;
    function onFlashLoan(address initiator, address t, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        token.approve(msg.sender, amount + fee);
        (bool ok, ) = address(this).call(data);
        require(ok);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
}
"""

# Aave executeOperation with no caller check.
AAVE_UNAUTH = """
contract Strategy {
    function executeOperation(address[] calldata assets, uint256[] calldata amounts, uint256[] calldata premiums, address initiator, bytes calldata params) external returns (bool) {
        _doArbitrage(params);
        return true;
    }
    function _doArbitrage(bytes calldata) internal {}
}
"""

# Uniswap V3 swap callback with no pool verification.
UNIV3_UNAUTH = """
contract Router {
    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata data) external {
        (address payer, address tokenIn) = abi.decode(data, (address, address));
        IERC20(tokenIn).transferFrom(payer, msg.sender, uint256(amount0Delta));
    }
}
"""

# Uniswap V2 flash-swap callback with no pair verification.
UNIV2_UNAUTH = """
contract FlashSwap {
    function uniswapV2Call(address sender, uint256 amount0, uint256 amount1, bytes calldata data) external {
        _execute(data);
    }
    function _execute(bytes calldata) internal {}
}
"""

# onFlashLoan that authenticates the caller but never binds the initiator.
ERC3156_NO_INITIATOR = """
contract Borrower {
    address public lender;
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        require(msg.sender == lender, "untrusted lender");
        _execute(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _execute(bytes calldata) internal {}
}
"""

# executeOperation that authenticates the caller but never binds the initiator.
AAVE_NO_INITIATOR = """
contract Strategy {
    address public immutable POOL;
    function executeOperation(address[] calldata assets, uint256[] calldata amounts, uint256[] calldata premiums, address initiator, bytes calldata params) external returns (bool) {
        require(msg.sender == POOL, "not pool");
        _arb(params);
        return true;
    }
    function _arb(bytes calldata) internal {}
}
"""

# Caller authenticated by an internal helper (not inline); initiator still
# unbound -> only the lower-severity initiator finding, proving the delegated
# caller guard is recognised.
ERC3156_HELPER_CALLER_NO_INITIATOR = """
contract Borrower {
    address lender;
    function _checkCaller() internal view { require(msg.sender == lender, "bad lender"); }
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        _checkCaller();
        _execute(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _execute(bytes calldata) internal {}
}
"""

# A caller check reached only through a this.foo() self-call does NOT
# authenticate the callback — the self-call runs with msg.sender == address(this)
# — so the callback is effectively unguarded and must be flagged.
ERC3156_THIS_SELFCALL_GUARD = """
contract Borrower {
    address lender;
    function checkCaller() public view { require(msg.sender == lender); }
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        this.checkCaller();
        _execute(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _execute(bytes calldata) internal {}
}
"""

# ── negatives ─────────────────────────────────────────────────────────────

# ERC-3156 done right: caller AND initiator bound.
ERC3156_GOOD = """
contract Borrower {
    address public lender;
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        require(msg.sender == lender, "untrusted lender");
        require(initiator == address(this), "untrusted initiator");
        _execute(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _execute(bytes calldata) internal {}
}
"""

# Aave done right.
AAVE_GOOD = """
contract Strategy {
    address public immutable POOL;
    function executeOperation(address[] calldata assets, uint256[] calldata amounts, uint256[] calldata premiums, address initiator, bytes calldata params) external returns (bool) {
        require(msg.sender == POOL, "not pool");
        require(initiator == address(this), "not initiator");
        _arb(params);
        return true;
    }
    function _arb(bytes calldata) internal {}
}
"""

# Uniswap V3 periphery pattern: the msg.sender == pool check lives inside the
# CallbackValidation.verifyCallback library helper, not inline. Must stay silent.
UNIV3_VERIFYCALLBACK = """
contract Router {
    address public immutable factory;
    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata data) external {
        SwapCallbackData memory decoded = abi.decode(data, (SwapCallbackData));
        CallbackValidation.verifyCallback(factory, decoded.poolKey);
        pay(decoded.tokenIn, decoded.payer, msg.sender, uint256(amount0Delta));
    }
}
"""

# Uniswap V3 mint callback with an inline pool check.
UNIV3_INLINE = """
contract Position {
    address public pool;
    function uniswapV3MintCallback(uint256 amount0Owed, uint256 amount1Owed, bytes calldata data) external {
        require(msg.sender == pool, "not pool");
        _payOwed(amount0Owed, amount1Owed);
    }
    function _payOwed(uint256, uint256) internal {}
}
"""

# Caller authority delegated to a modifier; initiator bound in the body.
MODIFIER_GUARD = """
contract Borrower {
    address lenderAddr;
    modifier onlyLender() { require(msg.sender == lenderAddr); _; }
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external onlyLender returns (bytes32) {
        require(initiator == address(this));
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
}
"""

# Balancer receiveFlashLoan (no initiator arg) guarded on the vault.
BALANCER_GOOD = """
contract Receiver {
    address public vault;
    function receiveFlashLoan(IERC20[] memory tokens, uint256[] memory amounts, uint256[] memory feeAmounts, bytes memory userData) external {
        require(msg.sender == vault, "not vault");
        _run(userData);
    }
    function _run(bytes memory) internal {}
}
"""

# Caller guard delegated to an internal helper (_checkCaller), initiator bound
# inline. Both run in the callback's msg.sender context — must stay silent.
ERC3156_HELPER_GUARD = """
contract Borrower {
    address lender;
    function _checkCaller() internal view { require(msg.sender == lender, "bad lender"); }
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        _checkCaller();
        require(initiator == address(this), "bad initiator");
        _execute(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _execute(bytes calldata) internal {}
}
"""

# DEX callback guarded by a custom-named modifier (not in the only*Pool list)
# whose body compares msg.sender to the canonical pool. Must stay silent.
UNIV3_CUSTOM_MODIFIER = """
contract Router {
    address canonicalPool;
    modifier authenticatedCaller() { require(msg.sender == canonicalPool); _; }
    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata data) external authenticatedCaller {
        _pay(data);
    }
    function _pay(bytes calldata) internal {}
}
"""

# Interface declaration only: no body, so nothing to inspect.
INTERFACE_ONLY = """
interface IERC3156FlashBorrower {
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32);
}
"""

# No callback function anywhere: the fingerprint gate keeps the whole file silent.
NO_CALLBACK = """
contract Vault {
    mapping(address => uint256) public balance;
    function deposit(uint256 amt) external { balance[msg.sender] += amt; }
    function withdraw(uint256 amt) external { balance[msg.sender] -= amt; }
}
"""


# ── per-contract scoping (regression: #1877) ───────────────────────────────
#
# Two contracts in one file. contract Attacked's onFlashLoan delegates its caller
# check to a same-named helper _auth() that is EMPTY here; contract Other defines
# a _auth() that does check msg.sender. With file-wide def resolution the two
# bodies concatenate and Other's guard is wrongly credited to Attacked, hiding the
# vulnerability. Scoped per contract, Attacked's callback reads as unguarded.
TWO_CONTRACT_HELPER_COLLISION = """
contract Attacked {
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        _auth();
        _execute(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _auth() internal {}
    function _execute(bytes calldata) internal {}
}
contract Other {
    address lender;
    function _auth() internal view { require(msg.sender == lender, "bad lender"); }
}
"""

# Same collision, but delegated to a custom-named modifier (not an only*Pool name
# the regex credits by convention). Attacked's authGate is a no-op; Other's checks
# msg.sender. Scoped resolution must not credit Other's guard to Attacked.
TWO_CONTRACT_MODIFIER_COLLISION = """
contract Attacked {
    modifier authGate() { _; }
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external authGate returns (bytes32) {
        _execute(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _execute(bytes calldata) internal {}
}
contract Other {
    address lender;
    modifier authGate() { require(msg.sender == lender); _; }
}
"""

# The callback's OWN contract holds the real guard (helper + initiator bound); a
# different contract has a same-named but empty _auth(). Scoping must still find
# the enclosing contract's genuine guard, so the file stays silent.
TWO_CONTRACT_OWN_GUARD_WINS = """
contract Guarded {
    address lender;
    function _auth() internal view { require(msg.sender == lender, "bad lender"); }
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        _auth();
        require(initiator == address(this), "bad initiator");
        _execute(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _execute(bytes calldata) internal {}
}
contract Decoy {
    function _auth() internal {}
}
"""

# A guard delegated to a same-file LIBRARY helper runs in the caller's msg.sender
# context and is legitimately credited from any contract (the documented same-file
# behaviour). Per-contract scoping must keep library defs ambient, not drop them.
LIBRARY_SHARED_GUARD = """
library Auth {
    function check(address expected) internal view { require(msg.sender == expected, "not pool"); }
}
contract Router {
    address pool;
    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata data) external {
        Auth.check(pool);
        _pay(data);
    }
    function _pay(bytes calldata) internal {}
}
"""

# Two independent, unguarded callbacks in two contracts: both must be flagged,
# with distinct file-relative line numbers (validates per-region line remap).
TWO_INDEPENDENT_CALLBACKS = """
contract One {
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        _e(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _e(bytes calldata) internal {}
}
contract Two {
    function uniswapV2Call(address sender, uint256 amount0, uint256 amount1, bytes calldata data) external {
        _f(data);
    }
    function _f(bytes calldata) internal {}
}
"""


# ── inherited (same-file base contract) guards (regression) ─────────────────
#
# Commit 9eac137 scoped guard resolution to the callback's OWN contract body,
# which dropped every member the contract *inherits* from a same-file base
# contract. A guard delegated to a base-defined custom modifier or internal
# helper therefore stopped being inlined and the callback read as unguarded — a
# fix-introduced false positive. Guard resolution must follow the ``is Base``
# clause into same-file base contracts (but still not into unrelated siblings).

# Caller authority delegated to a CUSTOM-named modifier (not an only*Pool name
# the regex credits by convention) defined in a same-file BASE contract; the
# derived callback applies it and binds the initiator inline. Must stay silent.
INHERITED_MODIFIER_GUARD = """
contract FlashBase {
    address internal lender;
    modifier enforceCaller() { require(msg.sender == lender, "bad lender"); _; }
}
contract Borrower is FlashBase {
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external enforceCaller returns (bytes32) {
        require(initiator == address(this), "bad initiator");
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
}
"""

# Caller guard delegated to an internal helper defined in a same-file BASE
# contract; initiator bound inline. Both run in the callback's msg.sender
# context via inheritance — must stay silent.
INHERITED_HELPER_GUARD = """
contract AuthBase {
    address internal lender;
    function _checkCaller() internal view { require(msg.sender == lender, "bad lender"); }
}
contract Borrower is AuthBase {
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        _checkCaller();
        require(initiator == address(this), "bad initiator");
        _execute(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _execute(bytes calldata) internal {}
}
"""

# Inherited caller guard authenticates the caller, but the initiator is left
# unbound -> the caller finding is suppressed (proving the inherited guard is
# recognised) while the lower-severity initiator finding remains.
INHERITED_HELPER_CALLER_NO_INITIATOR = """
contract AuthBase {
    address internal lender;
    function _checkCaller() internal view { require(msg.sender == lender, "bad lender"); }
}
contract Borrower is AuthBase {
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        _checkCaller();
        _execute(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _execute(bytes calldata) internal {}
}
"""

# Multiple bases, one carrying a constructor-argument group in the inheritance
# clause (``is Ownable(address(0)), VaultBase``). The guard lives in VaultBase's
# custom-named modifier; parsing must strip the parenthesised args, still resolve
# VaultBase as a base, and inline its guard. Must stay silent.
INHERITED_MULTIBASE_CTOR_ARGS = """
contract Ownable {
    address internal _owner;
    constructor(address o) { _owner = o; }
}
contract VaultBase {
    address internal vaultAddr;
    modifier fromVault() { require(msg.sender == vaultAddr); _; }
}
contract Receiver is Ownable(address(0)), VaultBase {
    function receiveFlashLoan(IERC20[] memory tokens, uint256[] memory amounts, uint256[] memory feeAmounts, bytes memory userData) external fromVault {
        _run(userData);
    }
    function _run(bytes memory) internal {}
}
"""

# The guarded helper lives in a contract the callback's contract does NOT inherit
# (a sibling, not a base). The derived contract even defines its own EMPTY
# _auth(). The sibling's guard must NOT be credited across the non-inheritance
# boundary, so the callback is still flagged (original per-contract-scoping fix).
SIBLING_GUARD_NOT_INHERITED = """
contract Vault {
    address internal src;
    function _auth() internal view { require(msg.sender == src, "bad"); }
}
contract Receiver {
    function _auth() internal {}
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        _auth();
        _e(data);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function _e(bytes calldata) internal {}
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_callback_auth_issues([("T.sol", src)])}


class TestPositives:
    def test_erc3156_unauthenticated(self):
        assert _shapes(ERC3156_UNAUTH) == {"unauthenticated-callback"}

    def test_erc3156_unauth_is_single_finding_not_also_initiator(self):
        # No caller guard => only the caller finding; the initiator finding is
        # meaningless (the attacker calls directly and forges initiator too).
        issues = find_callback_auth_issues([("T.sol", ERC3156_UNAUTH)])
        assert len(issues) == 1
        assert issues[0].shape == "unauthenticated-callback"

    def test_aave_unauthenticated(self):
        assert _shapes(AAVE_UNAUTH) == {"unauthenticated-callback"}

    def test_univ3_unauthenticated(self):
        assert _shapes(UNIV3_UNAUTH) == {"unauthenticated-callback"}

    def test_univ2_unauthenticated(self):
        assert _shapes(UNIV2_UNAUTH) == {"unauthenticated-callback"}

    def test_erc3156_caller_ok_initiator_missing(self):
        assert _shapes(ERC3156_NO_INITIATOR) == {"unverified-flashloan-initiator"}

    def test_aave_caller_ok_initiator_missing(self):
        assert _shapes(AAVE_NO_INITIATOR) == {"unverified-flashloan-initiator"}

    def test_delegated_caller_guard_still_flags_missing_initiator(self):
        # Caller authenticated via an internal helper; initiator unbound => the
        # caller finding is suppressed but the initiator finding remains.
        assert _shapes(ERC3156_HELPER_CALLER_NO_INITIATOR) == {
            "unverified-flashloan-initiator"}

    def test_this_selfcall_guard_is_not_credited(self):
        # this.checkCaller() runs with msg.sender == address(this), so the guard
        # is broken and the callback reads as unauthenticated.
        assert _shapes(ERC3156_THIS_SELFCALL_GUARD) == {"unauthenticated-callback"}

    def test_dex_rationale_names_the_pool(self):
        issue = next(
            i for i in find_callback_auth_issues([("T.sol", UNIV3_UNAUTH)]))
        assert "canonical pool" in issue.rationale

    def test_comment_only_guard_still_flags(self):
        # strip_noncode blanks comments, so a msg.sender check that lives only in
        # a comment does not count as a real guard.
        src = """
contract Borrower {
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        // require(msg.sender == lender);  -- TODO: actually add this
        // require(initiator == address(this));
        _execute(data);
        return keccak256("x");
    }
    function _execute(bytes calldata) internal {}
}
"""
        assert _shapes(src) == {"unauthenticated-callback"}


class TestNegatives:
    def test_safe_idioms_are_silent(self):
        for label, src in [
            ("erc3156-good", ERC3156_GOOD),
            ("aave-good", AAVE_GOOD),
            ("univ3-verifyCallback", UNIV3_VERIFYCALLBACK),
            ("univ3-inline-pool", UNIV3_INLINE),
            ("modifier-guard", MODIFIER_GUARD),
            ("erc3156-helper-guard", ERC3156_HELPER_GUARD),
            ("univ3-custom-modifier", UNIV3_CUSTOM_MODIFIER),
            ("balancer-good", BALANCER_GOOD),
            ("interface-only", INTERFACE_ONLY),
            ("no-callback", NO_CALLBACK),
        ]:
            assert find_callback_auth_issues([(f"{label}.sol", src)]) == [], label


class TestFindingMetadata:
    def test_severity_confidence_tag_line(self):
        f = next(
            f for f in scan_findings([("m.sol", ERC3156_UNAUTH)])
            if f.detector == "unauthenticated-callback")
        assert f.severity == "high"
        assert f.confidence == "medium"
        assert f.description.startswith("[callback-auth]")
        assert f.line > 0

    def test_initiator_finding_is_medium_low(self):
        f = next(
            f for f in scan_findings([("s.sol", AAVE_NO_INITIATOR)])
            if f.detector == "unverified-flashloan-initiator")
        assert f.severity == "medium"
        assert f.confidence == "low"

    def test_issue_to_dict_shape(self):
        issue = find_callback_auth_issues([("T.sol", AAVE_UNAUTH)])[0]
        assert set(issue.to_dict()) == {
            "shape", "file", "line", "snippet", "rationale"}
        assert issue.snippet == "function executeOperation"


class TestPerContractScoping:
    def test_helper_collision_does_not_cross_credit_guard(self):
        # Other.<_auth> checks msg.sender; Attacked.<_auth> does not. The guard
        # must not leak across the contract boundary, so Attacked's callback is
        # flagged as unauthenticated (not silently credited / demoted to the
        # initiator finding).
        assert _shapes(TWO_CONTRACT_HELPER_COLLISION) == {
            "unauthenticated-callback"}

    def test_helper_collision_is_single_unauthenticated_finding(self):
        issues = find_callback_auth_issues(
            [("T.sol", TWO_CONTRACT_HELPER_COLLISION)])
        assert len(issues) == 1
        assert issues[0].shape == "unauthenticated-callback"

    def test_modifier_collision_does_not_cross_credit_guard(self):
        assert _shapes(TWO_CONTRACT_MODIFIER_COLLISION) == {
            "unauthenticated-callback"}

    def test_own_contract_guard_still_resolves(self):
        # The enclosing contract's genuine helper guard (and inline initiator
        # bind) must still be found despite a same-named decoy elsewhere.
        assert find_callback_auth_issues(
            [("T.sol", TWO_CONTRACT_OWN_GUARD_WINS)]) == []

    def test_same_file_library_guard_still_ambient(self):
        # A library helper runs in the caller's msg.sender context, so its guard
        # is credited from any contract even under per-contract scoping.
        assert find_callback_auth_issues(
            [("T.sol", LIBRARY_SHARED_GUARD)]) == []

    def test_two_contracts_each_flagged_with_distinct_lines(self):
        issues = find_callback_auth_issues(
            [("T.sol", TWO_INDEPENDENT_CALLBACKS)])
        assert len(issues) == 2
        assert {i.shape for i in issues} == {"unauthenticated-callback"}
        assert all(i.line > 0 for i in issues)
        # Reported in file order with distinct, ascending line numbers.
        assert issues[0].line < issues[1].line


class TestInheritedGuards:
    def test_inherited_modifier_guard_is_silent(self):
        # Custom-named modifier defined in a same-file base contract; without
        # inheritance resolution the callback reads as unguarded (false positive).
        assert find_callback_auth_issues(
            [("T.sol", INHERITED_MODIFIER_GUARD)]) == []

    def test_inherited_helper_guard_is_silent(self):
        assert find_callback_auth_issues(
            [("T.sol", INHERITED_HELPER_GUARD)]) == []

    def test_inherited_caller_guard_still_flags_missing_initiator(self):
        # The inherited caller guard suppresses the caller finding; the unbound
        # initiator still yields the lower-severity finding.
        assert _shapes(INHERITED_HELPER_CALLER_NO_INITIATOR) == {
            "unverified-flashloan-initiator"}

    def test_inherited_guard_across_multiple_bases_with_ctor_args(self):
        assert find_callback_auth_issues(
            [("T.sol", INHERITED_MULTIBASE_CTOR_ARGS)]) == []

    def test_sibling_guard_not_inherited_still_flags(self):
        # A guard in a non-base sibling must not cross the contract boundary, so
        # the callback (whose own _auth is empty) is still flagged. Locks the
        # original per-contract-scoping fix against the base-parsing change.
        assert _shapes(SIBLING_GUARD_NOT_INHERITED) == {"unauthenticated-callback"}


class TestFold:
    def test_fold_appends_a_run(self):
        data = fold_into_static_analysis(
            None, scan_findings([("m.sol", ERC3156_UNAUTH)]))
        run = next(r for r in data["runs"] if r["tool"] == "callback-auth-scan")
        assert run["findings"]

    def test_fold_preserves_existing_runs(self):
        base = fold_into_static_analysis(
            None, scan_findings([("m.sol", ERC3156_UNAUTH)]))
        merged = fold_into_static_analysis(
            base, scan_findings([("a.sol", AAVE_UNAUTH)]))
        assert sum(
            1 for r in merged["runs"] if r["tool"] == "callback-auth-scan") == 2


# -- scan_repo wiring (#2583) ------------------------------------------------
# The `scan_repo` shell — the entire CLI/MCP entry path for this detector — had
# every body statement missed by the full suite, so a regression in how the repo
# is read (a changed gather_sources signature, a lost in-scope filter) would have
# reached a real audit with the detector silently finding nothing. "Empty" would
# have read as "clean". (#2583)


def test_scan_repo_reads_repo_sources(tmp_path):
    from audit_core.phases.p3_automated_triage.callback_auth_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(ERC3156_UNAUTH)
    findings = scan_repo(tmp_path)
    assert findings, "scan_repo found nothing in a repo the pure core flags"
    assert {f.detector for f in findings} == {
        f.detector for f in scan_findings([("src/Sample.sol", ERC3156_UNAUTH)])
    }


def test_scan_repo_on_an_empty_repo_is_quiet(tmp_path):
    from audit_core.phases.p3_automated_triage.callback_auth_scan import scan_repo

    (tmp_path / "src").mkdir()
    assert scan_repo(tmp_path) == []


def test_scan_repo_folds_into_static_analysis(tmp_path):
    from audit_core.phases.p3_automated_triage.callback_auth_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(ERC3156_UNAUTH)
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    assert data["runs"], "the scan_repo path must reach static-analysis.json"
    assert data["runs"][-1]["findings"]
