"""Golden good/bad fixtures for the erc777-scan source-level detector (#3374).

Detector discipline: every ``BAD`` fixture flags at least one issue and every
``GOOD`` fixture stays silent. The good fixtures are the same contracts with the
caller check, the reentrancy guard, or the check-effects order restored, so a
regression that widens the pass shows up as a good fixture that starts flagging.

The lead shape carries its own gate (the codebase must show an ERC-777 surface
somewhere), so it is exercised through multi-file source sets rather than the
single-file helper.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.erc777_scan import (
    find_erc777_issues,
    fold_into_static_analysis,
    scan_findings,
)

# --- the ERC-777 hook, callable by anyone ------------------------------------

BAD_HOOK_UNAUTHENTICATED = """
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC777/IERC777Recipient.sol";

contract Vault is IERC777Recipient {
    mapping(address => uint256) public credit;

    function tokensReceived(
        address operator,
        address from,
        address to,
        uint256 amount,
        bytes calldata userData,
        bytes calldata operatorData
    ) external override {
        credit[from] += amount;
    }
}
"""

GOOD_HOOK_CHECKS_CALLER = """
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC777/IERC777Recipient.sol";

contract Vault is IERC777Recipient {
    address public immutable token;
    mapping(address => uint256) public credit;

    function tokensReceived(
        address operator,
        address from,
        address to,
        uint256 amount,
        bytes calldata userData,
        bytes calldata operatorData
    ) external override {
        require(msg.sender == token, "not the token");
        credit[from] += amount;
    }
}
"""

GOOD_HOOK_ALLOWLIST = """
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => bool) public isAcceptedToken;
    mapping(address => uint256) public credit;

    function tokensReceived(
        address operator,
        address from,
        address to,
        uint256 amount,
        bytes calldata userData,
        bytes calldata operatorData
    ) external {
        require(isAcceptedToken[msg.sender], "unknown token");
        credit[from] += amount;
    }
}
"""

GOOD_HOOK_MODIFIER = """
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public credit;

    modifier onlyToken() {
        _;
    }

    function tokensReceived(
        address operator,
        address from,
        address to,
        uint256 amount,
        bytes calldata userData,
        bytes calldata operatorData
    ) external onlyToken {
        credit[from] += amount;
    }
}
"""

GOOD_HOOK_NOOP = """
pragma solidity ^0.8.20;

contract Sink {
    event Received(address from, uint256 amount);

    function tokensReceived(
        address operator,
        address from,
        address to,
        uint256 amount,
        bytes calldata userData,
        bytes calldata operatorData
    ) external {
        emit Received(from, amount);
    }
}
"""

GOOD_HOOK_INTERFACE_ONLY = """
pragma solidity ^0.8.20;

interface IERC777Recipient {
    function tokensReceived(
        address operator,
        address from,
        address to,
        uint256 amount,
        bytes calldata userData,
        bytes calldata operatorData
    ) external;
}
"""

# --- transfer then state, inside a file that already talks ERC-777 -----------

BAD_TRANSFER_THEN_STATE = """
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC777/IERC777.sol";

contract Escrow {
    IERC777 public asset;
    mapping(address => uint256) public balance;

    function withdraw(uint256 amount) external {
        asset.send(msg.sender, amount, "");
        balance[msg.sender] -= amount;
    }
}
"""

GOOD_STATE_THEN_TRANSFER = """
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC777/IERC777.sol";

contract Escrow {
    IERC777 public asset;
    mapping(address => uint256) public balance;

    function withdraw(uint256 amount) external {
        balance[msg.sender] -= amount;
        asset.send(msg.sender, amount, "");
    }
}
"""

GOOD_TRANSFER_GUARDED = """
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC777/IERC777.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";

contract Escrow is ReentrancyGuard {
    IERC777 public asset;
    mapping(address => uint256) public balance;

    function withdraw(uint256 amount) external nonReentrant {
        asset.send(msg.sender, amount, "");
        balance[msg.sender] -= amount;
    }
}
"""

GOOD_ETH_SEND = """
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC777/IERC777.sol";

contract Escrow {
    mapping(address => uint256) public balance;

    function withdrawEth(address payable to, uint256 amount) external {
        to.transfer(amount);
        balance[to] -= amount;
    }
}
"""

# --- the caller-supplied-token lead ------------------------------------------

LEAD_CALLER_SUPPLIED_TOKEN = """
pragma solidity ^0.8.20;

contract Router {
    mapping(address => uint256) public deposited;

    function pull(address token, uint256 amount) external {
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        deposited[msg.sender] += amount;
    }
}
"""

GOOD_LEAD_FIXED_ASSET = """
pragma solidity ^0.8.20;

contract SingleAssetVault {
    address public immutable asset;
    mapping(address => uint256) public deposited;

    function pull(uint256 amount) external {
        IERC20(asset).transferFrom(msg.sender, address(this), amount);
        deposited[msg.sender] += amount;
    }
}
"""

GOOD_LEAD_GUARDED = """
pragma solidity ^0.8.20;

contract Router {
    mapping(address => uint256) public deposited;

    function pull(address token, uint256 amount) external nonReentrant {
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        deposited[msg.sender] += amount;
    }
}
"""

# The ERC-777 surface that arms the batch gate for the lead shape.
SURFACE_FILE = """
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC777/IERC777.sol";

contract Payer {
    IERC777 public asset;
}
"""

GOOD_UNRELATED = """
pragma solidity ^0.8.20;

contract Counter {
    uint256 public total;

    function bump(uint256 n) external {
        total += n;
    }
}
"""

# The ERC-777 mention lives only in a comment, so it must not arm the file gate
# and turn this fixed-asset escrow into a transfer-then-state finding.
GOOD_COMMENT_ONLY = """
pragma solidity ^0.8.20;

contract Escrow {
    address public immutable asset;
    mapping(address => uint256) public balance;

    // ERC777 tokens are out of scope for this escrow.
    function withdraw(uint256 amount) external {
        IERC20(asset).transfer(msg.sender, amount);
        balance[msg.sender] -= amount;
    }
}
"""

_BAD_HOOK = {"unauthenticated-hook": BAD_HOOK_UNAUTHENTICATED}
_BAD_TRANSFER = {"transfer-then-state": BAD_TRANSFER_THEN_STATE}
_GOOD = {
    "hook-checks-caller": GOOD_HOOK_CHECKS_CALLER,
    "hook-allowlist": GOOD_HOOK_ALLOWLIST,
    "hook-modifier": GOOD_HOOK_MODIFIER,
    "hook-noop": GOOD_HOOK_NOOP,
    "hook-interface-only": GOOD_HOOK_INTERFACE_ONLY,
    "state-then-transfer": GOOD_STATE_THEN_TRANSFER,
    "transfer-guarded": GOOD_TRANSFER_GUARDED,
    "eth-send": GOOD_ETH_SEND,
    "lead-fixed-asset": GOOD_LEAD_FIXED_ASSET,
    "lead-guarded": GOOD_LEAD_GUARDED,
    "unrelated": GOOD_UNRELATED,
    "comment-only": GOOD_COMMENT_ONLY,
    "surface-only": SURFACE_FILE,
}


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_erc777_issues([("T.sol", src)])}


def _shapes_multi(sources: list[tuple[str, str]]) -> set[str]:
    return {i.shape for i in find_erc777_issues(sources)}


def test_bad_hook_fixtures_flag():
    for name, src in _BAD_HOOK.items():
        assert "erc777-hook-unauthenticated" in _shapes(src), name


def test_bad_transfer_fixtures_flag():
    for name, src in _BAD_TRANSFER.items():
        assert "erc777-transfer-then-state" in _shapes(src), name


def test_good_fixtures_are_quiet():
    for name, src in _GOOD.items():
        assert _shapes(src) == set(), name


def test_good_fixtures_stay_quiet_with_the_batch_gate_armed():
    """The lead's gate is repo-wide, so an ERC-777 file elsewhere must not turn
    every guarded / fixed-asset contract into a finding."""
    for name, src in _GOOD.items():
        got = _shapes_multi([("Surface.sol", SURFACE_FILE), ("T.sol", src)])
        assert got == set(), name


def test_lead_needs_an_erc777_surface_somewhere():
    """Alone, a caller-supplied-token transfer is the generic CEI shape that
    `reentrancy` owns, so this pass stays silent on it."""
    assert _shapes(LEAD_CALLER_SUPPLIED_TOKEN) == set()


def test_lead_fires_when_the_codebase_uses_erc777():
    got = _shapes_multi([
        ("Surface.sol", SURFACE_FILE),
        ("Router.sol", LEAD_CALLER_SUPPLIED_TOKEN),
    ])
    assert got == {"erc777-untrusted-token-lead"}


def test_lead_is_emitted_as_a_suspicion_not_a_finding():
    findings = scan_findings([
        ("Surface.sol", SURFACE_FILE),
        ("Router.sol", LEAD_CALLER_SUPPLIED_TOKEN),
    ])
    assert len(findings) == 1
    assert findings[0].severity == "low"
    assert findings[0].confidence == "low"
    assert "Lead, not a confirmed finding" in findings[0].description


def test_hook_finding_points_at_the_hook_declaration():
    issues = find_erc777_issues([("Vault.sol", BAD_HOOK_UNAUTHENTICATED)])
    assert len(issues) == 1
    line = BAD_HOOK_UNAUTHENTICATED.splitlines()[issues[0].line - 1]
    assert "function tokensReceived" in line


def test_findings_fold_into_static_analysis():
    findings = scan_findings([("Vault.sol", BAD_HOOK_UNAUTHENTICATED)])
    data = fold_into_static_analysis(None, findings)
    assert data["runs"][-1]["tool"] == "erc777-scan"
    assert data["runs"][-1]["findings"]
    assert data["runs"][-1]["findings"][0]["description"].startswith(
        "[erc777-hook-reentrancy]")


def test_fold_preserves_existing_runs():
    existing = fold_into_static_analysis(None, [])
    merged = fold_into_static_analysis(
        existing, scan_findings([("Vault.sol", BAD_HOOK_UNAUTHENTICATED)]))
    assert len(merged["runs"]) == 2


def test_malformed_input_does_not_crash():
    assert find_erc777_issues(None) == []
    assert find_erc777_issues([]) == []
    assert find_erc777_issues([None, ("only-one",), ("f.sol", 123)]) == []
    assert fold_into_static_analysis("not-a-dict", [])["runs"]
