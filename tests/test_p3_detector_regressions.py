"""Regressions for eight Phase-3 detector defects found by a clean-corpus sweep.

Each defect was found by running ``scan_all`` over ordinary, idiomatic Solidity
and reading what fired. Every test pins both halves: the idiomatic shape stays
quiet, and the textbook positive the detector exists for still fires.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p3_automated_triage.access_scan import find_access_issues
from audit_core.phases.p3_automated_triage.erc20_scan import find_erc20_issues
from audit_core.phases.p3_automated_triage.identifier_scan import (
    find_identifier_issues,
)
from audit_core.phases.p3_automated_triage.lowlevel_scan import (
    find_lowlevel_issues,
)
from audit_core.phases.p3_automated_triage.oracle_guard_scan import (
    find_oracle_guard_issues,
)
from audit_core.phases.p3_automated_triage.rounding_scan import (
    find_precision_shapes,
)
from audit_core.phases.p3_automated_triage.scan_all import (
    fold_into_static_analysis,
    scan_repo,
)
from audit_core.phases.p3_automated_triage.signature_replay import (
    find_signature_issues,
)


def _hits(issues, shape: str) -> list:
    return [i for i in issues if i.shape == shape]


# -- 1. oracle_guard: a `function latestRoundData()` declaration is not a read --

CHAINLINK_INTERFACE = """
pragma solidity ^0.8.0;
interface AggregatorV3Interface {
  function decimals() external view returns (uint8);
  function getRoundData(uint80 _roundId)
    external view returns (uint80, int256, uint256, uint256, uint80);
  function latestRoundData()
    external view returns (uint80, int256, uint256, uint256, uint80);
}
"""

CHAINLINK_CONSUMER = """
pragma solidity 0.8.24;
interface IFeed { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); }
contract Reader {
    IFeed public feed;
    function readPrice() external view returns (int256) {
        (, int256 answer, , , ) = feed.latestRoundData();
        return answer;
    }
}
"""


def test_oracle_guard_interface_only_file_is_quiet():
    assert find_oracle_guard_issues([("I.sol", CHAINLINK_INTERFACE)]) == []


def test_oracle_guard_anchors_at_the_read_not_the_interface():
    issues = find_oracle_guard_issues([("R.sol", CHAINLINK_CONSUMER)])
    bounds = _hits(issues, "unchecked-chainlink-bounds")
    assert len(bounds) == 1
    assert bounds[0].line == 7          # the `feed.latestRoundData()` line
    assert _hits(issues, "missing-sequencer-uptime")[0].line == 7


# -- 2. lowlevel arbitrary-call: an empty-calldata value send is not one --------

ETH_WITHDRAW_TO = """
contract Escrow {
    mapping(address => uint256) public credit;
    function withdrawTo(address payable recipient) external {
        uint256 amt = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = recipient.call{value: amt}("");
        require(ok, "send");
        (bool ok2, ) = recipient.call{value: 0}(new bytes(0));
        require(ok2, "send");
    }
}
"""

ARBITRARY_FORWARD = """
contract Fwd {
    function exec(address target, bytes calldata payload) external {
        (bool ok, ) = target.call(payload);
        require(ok);
    }
    function execValue(address target, bytes calldata payload) external payable {
        (bool ok, ) = target.call{value: msg.value}(payload);
        require(ok);
    }
    function execStringData(address target) external {
        (bool ok, ) = target.call("not-empty");
        require(ok);
    }
    function ping(address target) external {
        (bool ok, ) = target.call{gas: 100000}("");
        require(ok);
    }
}
"""


def test_lowlevel_empty_calldata_value_send_is_not_arbitrary_call():
    issues = find_lowlevel_issues([("W.sol", ETH_WITHDRAW_TO)])
    assert _hits(issues, "arbitrary-call") == []


def test_lowlevel_arbitrary_call_still_fires_on_payload_forwarding():
    lines = sorted(i.line for i in _hits(
        find_lowlevel_issues([("F.sol", ARBITRARY_FORWARD)]), "arbitrary-call"))
    # Only a *value* send is exempt: the gas-only empty call keeps firing.
    assert lines == [4, 8, 12, 16]


# -- 3. access unprotected-setter --------------------------------------------

FEE_ACCRUAL = """
contract Pool {
    uint256 public accruedFees;
    uint256 public reserve;
    function swap(uint256 amountIn) external returns (uint256 out) {
        uint256 fee = amountIn * 3 / 1000;
        accruedFees += fee;
        out = amountIn - fee;
        reserve += amountIn;
    }
}
"""

UNGUARDED_FEE_SETTER = """
contract Pool {
    uint256 public fee;
    function setFee(uint256 f) external { fee = f; }
}
"""

DSS_AUTH = """
contract Jug {
    mapping (address => uint256) public wards;
    modifier auth {
        require(wards[msg.sender] == 1, "Jug/not-authorized");
        _;
    }
    uint256 public fee;
    function file(bytes32 what, uint256 data) external auth {
        if (what == "fee") fee = data;
    }
}
"""

# Modifiers defined in the same contract that do NOT gate the caller: a
# bookkeeping modifier, and a blacklist (which excludes callers but admits
# everyone else, #1023).
NON_AUTH_MODIFIERS = """
contract Jug {
    mapping (address => bool) public blacklist;
    uint256 public last;
    modifier poke { last = block.timestamp; _; }
    modifier notBanned { require(!blacklist[msg.sender], "banned"); _; }
    uint256 public fee;
    function setFee(uint256 data) external poke { fee = data; }
    function setFee2(uint256 data) external notBanned { fee = data; }
}
"""

# The guarding modifier lives in a *different* contract of the same file.
AUTH_IN_OTHER_CONTRACT = """
contract A {
    mapping (address => uint256) public wards;
    modifier auth { require(wards[msg.sender] == 1); _; }
}
contract B {
    uint256 public fee;
    modifier auth { _; }
    function file(uint256 data) external auth { fee = data; }
}
"""


def test_access_fee_accumulation_in_swap_is_not_a_setter():
    assert _hits(find_access_issues([("P.sol", FEE_ACCRUAL)]),
                 "unprotected-setter") == []


def test_access_plain_unguarded_fee_setter_still_fires():
    assert len(_hits(find_access_issues([("P.sol", UNGUARDED_FEE_SETTER)]),
                     "unprotected-setter")) == 1


def test_access_dss_auth_modifier_is_a_guard():
    assert _hits(find_access_issues([("J.sol", DSS_AUTH)]),
                 "unprotected-setter") == []


def test_access_non_caller_checking_modifiers_still_fire():
    hits = _hits(find_access_issues([("J.sol", NON_AUTH_MODIFIERS)]),
                 "unprotected-setter")
    assert len(hits) == 2


def test_access_guard_modifier_is_resolved_per_contract():
    hits = _hits(find_access_issues([("AB.sol", AUTH_IN_OTHER_CONTRACT)]),
                 "unprotected-setter")
    assert len(hits) == 1


# -- 4. rounding first-depositor-inflation needs share issuance --------------

SYNTHETIX_REWARDS = """
contract StakingRewards {
    uint256 public rewardPerTokenStored;
    uint256 public lastUpdate;
    uint256 public rewardRate;
    uint256 public totalSupply;
    function rewardPerToken() public view returns (uint256) {
        if (totalSupply == 0) return rewardPerTokenStored;
        return rewardPerTokenStored + (block.timestamp - lastUpdate) * rewardRate * 1e18 / totalSupply;
    }
}
"""

NAIVE_VAULT = """
contract Vault {
    uint256 public totalSupply;
    uint256 public totalAssets;
    function deposit(uint256 assets) external returns (uint256 shares) {
        shares = totalSupply == 0 ? assets : assets * totalSupply / totalAssets;
        _mint(msg.sender, shares);
    }
}
"""


def test_rounding_zero_supply_guard_without_shares_is_quiet():
    assert _hits(find_precision_shapes(SYNTHETIX_REWARDS, "S.sol"),
                 "first-depositor-inflation") == []


def test_rounding_naive_share_vault_still_fires():
    assert len(_hits(find_precision_shapes(NAIVE_VAULT, "V.sol"),
                     "first-depositor-inflation")) == 1


# -- 5. identifier shadowing is per contract ---------------------------------

MULTI_CONTRACT = """
contract PermitDeposit {
    address public immutable token;
    constructor(address t) { token = t; }
}
interface IBorrower {
    function onFlashLoan(address initiator, address token, uint256 amount) external returns (bytes32);
}
contract Borrower is IBorrower {
    function onFlashLoan(address initiator, address token, uint256 amount) external returns (bytes32) {
        return keccak256(abi.encode(initiator, token, amount));
    }
}
"""

SHADOW_SAME_AND_INHERITED = """
contract Base {
    address public owner;
}
contract Child is Base {
    uint256 public cap;
    function setCap(uint256 cap) external { cap = cap; }
    function setOwner(address owner) external { owner = owner; }
}
"""


def test_identifier_param_named_like_other_contracts_state_is_quiet():
    assert _hits(find_identifier_issues([("R.sol", MULTI_CONTRACT)]),
                 "state-variable-shadowing") == []


def test_identifier_shadowing_still_fires_in_contract_and_via_base():
    lines = sorted(i.line for i in _hits(
        find_identifier_issues([("C.sol", SHADOW_SAME_AND_INHERITED)]),
        "state-variable-shadowing"))
    assert lines == [7, 8]


# -- 6. erc20 accepts interface-cast receivers -------------------------------

ERC20_CAST = """
contract Payout {
    address public token;
    function b(address t, address to, uint256 amt) external {
        IERC20(t).transfer(to, amt);
        IERC20(t).approve(to, amt);
    }
    function eth(address to, uint256 amt) external {
        payable(to).transfer(amt);
    }
    function checked(address t, address to, uint256 amt) external {
        require(IERC20(t).transfer(to, amt), "x");
        bool ok = IERC20(t).transfer(to, amt);
        if (!IERC20(t).transfer(to, amt)) revert();
    }
}
"""


def test_erc20_cast_receiver_fires_and_eth_and_checked_forms_stay_quiet():
    issues = find_erc20_issues([("T.sol", ERC20_CAST)])
    assert sorted((i.shape, i.line) for i in issues) == [
        ("unchecked-erc20-approve", 6),
        ("unchecked-erc20-transfer", 5),
    ]


# -- 7. coverage stamp counts the scope-filtered corpus ----------------------

def _repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "T.sol").write_text(
        "pragma solidity 0.8.24;\ncontract T { uint256 public x; }\n")
    (tmp_path / "src" / "U.sol").write_text(
        "pragma solidity 0.8.24;\ncontract U { uint256 public y; }\n")
    return tmp_path


def test_scan_all_coverage_counts_scoped_corpus(tmp_path):
    repo = _repo(tmp_path)
    scope = {"inScope": [], "outOfScope": ["src/T.sol"]}
    data = fold_into_static_analysis(None, scan_repo(repo, scope), repo)
    sol = [r for r in data["runs"] if r["tool"] != "circom-scan"]
    assert {r["analysedTargets"] for r in sol} == {1}


def test_scan_all_fully_excluded_scope_is_undecided_not_clean(tmp_path):
    repo = _repo(tmp_path)
    scope = {"inScope": [], "outOfScope": ["src/T.sol", "src/U.sol"]}
    data = fold_into_static_analysis(None, scan_repo(repo, scope), repo)
    sol = [r for r in data["runs"] if r["tool"] != "circom-scan"]
    assert {r["analysedTargets"] for r in sol} == {0}
    assert {r["status"] for r in sol} == {"error"}


def test_scan_all_without_scope_counts_every_file(tmp_path):
    repo = _repo(tmp_path)
    data = fold_into_static_analysis(None, scan_repo(repo), repo)
    sol = [r for r in data["runs"] if r["tool"] != "circom-scan"]
    assert {r["analysedTargets"] for r in sol} == {2}
    assert {r["status"] for r in sol} == {"ok"}


# -- 8. signature_replay gates on code, not string literals ------------------

ECRECOVER_IN_STRING = """
contract PullPayments {
    event Log(string s, uint256 x);
    function setNothing(uint256 x) external {
        emit Log("ecrecover(hash, v, r, s) tx.origin", x);
    }
}
"""

RAW_ECRECOVER = """
contract Claim {
    address public signer;
    function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
        address who = ecrecover(h, v, r, s);
        require(who == signer, "bad");
    }
}
"""


def test_signature_ecrecover_in_string_literal_is_quiet():
    assert find_signature_issues([("P.sol", ECRECOVER_IN_STRING)]) == []


def test_signature_real_ecrecover_still_fires():
    shapes = {i.shape for i in find_signature_issues([("C.sol", RAW_ECRECOVER)])}
    assert {"missing-chainid", "missing-nonce", "missing-deadline"} <= shapes
