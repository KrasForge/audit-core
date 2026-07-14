"""Golden fixtures for the stale-accumulator "sync before mutate" detector.

Positives cover the two dominant instances — a MasterChef ``withdraw`` that
mutates the staked balance without ``updatePool``, a Synthetix ``stake`` missing
its ``updateReward`` modifier, and a Compound-fork ``redeem`` that skips
``accrueInterest`` — plus a clean-good-path negative for each idiom (inline sync
call, sync modifier, delegating wrapper, ``emergencyWithdraw``, and a plain ERC-20
that never trips the fingerprint gate).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.accrual_scan import (
    find_accrual_issues,
    fold_into_static_analysis,
    scan_findings,
)

# ── positives ─────────────────────────────────────────────────────────────

# MasterChef: withdraw mutates user.amount with no updatePool() first, while the
# file clearly knows the sync routine (deposit calls it).
MASTERCHEF_BAD_WITHDRAW = """
contract MasterChef {
    struct UserInfo { uint256 amount; uint256 rewardDebt; }
    mapping(uint256 => mapping(address => UserInfo)) public userInfo;
    uint256 public accRewardPerShare;
    function updatePool(uint256 pid) public { accRewardPerShare += 1; }
    function deposit(uint256 pid, uint256 amt) public {
        updatePool(pid);
        UserInfo storage user = userInfo[pid][msg.sender];
        user.amount = user.amount + amt;
        user.rewardDebt = user.amount * accRewardPerShare;
    }
    function withdraw(uint256 pid, uint256 amt) public {
        UserInfo storage user = userInfo[pid][msg.sender];
        require(user.amount >= amt, "bad");
        user.amount = user.amount - amt;
        user.rewardDebt = user.amount * accRewardPerShare;
    }
}
"""

# Synthetix StakingRewards: stake mutates balances but forgot updateReward.
SYNTHETIX_BAD_STAKE = """
contract StakingRewards {
    uint256 public rewardPerTokenStored;
    mapping(address => uint256) public userRewardPerTokenPaid;
    mapping(address => uint256) private _balances;
    uint256 private _totalSupply;
    function updateReward(address account) internal {
        rewardPerTokenStored = rewardPerToken();
    }
    function rewardPerToken() public view returns (uint256) {
        return rewardPerTokenStored;
    }
    function stake(uint256 amount) external {
        _totalSupply = _totalSupply + amount;
        _balances[msg.sender] = _balances[msg.sender] + amount;
    }
}
"""

# Compound cToken fork: redeem mutates accountTokens without accrueInterest.
COMPOUND_BAD_REDEEM = """
contract CErc20 {
    uint256 public exchangeRateStored;
    uint256 public borrowIndex;
    mapping(address => uint256) public accountTokens;
    uint256 public totalSupply;
    function accrueInterest() public returns (uint256) { borrowIndex += 1; }
    function mint(uint256 amt) external {
        accrueInterest();
        accountTokens[msg.sender] += amt;
        totalSupply += amt;
    }
    function redeem(uint256 tokens) external {
        accountTokens[msg.sender] -= tokens;
        totalSupply -= tokens;
    }
}
"""

# Cross-function: the public entry delegates the mutation to an internal helper
# and syncs *nowhere* — the mutation is only visible after inlining _deposit.
REWARD_DELEGATE_UNSYNCED = """
contract Farm {
    struct UserInfo { uint256 amount; }
    mapping(address => UserInfo) public userInfo;
    uint256 public accRewardPerShare;
    function updatePool() public { accRewardPerShare += 1; }
    function deposit(uint256 amt) external { _deposit(amt); }
    function _deposit(uint256 amt) internal {
        userInfo[msg.sender].amount += amt;
    }
}
"""

# Lending twin: redeem delegates the balance mutation to _redeem with no
# accrueInterest anywhere in the flow.
LEND_DELEGATE_UNSYNCED = """
contract CErc20 {
    uint256 public borrowIndex;
    mapping(address => uint256) public accountTokens;
    function accrueInterest() public returns (uint256) { borrowIndex += 1; }
    function redeem(uint256 tokens) external { _redeem(tokens); }
    function _redeem(uint256 tokens) internal {
        accountTokens[msg.sender] -= tokens;
    }
}
"""

# Reward-claim half: getReward reads what is owed (rewards[msg.sender]) with no
# updateReward sync first, so the payout is priced against a stale accumulator.
SYNTHETIX_CLAIM_UNSYNCED = """
contract StakingRewards {
    uint256 public rewardPerTokenStored;
    mapping(address => uint256) public userRewardPerTokenPaid;
    mapping(address => uint256) public rewards;
    IERC20 public rewardsToken;
    function updateReward(address account) internal { rewardPerTokenStored = 1; }
    function getReward() public {
        uint256 reward = rewards[msg.sender];
        rewards[msg.sender] = 0;
        rewardsToken.safeTransfer(msg.sender, reward);
    }
}
"""

# Claim delegated to an internal helper that reads the owed amount unsynced —
# caught cross-function.
CLAIM_DELEGATE_UNSYNCED = """
contract StakingRewards {
    uint256 public rewardPerTokenStored;
    mapping(address => uint256) public rewards;
    function updateReward(address account) internal { rewardPerTokenStored = 1; }
    function getReward() public { _payReward(); }
    function _payReward() internal {
        uint256 reward = rewards[msg.sender];
        rewards[msg.sender] = 0;
    }
}
"""

# The mutation is delegated to a same-file function invoked via this.doDeposit()
# (an external self-call). The call token still resolves to the local body, so
# the unsynced mutation is caught — this pins that this.foo() is not a blind spot.
THISCALL_DELEGATE_UNSYNCED = """
contract Farm {
    struct UserInfo { uint256 amount; }
    mapping(address => UserInfo) public userInfo;
    uint256 public accRewardPerShare;
    function updatePool() public { accRewardPerShare += 1; }
    function deposit(uint256 amt) external { this.doDeposit(amt); }
    function doDeposit(uint256 amt) public { userInfo[msg.sender].amount += amt; }
}
"""

# ── negatives ─────────────────────────────────────────────────────────────

# Synthetix done right: the updateReward modifier syncs before the mutation.
SYNTHETIX_GOOD = """
contract StakingRewards {
    uint256 public rewardPerTokenStored;
    mapping(address => uint256) public userRewardPerTokenPaid;
    mapping(address => uint256) private _balances;
    uint256 private _totalSupply;
    modifier updateReward(address account) { rewardPerTokenStored = 1; _; }
    function stake(uint256 amount) external updateReward(msg.sender) {
        _totalSupply = _totalSupply + amount;
        _balances[msg.sender] = _balances[msg.sender] + amount;
    }
    function withdraw(uint256 amount) public updateReward(msg.sender) {
        _totalSupply = _totalSupply - amount;
        _balances[msg.sender] = _balances[msg.sender] - amount;
    }
}
"""

# MasterChef done right: updatePool() is the first call in withdraw.
MASTERCHEF_GOOD = """
contract MasterChef {
    struct UserInfo { uint256 amount; uint256 rewardDebt; }
    mapping(uint256 => mapping(address => UserInfo)) public userInfo;
    uint256 public accRewardPerShare;
    function updatePool(uint256 pid) public { accRewardPerShare += 1; }
    function withdraw(uint256 pid, uint256 amt) public {
        updatePool(pid);
        UserInfo storage user = userInfo[pid][msg.sender];
        user.amount = user.amount - amt;
    }
}
"""

# emergencyWithdraw deliberately forfeits rewards — must never be flagged.
EMERGENCY_WITHDRAW = """
contract MasterChef {
    struct UserInfo { uint256 amount; uint256 rewardDebt; }
    mapping(uint256 => mapping(address => UserInfo)) public userInfo;
    uint256 public accRewardPerShare;
    function updatePool(uint256 pid) public { accRewardPerShare += 1; }
    function emergencyWithdraw(uint256 pid) public {
        UserInfo storage user = userInfo[pid][msg.sender];
        user.amount = 0;
        user.rewardDebt = 0;
    }
}
"""

# Delegating wrapper: the public entry point carries the sync modifier; the
# mutation lives in an internal helper. Cross-function inlining now exposes the
# mutation, and the modifier on the entry sig keeps it correctly silent.
DELEGATING_WRAPPER = """
contract Farm {
    struct UserInfo { uint256 amount; }
    mapping(address => UserInfo) public userInfo;
    uint256 public accRewardPerShare;
    modifier updateReward() { accRewardPerShare += 1; _; }
    function deposit(uint256 amt) external updateReward() { _deposit(amt); }
    function _deposit(uint256 amt) internal {
        userInfo[msg.sender].amount += amt;
    }
}
"""

# Safe delegation via an inline sync call before the delegate: updatePool() runs
# first, then the mutation happens inside the inlined _deposit.
DELEGATE_SYNC_FIRST = """
contract Farm {
    struct UserInfo { uint256 amount; }
    mapping(address => UserInfo) public userInfo;
    uint256 public accRewardPerShare;
    function updatePool() public { accRewardPerShare += 1; }
    function deposit(uint256 amt) external { updatePool(); _deposit(amt); }
    function _deposit(uint256 amt) internal {
        userInfo[msg.sender].amount += amt;
    }
}
"""

# Safe delegation where the helper itself syncs before mutating: the inlined
# body carries updatePool() ahead of the balance write.
DELEGATE_HELPER_SYNCS = """
contract Farm {
    struct UserInfo { uint256 amount; }
    mapping(address => UserInfo) public userInfo;
    uint256 public accRewardPerShare;
    function updatePool() public { accRewardPerShare += 1; }
    function deposit(uint256 amt) external { _deposit(amt); }
    function _deposit(uint256 amt) internal {
        updatePool();
        userInfo[msg.sender].amount += amt;
    }
}
"""

# Claim done right (modifier): updateReward syncs before the owed amount is read.
CLAIM_MODIFIER_GOOD = """
contract StakingRewards {
    uint256 public rewardPerTokenStored;
    mapping(address => uint256) public rewards;
    IERC20 public rewardsToken;
    modifier updateReward(address account) { rewardPerTokenStored = 1; _; }
    function getReward() public updateReward(msg.sender) {
        uint256 reward = rewards[msg.sender];
        rewards[msg.sender] = 0;
        rewardsToken.safeTransfer(msg.sender, reward);
    }
}
"""

# Claim done right (inline sync call): updateReward() runs before the read.
CLAIM_SYNC_CALL_GOOD = """
contract StakingRewards {
    uint256 public rewardPerTokenStored;
    mapping(address => uint256) public rewards;
    function updateReward(address account) internal { rewardPerTokenStored = 1; }
    function getReward() public {
        updateReward(msg.sender);
        uint256 reward = rewards[msg.sender];
        rewards[msg.sender] = 0;
    }
}
"""

# Compound done right: accrueInterest() precedes the mutation.
COMPOUND_GOOD = """
contract CErc20 {
    uint256 public exchangeRateStored;
    uint256 public borrowIndex;
    mapping(address => uint256) public accountTokens;
    uint256 public totalSupply;
    function accrueInterest() public returns (uint256) { borrowIndex += 1; }
    function redeem(uint256 tokens) external {
        accrueInterest();
        accountTokens[msg.sender] -= tokens;
        totalSupply -= tokens;
    }
}
"""

# A plain ERC-20: no accumulator and no sync routine, so the fingerprint gate
# keeps it silent even though transfer mutates _balances.
PLAIN_ERC20 = """
contract Token {
    mapping(address => uint256) private _balances;
    uint256 private _totalSupply;
    function transfer(address to, uint256 amt) external {
        _balances[msg.sender] -= amt;
        _balances[to] += amt;
    }
    function deposit(uint256 amt) external {
        _balances[msg.sender] += amt;
        _totalSupply += amt;
    }
}
"""


class TestPositives:
    def test_masterchef_unsynced_withdraw(self):
        dets = {f.detector for f in scan_findings([("m.sol", MASTERCHEF_BAD_WITHDRAW)])}
        assert dets == {"unsynced-reward-accrual"}  # deposit syncs; only withdraw

    def test_masterchef_flags_withdraw_not_deposit(self):
        issues = find_accrual_issues([("m.sol", MASTERCHEF_BAD_WITHDRAW)])
        assert len(issues) == 1
        assert issues[0].snippet == "withdraw(...)"

    def test_synthetix_missing_modifier(self):
        dets = {f.detector for f in scan_findings([("s.sol", SYNTHETIX_BAD_STAKE)])}
        assert "unsynced-reward-accrual" in dets

    def test_compound_unsynced_redeem(self):
        dets = {f.detector for f in scan_findings([("c.sol", COMPOUND_BAD_REDEEM)])}
        assert dets == {"unsynced-interest-accrual"}  # mint accrues; only redeem

    def test_reward_delegated_mutation_unsynced(self):
        # deposit delegates to _deposit and syncs nowhere; caught cross-function.
        issues = find_accrual_issues([("f.sol", REWARD_DELEGATE_UNSYNCED)])
        assert len(issues) == 1
        assert issues[0].shape == "unsynced-reward-accrual"
        assert issues[0].snippet == "deposit(...)"

    def test_lend_delegated_mutation_unsynced(self):
        dets = {f.detector for f in scan_findings([("c.sol", LEND_DELEGATE_UNSYNCED)])}
        assert dets == {"unsynced-interest-accrual"}

    def test_reward_claim_unsynced(self):
        # getReward reads rewards[msg.sender] with no updateReward sync first.
        dets = {f.detector for f in scan_findings([("s.sol", SYNTHETIX_CLAIM_UNSYNCED)])}
        assert dets == {"unsynced-reward-claim"}

    def test_reward_claim_delegated_unsynced(self):
        issues = find_accrual_issues([("s.sol", CLAIM_DELEGATE_UNSYNCED)])
        assert len(issues) == 1
        assert issues[0].shape == "unsynced-reward-claim"
        assert issues[0].snippet == "getReward(...)"

    def test_thiscall_delegated_mutation_unsynced(self):
        # A same-file mutation reached via this.doDeposit() is still resolved.
        issues = find_accrual_issues([("f.sol", THISCALL_DELEGATE_UNSYNCED)])
        assert len(issues) == 1
        assert issues[0].shape == "unsynced-reward-accrual"
        assert issues[0].snippet == "deposit(...)"

    def test_finding_metadata(self):
        f = next(
            f for f in scan_findings([("m.sol", MASTERCHEF_BAD_WITHDRAW)])
            if f.detector == "unsynced-reward-accrual"
        )
        assert f.severity == "high"
        assert f.confidence == "medium"
        assert f.description.startswith("[reward-accounting]")
        assert f.line > 0


class TestNegatives:
    def test_safe_idioms_are_silent(self):
        for label, src in [
            ("synthetix-modifier", SYNTHETIX_GOOD),
            ("masterchef-inline-sync", MASTERCHEF_GOOD),
            ("emergency-withdraw", EMERGENCY_WITHDRAW),
            ("delegating-wrapper", DELEGATING_WRAPPER),
            ("delegate-sync-first", DELEGATE_SYNC_FIRST),
            ("delegate-helper-syncs", DELEGATE_HELPER_SYNCS),
            ("claim-modifier", CLAIM_MODIFIER_GOOD),
            ("claim-sync-call", CLAIM_SYNC_CALL_GOOD),
            ("compound-accrues", COMPOUND_GOOD),
            ("plain-erc20", PLAIN_ERC20),
        ]:
            assert find_accrual_issues([(f"{label}.sol", src)]) == [], label

    def test_sync_call_only_in_comment_still_flags(self):
        # strip_noncode blanks comments, so an updatePool mention that lives only
        # in a comment does not count as a real sync call.
        src = """
contract MasterChef {
    struct UserInfo { uint256 amount; }
    mapping(address => UserInfo) public userInfo;
    uint256 public accRewardPerShare;
    function updatePool() public { accRewardPerShare += 1; }
    function withdraw(uint256 amt) external {
        // remember to updatePool() before touching the balance
        userInfo[msg.sender].amount -= amt;
    }
}
"""
        dets = {f.detector for f in scan_findings([("s.sol", src)])}
        assert dets == {"unsynced-reward-accrual"}


class TestFold:
    def test_fold_appends_a_run(self):
        data = fold_into_static_analysis(
            None, scan_findings([("m.sol", MASTERCHEF_BAD_WITHDRAW)]))
        run = next(r for r in data["runs"] if r["tool"] == "accrual-scan")
        assert run["findings"]

    def test_fold_preserves_existing_runs(self):
        base = fold_into_static_analysis(
            None, scan_findings([("m.sol", MASTERCHEF_BAD_WITHDRAW)]))
        merged = fold_into_static_analysis(
            base, scan_findings([("c.sol", COMPOUND_BAD_REDEEM)]))
        assert sum(1 for r in merged["runs"] if r["tool"] == "accrual-scan") == 2
