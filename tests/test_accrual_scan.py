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

# Delegating wrapper where the *helper* carries the sync modifier (not the
# entry): deposit delegates to _deposit which runs updatePool as a modifier
# before the balance write. Cross-function inlining must preserve the helper's
# modifier, so the flow syncs-before-mutates and stays silent.
HELPER_MODIFIER_REWARD = """
contract Farm {
    struct UserInfo { uint256 amount; }
    mapping(address => UserInfo) public userInfo;
    uint256 public accRewardPerShare;
    modifier updatePool() { accRewardPerShare += 1; _; }
    function deposit(uint256 amt) external { _deposit(amt); }
    function _deposit(uint256 amt) internal updatePool {
        userInfo[msg.sender].amount += amt;
    }
}
"""

# Same shape, modifier taking arguments — the sentinel must survive the
# parenthesised modifier call, not just a bare modifier name.
HELPER_MODIFIER_REWARD_ARGS = """
contract StakingRewards {
    uint256 public rewardPerTokenStored;
    mapping(address => uint256) private _balances;
    uint256 private _totalSupply;
    modifier updateReward(address a) { rewardPerTokenStored = 1; _; }
    function stake(uint256 amount) external { _stake(amount); }
    function _stake(uint256 amount) internal updateReward(msg.sender) {
        _totalSupply = _totalSupply + amount;
        _balances[msg.sender] = _balances[msg.sender] + amount;
    }
}
"""

# Lending twin: redeem delegates to _redeem which carries the accrueInterest
# modifier, so the interest index is synced before the balance mutation.
HELPER_MODIFIER_LEND = """
contract CErc20 {
    uint256 public borrowIndex;
    mapping(address => uint256) public accountTokens;
    modifier accrueInterest() { borrowIndex += 1; _; }
    function redeem(uint256 tokens) external { _redeem(tokens); }
    function _redeem(uint256 tokens) internal accrueInterest {
        accountTokens[msg.sender] -= tokens;
    }
}
"""

# Claim twin: getReward delegates to a helper that reads the owed amount but
# carries the updateReward modifier, so the accumulator is synced first.
HELPER_MODIFIER_CLAIM = """
contract StakingRewards {
    uint256 public rewardPerTokenStored;
    mapping(address => uint256) public rewards;
    modifier updateReward() { rewardPerTokenStored = 1; _; }
    function getReward() public { _payReward(); }
    function _payReward() internal updateReward {
        uint256 reward = rewards[msg.sender];
        rewards[msg.sender] = 0;
    }
}
"""

# Guard against the sentinel over-silencing: the helper carries a *non-sync*
# modifier (nonReentrant) and nothing in the flow ever syncs, so the unsynced
# mutation must still be flagged.
HELPER_NONSYNC_MODIFIER_UNSYNCED = """
contract Farm {
    struct UserInfo { uint256 amount; }
    mapping(address => UserInfo) public userInfo;
    uint256 public accRewardPerShare;
    function updatePool() public { accRewardPerShare += 1; }
    modifier nonReentrant() { _; }
    function deposit(uint256 amt) external { _deposit(amt); }
    function _deposit(uint256 amt) internal nonReentrant {
        userInfo[msg.sender].amount += amt;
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


class TestHelperCarriesModifier:
    """Regression: cross-function inlining must not drop a sync *modifier* that
    lives on the delegated helper's signature (issue: helper-modifier FP)."""

    def test_reward_helper_modifier_is_silent(self):
        # deposit -> _deposit() internal updatePool: synced via the helper's
        # modifier; before the fix this false-positived as unsynced-reward-accrual.
        assert find_accrual_issues([("f.sol", HELPER_MODIFIER_REWARD)]) == []

    def test_reward_helper_modifier_with_args_is_silent(self):
        assert find_accrual_issues([("s.sol", HELPER_MODIFIER_REWARD_ARGS)]) == []

    def test_lend_helper_modifier_is_silent(self):
        assert find_accrual_issues([("c.sol", HELPER_MODIFIER_LEND)]) == []

    def test_claim_helper_modifier_is_silent(self):
        assert find_accrual_issues([("s.sol", HELPER_MODIFIER_CLAIM)]) == []

    def test_nonsync_helper_modifier_still_flags(self):
        # A non-sync modifier on the helper must NOT silence a genuinely unsynced
        # mutation — the sentinel is specific to the sync routine.
        issues = find_accrual_issues([("f.sol", HELPER_NONSYNC_MODIFIER_UNSYNCED)])
        assert len(issues) == 1
        assert issues[0].shape == "unsynced-reward-accrual"
        assert issues[0].snippet == "deposit(...)"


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


# -- scan_repo wiring (#2583) ------------------------------------------------
# The `scan_repo` shell — the entire CLI/MCP entry path for this detector — had
# every body statement missed by the full suite, so a regression in how the repo
# is read (a changed gather_sources signature, a lost in-scope filter) would have
# reached a real audit with the detector silently finding nothing. "Empty" would
# have read as "clean". (#2583)


def test_scan_repo_reads_repo_sources(tmp_path):
    from audit_core.phases.p3_automated_triage.accrual_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(MASTERCHEF_BAD_WITHDRAW)
    findings = scan_repo(tmp_path)
    assert findings, "scan_repo found nothing in a repo the pure core flags"
    assert {f.detector for f in findings} == {
        f.detector for f in scan_findings([("src/Sample.sol", MASTERCHEF_BAD_WITHDRAW)])
    }


def test_scan_repo_on_an_empty_repo_is_quiet(tmp_path):
    from audit_core.phases.p3_automated_triage.accrual_scan import scan_repo

    (tmp_path / "src").mkdir()
    assert scan_repo(tmp_path) == []


def test_scan_repo_folds_into_static_analysis(tmp_path):
    from audit_core.phases.p3_automated_triage.accrual_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(MASTERCHEF_BAD_WITHDRAW)
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    assert data["runs"], "the scan_repo path must reach static-analysis.json"
    assert data["runs"][-1]["findings"]
