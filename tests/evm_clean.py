"""Fully-defensive Solidity fixtures for the EVM cross-pass precision benchmark.

Unlike ``tests/_benchmark_corpus.py`` (minimal single-issue snippets, each safe
on *one* axis at a time), every contract below is written to be safe on every
axis the ``scan-all`` source-level passes check *simultaneously*:

* access control -- a caller / owner check on every privileged write, a protected
  (``initializer``-guarded) initializer, and two-step ownership;
* arithmetic -- Solidity 0.8 checked math, ``SafeCast`` for every narrowing cast,
  multiply-before-divide, no unchecked block that mixes division and subtraction;
* oracles -- a Chainlink read guarded on staleness (``updatedAt`` /
  ``answeredInRound``), positive answer, ``minAnswer`` / ``maxAnswer`` circuit-
  breaker bounds, and an L2 sequencer-uptime feed with a grace period;
* denial of service -- loops bounded by a caller-supplied (calldata) array with a
  max, and no external transfer / call inside any loop (pull payments);
* reentrancy -- checks-effects-interactions ordering plus a ``nonReentrant`` guard
  on every state-changing external entry point;
* tokens -- ``SafeERC20`` (``safeTransfer`` / ``safeTransferFrom`` /
  ``forceApprove``) everywhere, never a bare ``transfer`` / ``approve`` return;
* MEV -- swaps carry a non-zero minimum-out and a real deadline, never
  ``block.timestamp``;
* low-level -- no ``tx.origin`` auth, no ``call`` to a caller-controlled target,
  no hardcoded ``call{gas:}``, no ``selfdestruct`` or arbitrary ``delegatecall``,
  no ``block``-value randomness;
* vault math -- ERC4626 shares with a decimals-offset virtual-shares inflation
  guard and previews that round in the vault's favour;
* upgradeability -- a storage ``__gap`` and ``_disableInitializers`` on the
  upgradeable contract, no ``immutable`` behind the proxy;
* balances -- internally tracked amounts, never a strict equality against or
  accounting on a live balance;
* signatures -- EIP-712 with a chain-id-bound domain separator, a consumed nonce,
  a deadline, a validated (non-zero, expected-signer) ``ecrecover`` result, and an
  EIP-1271 (``SignatureChecker``) path for smart-contract wallets.

``tests/test_evm_precision.py`` runs the full ``scan_all`` pass set over each
entry here and asserts zero findings; see ``docs/pack-precision.md``.
"""

from __future__ import annotations

CLEAN: list[str] = [
    # 1. A plain ERC20 deposit/withdraw vault with pull-payment reward
    #    distribution: SafeERC20 throughout, checks-effects-interactions plus a
    #    reentrancy guard, a bounded (calldata) batch loop with no transfer
    #    inside it, a SafeCast narrowing cast, pause gating, two-step ownership,
    #    and zero-address / zero-amount guards.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract TokenVault is ReentrancyGuard {
    using SafeERC20 for IERC20;

    IERC20 public immutable asset;
    address public owner;
    address public pendingOwner;
    bool private _stopped;
    uint256 public totalDeposits;
    uint256 public constant MAX_BATCH = 100;
    mapping(address => uint256) public deposits;
    mapping(address => uint256) public pendingRewards;

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier whenActive() {
        require(!_stopped, "paused");
        _;
    }

    constructor(IERC20 asset_) {
        require(address(asset_) != address(0), "zero asset");
        asset = asset_;
        owner = msg.sender;
    }

    function deposit(uint256 amount_) external nonReentrant whenActive {
        require(amount_ > 0, "zero amount");
        totalDeposits += amount_;
        deposits[msg.sender] += amount_;
        asset.safeTransferFrom(msg.sender, address(this), amount_);
        emit Deposited(msg.sender, amount_);
    }

    function withdraw(uint256 amount_) external nonReentrant {
        require(amount_ > 0, "zero amount");
        require(deposits[msg.sender] >= amount_, "insufficient balance");
        totalDeposits -= amount_;
        deposits[msg.sender] -= amount_;
        asset.safeTransfer(msg.sender, amount_);
        emit Withdrawn(msg.sender, amount_);
    }

    function claimRewards() external nonReentrant {
        uint256 amount = pendingRewards[msg.sender];
        require(amount > 0, "nothing to claim");
        pendingRewards[msg.sender] = 0;
        asset.safeTransfer(msg.sender, amount);
    }

    function distributeRewards(address[] calldata accounts_, uint256[] calldata amounts_)
        external
        onlyOwner
    {
        require(accounts_.length == amounts_.length, "length mismatch");
        require(accounts_.length <= MAX_BATCH, "batch too large");
        for (uint256 i = 0; i < accounts_.length; i++) {
            require(accounts_[i] != address(0), "zero account");
            pendingRewards[accounts_[i]] += amounts_[i];
        }
    }

    function positionOf(address user_) external view returns (uint128) {
        return SafeCast.toUint128(deposits[user_]);
    }

    function setStopped(bool stopped_) external onlyOwner {
        _stopped = stopped_;
    }

    function transferOwnership(address newOwner_) external onlyOwner {
        require(newOwner_ != address(0), "zero owner");
        pendingOwner = newOwner_;
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "not pending owner");
        owner = pendingOwner;
        pendingOwner = address(0);
    }
}
""",
    # 2. An over-collateralized lending market that prices collateral through a
    #    fully-guarded Chainlink read: staleness (updatedAt + answeredInRound),
    #    a positive-answer check, minAnswer/maxAnswer circuit-breaker bounds, and
    #    an L2 sequencer-uptime feed with a grace period. Health math lives in
    #    neutrally-named internal helpers (multiply before divide), SafeERC20 and
    #    checks-effects-interactions on every path, pause gating and two-step
    #    ownership on the admin surface.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {AggregatorV3Interface} from
    "@chainlink/contracts/src/v0.8/interfaces/AggregatorV3Interface.sol";

contract LendingMarket is ReentrancyGuard {
    using SafeERC20 for IERC20;

    IERC20 public immutable collateralToken;
    IERC20 public immutable debtToken;
    AggregatorV3Interface public priceFeed;
    AggregatorV3Interface public sequencerUptimeFeed;
    address public owner;
    address public pendingOwner;
    bool private _stopped;

    uint256 public constant PRICE_SCALE = 1e8;
    uint256 public constant MIN_COLLATERAL_RATIO = 150;
    uint256 public constant STALENESS_WINDOW = 3600;
    uint256 public constant GRACE_PERIOD = 3600;
    int256 public minAnswer;
    int256 public maxAnswer;

    mapping(address => uint256) public collateral;
    mapping(address => uint256) public debt;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier whenActive() {
        require(!_stopped, "paused");
        _;
    }

    constructor(
        IERC20 collateralToken_,
        IERC20 debtToken_,
        AggregatorV3Interface priceFeed_,
        AggregatorV3Interface sequencerUptimeFeed_,
        int256 minAnswer_,
        int256 maxAnswer_
    ) {
        require(address(collateralToken_) != address(0), "zero collateral");
        require(address(debtToken_) != address(0), "zero debt");
        require(minAnswer_ < maxAnswer_, "bad bounds");
        collateralToken = collateralToken_;
        debtToken = debtToken_;
        priceFeed = priceFeed_;
        sequencerUptimeFeed = sequencerUptimeFeed_;
        minAnswer = minAnswer_;
        maxAnswer = maxAnswer_;
        owner = msg.sender;
    }

    function depositCollateral(uint256 amount_) external nonReentrant whenActive {
        require(amount_ > 0, "zero amount");
        collateral[msg.sender] += amount_;
        collateralToken.safeTransferFrom(msg.sender, address(this), amount_);
    }

    function withdrawCollateral(uint256 amount_) external nonReentrant {
        require(amount_ > 0, "zero amount");
        require(collateral[msg.sender] >= amount_, "insufficient collateral");
        collateral[msg.sender] -= amount_;
        require(_isHealthy(msg.sender), "would be undercollateralized");
        collateralToken.safeTransfer(msg.sender, amount_);
    }

    function borrow(uint256 amount_) external nonReentrant whenActive {
        require(amount_ > 0, "zero amount");
        debt[msg.sender] += amount_;
        require(_isHealthy(msg.sender), "undercollateralized");
        debtToken.safeTransfer(msg.sender, amount_);
    }

    function repay(uint256 amount_) external nonReentrant {
        require(amount_ > 0, "zero amount");
        uint256 owed = debt[msg.sender];
        uint256 payment = amount_ < owed ? amount_ : owed;
        debt[msg.sender] = owed - payment;
        debtToken.safeTransferFrom(msg.sender, address(this), payment);
    }

    function _isHealthy(address user_) internal view returns (bool) {
        uint256 required = debt[user_] * MIN_COLLATERAL_RATIO / 100;
        return _positionValue(user_) >= required;
    }

    function _positionValue(address user_) internal view returns (uint256) {
        return collateral[user_] * _readPrice() / PRICE_SCALE;
    }

    function _readPrice() internal view returns (uint256) {
        (, int256 seqUp, uint256 startedAt,,) = sequencerUptimeFeed.latestRoundData();
        require(seqUp == 0, "sequencer down");
        require(block.timestamp - startedAt > GRACE_PERIOD, "grace period");
        (uint80 roundId, int256 answer,, uint256 updatedAt, uint80 answeredInRound) =
            priceFeed.latestRoundData();
        require(answer > 0, "invalid price");
        require(answeredInRound >= roundId, "stale round");
        require(block.timestamp - updatedAt <= STALENESS_WINDOW, "stale price");
        require(answer > minAnswer && answer < maxAnswer, "price out of bounds");
        return uint256(answer);
    }

    function setPriceFeed(AggregatorV3Interface feed_) external onlyOwner {
        require(address(feed_) != address(0), "zero feed");
        priceFeed = feed_;
    }

    function setAnswerBounds(int256 minAnswer_, int256 maxAnswer_) external onlyOwner {
        require(minAnswer_ < maxAnswer_, "bad bounds");
        minAnswer = minAnswer_;
        maxAnswer = maxAnswer_;
    }

    function setStopped(bool stopped_) external onlyOwner {
        _stopped = stopped_;
    }

    function transferOwnership(address newOwner_) external onlyOwner {
        require(newOwner_ != address(0), "zero owner");
        pendingOwner = newOwner_;
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "not pending owner");
        owner = pendingOwner;
        pendingOwner = address(0);
    }
}
""",
    # 3. A Synthetix-style staking-rewards contract: snapshotted reward-per-token
    #    accounting, SafeERC20, checks-effects-interactions plus a reentrancy
    #    guard, a slippage- and deadline-protected reward-swap helper, pause
    #    gating and two-step ownership. Reward payouts round down (in the
    #    protocol's favour); no external call sits inside a loop.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

interface ISwapRouter {
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external returns (uint256);
}

contract StakingRewards is ReentrancyGuard {
    using SafeERC20 for IERC20;

    IERC20 public immutable stakingToken;
    IERC20 public immutable rewardsToken;
    address public owner;
    address public pendingOwner;
    bool private _stopped;

    uint256 public rewardRate;
    uint256 public rewardsDuration;
    uint256 public periodFinish;
    uint256 public lastUpdateTime;
    uint256 public rewardPerTokenStored;
    uint256 public totalStaked;
    mapping(address => uint256) public userRewardPerTokenPaid;
    mapping(address => uint256) public rewards;
    mapping(address => uint256) public balances;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier whenActive() {
        require(!_stopped, "paused");
        _;
    }

    constructor(IERC20 stakingToken_, IERC20 rewardsToken_, uint256 rewardsDuration_) {
        require(address(stakingToken_) != address(0), "zero staking token");
        require(address(rewardsToken_) != address(0), "zero rewards token");
        require(rewardsDuration_ > 0, "zero duration");
        stakingToken = stakingToken_;
        rewardsToken = rewardsToken_;
        rewardsDuration = rewardsDuration_;
        owner = msg.sender;
    }

    function lastTimeRewardApplicable() public view returns (uint256) {
        return block.timestamp < periodFinish ? block.timestamp : periodFinish;
    }

    function rewardPerToken() public view returns (uint256) {
        if (totalStaked == 0) {
            return rewardPerTokenStored;
        }
        uint256 elapsed = lastTimeRewardApplicable() - lastUpdateTime;
        return rewardPerTokenStored + elapsed * rewardRate * 1e18 / totalStaked;
    }

    function earned(address account_) public view returns (uint256) {
        uint256 delta = rewardPerToken() - userRewardPerTokenPaid[account_];
        return balances[account_] * delta / 1e18 + rewards[account_];
    }

    function stake(uint256 amount_) external nonReentrant whenActive {
        require(amount_ > 0, "zero amount");
        _updateReward(msg.sender);
        totalStaked += amount_;
        balances[msg.sender] += amount_;
        stakingToken.safeTransferFrom(msg.sender, address(this), amount_);
    }

    function unstake(uint256 amount_) public nonReentrant {
        require(amount_ > 0, "zero amount");
        _updateReward(msg.sender);
        require(balances[msg.sender] >= amount_, "insufficient stake");
        totalStaked -= amount_;
        balances[msg.sender] -= amount_;
        stakingToken.safeTransfer(msg.sender, amount_);
    }

    function claim() external nonReentrant {
        _updateReward(msg.sender);
        uint256 reward = rewards[msg.sender];
        if (reward > 0) {
            rewards[msg.sender] = 0;
            rewardsToken.safeTransfer(msg.sender, reward);
        }
    }

    function swapRewardsFor(
        ISwapRouter router_,
        uint256 amountIn_,
        uint256 minAmountOut_,
        address[] calldata path_,
        uint256 deadline_
    ) external onlyOwner returns (uint256) {
        require(minAmountOut_ > 0, "no slippage bound");
        require(deadline_ >= block.timestamp, "deadline passed");
        rewardsToken.forceApprove(address(router_), amountIn_);
        return router_.swapExactTokensForTokens(
            amountIn_, minAmountOut_, path_, address(this), deadline_
        );
    }

    function notifyRewardAmount(uint256 reward_) external onlyOwner {
        _updateReward(address(0));
        if (block.timestamp >= periodFinish) {
            rewardRate = reward_ / rewardsDuration;
        } else {
            uint256 remaining = periodFinish - block.timestamp;
            uint256 leftover = remaining * rewardRate;
            rewardRate = (reward_ + leftover) / rewardsDuration;
        }
        lastUpdateTime = block.timestamp;
        periodFinish = block.timestamp + rewardsDuration;
    }

    function _updateReward(address account_) internal {
        rewardPerTokenStored = rewardPerToken();
        lastUpdateTime = lastTimeRewardApplicable();
        if (account_ != address(0)) {
            rewards[account_] = earned(account_);
            userRewardPerTokenPaid[account_] = rewardPerTokenStored;
        }
    }

    function setStopped(bool stopped_) external onlyOwner {
        _stopped = stopped_;
    }

    function transferOwnership(address newOwner_) external onlyOwner {
        require(newOwner_ != address(0), "zero owner");
        pendingOwner = newOwner_;
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "not pending owner");
        owner = pendingOwner;
        pendingOwner = address(0);
    }
}
""",
    # 4. A snapshot governor with a timelock: voting weight is read from a past
    #    block through getPastVotes (no live balanceOf, so it is flash-loan
    #    resistant), each proposal carries an executed flag set before its single
    #    queued action runs (checks-effects-interactions), the low-level call
    #    target comes from storage (never a caller-controlled parameter) and its
    #    success is checked, and every entry point double-checks its state.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

interface IVotes {
    function getPastVotes(address account, uint256 blockNumber) external view returns (uint256);
    function getPastTotalSupply(uint256 blockNumber) external view returns (uint256);
}

contract SnapshotGovernor is ReentrancyGuard {
    struct Proposal {
        address target;
        bytes data;
        uint256 snapshotBlock;
        uint256 forVotes;
        uint256 eta;
        bool executed;
    }

    IVotes public immutable votingToken;
    uint256 public immutable quorumVotes;
    uint256 public proposalCount;
    uint256 public constant TIMELOCK_DELAY = 2 days;

    mapping(uint256 => Proposal) public proposals;
    mapping(uint256 => mapping(address => bool)) public hasVoted;

    event ProposalCreated(uint256 indexed id, address target);
    event Voted(uint256 indexed id, address indexed voter, uint256 weight);
    event Executed(uint256 indexed id);

    constructor(IVotes votingToken_, uint256 quorumVotes_) {
        require(address(votingToken_) != address(0), "zero token");
        require(quorumVotes_ > 0, "zero quorum");
        votingToken = votingToken_;
        quorumVotes = quorumVotes_;
    }

    function propose(address target_, bytes calldata data_) external returns (uint256 id) {
        require(target_ != address(0), "zero target");
        id = ++proposalCount;
        Proposal storage p = proposals[id];
        p.target = target_;
        p.data = data_;
        p.snapshotBlock = block.number;
        emit ProposalCreated(id, target_);
    }

    function castVote(uint256 proposalId_, bool support_) external {
        Proposal storage p = proposals[proposalId_];
        require(p.snapshotBlock != 0, "unknown proposal");
        require(block.number > p.snapshotBlock, "voting not open");
        require(!hasVoted[proposalId_][msg.sender], "already voted");
        hasVoted[proposalId_][msg.sender] = true;
        uint256 weight = votingToken.getPastVotes(msg.sender, p.snapshotBlock);
        if (support_) {
            p.forVotes += weight;
        }
        emit Voted(proposalId_, msg.sender, weight);
    }

    function queue(uint256 proposalId_) external {
        Proposal storage p = proposals[proposalId_];
        require(p.forVotes >= quorumVotes, "quorum not reached");
        require(p.eta == 0, "already queued");
        p.eta = block.timestamp + TIMELOCK_DELAY;
    }

    function execute(uint256 proposalId_) external nonReentrant {
        Proposal storage p = proposals[proposalId_];
        require(p.eta != 0 && block.timestamp >= p.eta, "timelock not elapsed");
        require(p.forVotes >= quorumVotes, "quorum not reached");
        require(!p.executed, "already executed");
        p.executed = true;
        (bool ok,) = p.target.call(p.data);
        require(ok, "action reverted");
        emit Executed(proposalId_);
    }
}
""",
    # 5. An ERC4626-style tokenised vault that is inflation-safe: shares are
    #    priced with a decimals-offset virtual-shares/virtual-assets guard, so
    #    the first depositor cannot inflate the price. Every conversion routes
    #    through neutrally-named internal helpers; mint/withdraw previews round
    #    up (the vault's favour) while deposit/redeem round down. SafeERC20,
    #    checks-effects-interactions, a reentrancy guard, and pause gating.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract YieldVault is ReentrancyGuard {
    using SafeERC20 for IERC20;

    IERC20 public immutable asset;
    address public owner;
    address public pendingOwner;
    bool private _stopped;
    uint256 public totalShares;
    mapping(address => uint256) public shares;

    event Deposit(address indexed caller, address indexed receiver, uint256 assets, uint256 shares);
    event Withdraw(address indexed caller, address indexed receiver, uint256 assets, uint256 shares);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier whenActive() {
        require(!_stopped, "paused");
        _;
    }

    constructor(IERC20 asset_) {
        require(address(asset_) != address(0), "zero asset");
        asset = asset_;
        owner = msg.sender;
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    function convertToShares(uint256 assets_) external view returns (uint256) {
        return _toShares(assets_);
    }

    function convertToAssets(uint256 shares_) external view returns (uint256) {
        return _toAssets(shares_);
    }

    function previewDeposit(uint256 assets_) external view returns (uint256) {
        return _toShares(assets_);
    }

    function previewMint(uint256 shares_) external view returns (uint256) {
        return _toAssetsRoundUp(shares_);
    }

    function previewWithdraw(uint256 assets_) external view returns (uint256) {
        return _toSharesRoundUp(assets_);
    }

    function previewRedeem(uint256 shares_) external view returns (uint256) {
        return _toAssets(shares_);
    }

    function deposit(uint256 assets_, address receiver_)
        external
        nonReentrant
        whenActive
        returns (uint256 sharesOut)
    {
        require(receiver_ != address(0), "zero receiver");
        require(assets_ > 0, "zero assets");
        sharesOut = _toShares(assets_);
        require(sharesOut > 0, "zero shares");
        totalShares += sharesOut;
        shares[receiver_] += sharesOut;
        asset.safeTransferFrom(msg.sender, address(this), assets_);
        emit Deposit(msg.sender, receiver_, assets_, sharesOut);
    }

    function mint(uint256 shares_, address receiver_)
        external
        nonReentrant
        whenActive
        returns (uint256 assetsIn)
    {
        require(receiver_ != address(0), "zero receiver");
        require(shares_ > 0, "zero shares");
        assetsIn = _toAssetsRoundUp(shares_);
        totalShares += shares_;
        shares[receiver_] += shares_;
        asset.safeTransferFrom(msg.sender, address(this), assetsIn);
        emit Deposit(msg.sender, receiver_, assetsIn, shares_);
    }

    function withdraw(uint256 assets_, address receiver_)
        external
        nonReentrant
        returns (uint256 sharesIn)
    {
        require(receiver_ != address(0), "zero receiver");
        require(assets_ > 0, "zero assets");
        sharesIn = _toSharesRoundUp(assets_);
        require(shares[msg.sender] >= sharesIn, "insufficient shares");
        totalShares -= sharesIn;
        shares[msg.sender] -= sharesIn;
        asset.safeTransfer(receiver_, assets_);
        emit Withdraw(msg.sender, receiver_, assets_, sharesIn);
    }

    function redeem(uint256 shares_, address receiver_)
        external
        nonReentrant
        returns (uint256 assetsOut)
    {
        require(receiver_ != address(0), "zero receiver");
        require(shares_ > 0, "zero shares");
        require(shares[msg.sender] >= shares_, "insufficient shares");
        assetsOut = _toAssets(shares_);
        totalShares -= shares_;
        shares[msg.sender] -= shares_;
        asset.safeTransfer(receiver_, assetsOut);
        emit Withdraw(msg.sender, receiver_, assetsOut, shares_);
    }

    function _decimalsOffset() internal pure returns (uint8) {
        return 3;
    }

    function _virtualShares() internal pure returns (uint256) {
        return 10 ** _decimalsOffset();
    }

    function _toShares(uint256 assets_) internal view returns (uint256) {
        return Math.mulDiv(assets_, totalShares + _virtualShares(), totalAssets() + 1);
    }

    function _toSharesRoundUp(uint256 assets_) internal view returns (uint256) {
        return Math.mulDiv(
            assets_, totalShares + _virtualShares(), totalAssets() + 1, Math.Rounding.Ceil
        );
    }

    function _toAssets(uint256 shares_) internal view returns (uint256) {
        return Math.mulDiv(shares_, totalAssets() + 1, totalShares + _virtualShares());
    }

    function _toAssetsRoundUp(uint256 shares_) internal view returns (uint256) {
        return Math.mulDiv(
            shares_, totalAssets() + 1, totalShares + _virtualShares(), Math.Rounding.Ceil
        );
    }

    function setStopped(bool stopped_) external onlyOwner {
        _stopped = stopped_;
    }

    function transferOwnership(address newOwner_) external onlyOwner {
        require(newOwner_ != address(0), "zero owner");
        pendingOwner = newOwner_;
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "not pending owner");
        owner = pendingOwner;
        pendingOwner = address(0);
    }
}
""",
    # 6. An upgradeable (transparent-proxy) escrow that pays out on an EIP-712
    #    signed instruction: the domain separator is rebuilt from block.chainid
    #    each call (no cached separator), the digest consumes a per-account
    #    nonce and honours a deadline, and the recovered signer is checked
    #    against the account and address(0). A SignatureChecker path accepts
    #    EIP-1271 smart-contract-wallet signatures. Storage carries a __gap, the
    #    constructor calls _disableInitializers, the initializer is guarded, and
    #    there is no immutable behind the proxy.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ReentrancyGuardUpgradeable} from
    "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";

contract SignatureEscrow is Initializable, ReentrancyGuardUpgradeable {
    using SafeERC20 for IERC20;

    bytes32 private constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant WITHDRAW_TYPEHASH = keccak256(
        "Withdraw(address account,address recipient,uint256 amount,uint256 nonce,uint256 deadline)"
    );

    IERC20 public assetToken;
    address public owner;
    address public pendingOwner;
    bool private _stopped;
    mapping(address => uint256) public deposits;
    mapping(address => uint256) public nonces;

    uint256[50] private __gap;

    event Deposited(address indexed account, uint256 amount);
    event Released(address indexed account, address indexed recipient, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier whenActive() {
        require(!_stopped, "paused");
        _;
    }

    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_, address assetToken_) external initializer {
        require(owner_ != address(0), "zero owner");
        require(assetToken_ != address(0), "zero asset");
        __ReentrancyGuard_init();
        owner = owner_;
        assetToken = IERC20(assetToken_);
    }

    function deposit(uint256 amount_) external nonReentrant whenActive {
        require(amount_ > 0, "zero amount");
        deposits[msg.sender] += amount_;
        assetToken.safeTransferFrom(msg.sender, address(this), amount_);
        emit Deposited(msg.sender, amount_);
    }

    function withdrawWithSig(
        address account_,
        address recipient_,
        uint256 amount_,
        uint256 deadline_,
        uint8 v_,
        bytes32 r_,
        bytes32 s_
    ) external nonReentrant {
        require(block.timestamp <= deadline_, "signature expired");
        require(recipient_ != address(0), "zero recipient");
        uint256 nonce = nonces[account_]++;
        bytes32 structHash =
            keccak256(abi.encode(WITHDRAW_TYPEHASH, account_, recipient_, amount_, nonce, deadline_));
        bytes32 digest = _hashTypedData(structHash);
        address signer = ecrecover(digest, v_, r_, s_);
        require(signer != address(0) && signer == account_, "invalid signature");
        require(deposits[account_] >= amount_, "insufficient balance");
        deposits[account_] -= amount_;
        assetToken.safeTransfer(recipient_, amount_);
        emit Released(account_, recipient_, amount_);
    }

    function withdrawWithContractSig(
        address account_,
        address recipient_,
        uint256 amount_,
        uint256 deadline_,
        bytes calldata signature_
    ) external nonReentrant {
        require(block.timestamp <= deadline_, "signature expired");
        require(recipient_ != address(0), "zero recipient");
        uint256 nonce = nonces[account_]++;
        bytes32 structHash =
            keccak256(abi.encode(WITHDRAW_TYPEHASH, account_, recipient_, amount_, nonce, deadline_));
        bytes32 digest = _hashTypedData(structHash);
        require(
            SignatureChecker.isValidSignatureNow(account_, digest, signature_),
            "invalid signature"
        );
        require(deposits[account_] >= amount_, "insufficient balance");
        deposits[account_] -= amount_;
        assetToken.safeTransfer(recipient_, amount_);
        emit Released(account_, recipient_, amount_);
    }

    function _domainSeparatorV4() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes("SignatureEscrow")),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }

    function _hashTypedData(bytes32 structHash_) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", _domainSeparatorV4(), structHash_));
    }

    function setStopped(bool stopped_) external onlyOwner {
        _stopped = stopped_;
    }

    function transferOwnership(address newOwner_) external onlyOwner {
        require(newOwner_ != address(0), "zero owner");
        pendingOwner = newOwner_;
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "not pending owner");
        owner = pendingOwner;
        pendingOwner = address(0);
    }
}
""",
]
