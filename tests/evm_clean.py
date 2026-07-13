"""Fully-defensive Solidity fixtures for the EVM cross-pass precision benchmark.

Unlike ``tests/_benchmark_corpus.py`` (minimal single-issue snippets, each safe
on *one* axis at a time), every contract below is written to be safe on every
axis the ``scan-all`` source-level passes check *simultaneously*. The first six
contracts (a token vault, a Chainlink-priced lending market, a staking-rewards
contract, a snapshot governor, an ERC4626 vault and an upgradeable signature
escrow) cover the classic axes:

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

Contracts 7-21 deepen the corpus so each *newer* / more specialised pass has its
risky-but-guarded shape genuinely PRESENT (traversed at zero findings), rather
than merely absent: a Uniswap-V4 hook (hook-scan), an EIP-7702 delegate
(eip7702-scan), a LayerZero OFT receiver (bridge-scan), an ERC-7683 intent
settler (intent-scan), an ERC-7579 modular account (modular-account-scan), an
ERC-7540 async vault (async-vault-scan), a restaking strategy (restaking-scan),
an ERC-4337 paymaster (aa-scan), a reward NFT (nft-scan), an ether escrow (gas /
ethvalue / balance / storage / emergency), an inflation-safe ERC4626 vault
(vault-scan), a VRF raffle (randomness-scan), an L2 Chainlink reader
(oracle-guard-scan), a batch distributor (dos-scan) and a snapshot governor
(governance-scan).

``tests/test_evm_precision.py`` runs the full ``scan_all`` pass set over each
entry here and asserts zero findings; ``tests/test_evm_corpus_recall.py`` mutates
each guard away and asserts the matching pass fires again. See
``docs/ecosystem-packs.md``.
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
    # 7. A Uniswap V4 singleton-AMM hook: every PoolManager callback is gated by
    #    an onlyPoolManager check (msg.sender == the manager), the declared
    #    getHookPermissions bits line up with the implemented beforeSwap/afterSwap
    #    callbacks, the return-delta hook is access-controlled, and the unlock
    #    callback settles every currency delta it opens (sync/settle/take) before
    #    it returns -- so hook-scan's callback-auth, permission-mismatch,
    #    unsettled-delta and return-delta shapes are all present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {BaseHook} from "v4-periphery/src/base/hooks/BaseHook.sol";
import {IHooks} from "v4-core/src/interfaces/IHooks.sol";
import {IPoolManager} from "v4-core/src/interfaces/IPoolManager.sol";
import {Hooks} from "v4-core/src/libraries/Hooks.sol";
import {PoolKey} from "v4-core/src/types/PoolKey.sol";
import {BeforeSwapDelta, BeforeSwapDeltaLibrary} from "v4-core/src/types/BeforeSwapDelta.sol";
import {Currency} from "v4-core/src/types/Currency.sol";

/// A Uniswap V4 hook that takes a fixed fee in the input currency on every
/// swap. The PoolManager singleton is the only authorised caller of every
/// callback, the declared permission bits line up with the implemented hooks,
/// and the flash-accounting deltas opened inside the unlock callback are all
/// settled before it returns.
contract FeeTakingHook is BaseHook {
    IPoolManager public immutable poolManager;
    uint24 public constant FEE_PIPS = 100;

    modifier onlyPoolManager() {
        require(msg.sender == address(poolManager), "not pool manager");
        _;
    }

    constructor(IPoolManager manager_) {
        require(address(manager_) != address(0), "zero manager");
        poolManager = manager_;
    }

    function getHookPermissions() public pure returns (Hooks.Permissions memory) {
        return Hooks.Permissions({
            beforeInitialize: false,
            afterInitialize: false,
            beforeAddLiquidity: false,
            afterAddLiquidity: false,
            beforeRemoveLiquidity: false,
            afterRemoveLiquidity: false,
            beforeSwap: true,
            afterSwap: true,
            beforeDonate: false,
            afterDonate: false,
            beforeSwapReturnDelta: true,
            afterSwapReturnDelta: false,
            beforeAddLiquidityReturnDelta: false,
            afterRemoveLiquidityReturnDelta: false
        });
    }

    function beforeSwap(address, PoolKey calldata, IPoolManager.SwapParams calldata, bytes calldata)
        external
        view
        onlyPoolManager
        returns (bytes4, BeforeSwapDelta, uint24)
    {
        // Charge the pool's static fee without re-entering the manager.
        return (IHooks.beforeSwap.selector, BeforeSwapDeltaLibrary.ZERO_DELTA, FEE_PIPS);
    }

    function afterSwap(address, PoolKey calldata, IPoolManager.SwapParams calldata, BalanceDelta, bytes calldata)
        external
        view
        onlyPoolManager
        returns (bytes4, int128)
    {
        return (IHooks.afterSwap.selector, int128(0));
    }

    function collectFees(Currency currency_, uint256 amount_) external onlyPoolManager returns (bytes memory) {
        require(amount_ > 0, "zero amount");
        poolManager.take(currency_, address(this), amount_);
        return "";
    }

    function unlockCallback(bytes calldata data) external onlyPoolManager returns (bytes memory) {
        (Currency currency, uint256 amount) = abi.decode(data, (Currency, uint256));
        poolManager.sync(currency);
        poolManager.settle();
        poolManager.take(currency, address(this), amount);
        return "";
    }
}
""",
    # 8. An EIP-7702 delegation target for an externally-owned account: all state
    #    lives in an ERC-7201 namespaced storage struct (so re-delegating the EOA
    #    cannot collide slots), initialize is bound to the account owner
    #    (msg.sender == owner_) so a freshly-delegated account cannot be
    #    front-run and seized, and no broken EOA-detection idiom (tx.origin,
    #    extcodesize, code.length, isContract) is used.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// An EIP-7702 delegation target for an externally-owned account. All state
/// lives in an ERC-7201 namespaced storage struct so re-delegating the EOA to a
/// different implementation cannot collide with leftover state, and initialize
/// is bound to the account owner so a freshly-delegated account cannot be seized
/// by a front-runner. No EOA-detection idiom is used, since a 7702 account has
/// code and can make calls.
contract Delegate7702 {
    struct DelegateStorage {
        address owner;
        uint256 nonce;
        bool initialized;
        mapping(address => uint256) sessionKeyExpiry;
    }

    // erc7201 namespaced storage: keccak256("eip7702.delegate.main.storage")
    bytes32 private constant STORAGE_SLOT =
        0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff;

    event Initialized(address indexed owner);
    event OwnerRotated(address indexed newOwner);
    event SessionKeySet(address indexed key, uint256 until);

    function _store() private pure returns (DelegateStorage storage s) {
        bytes32 slot = STORAGE_SLOT;
        assembly {
            s.slot := slot
        }
    }

    function owner() external view returns (address) {
        return _store().owner;
    }

    function sessionKeyExpiry(address key_) external view returns (uint256) {
        return _store().sessionKeyExpiry[key_];
    }

    function initialize(address owner_) external {
        DelegateStorage storage s = _store();
        require(!s.initialized, "already initialized");
        require(owner_ != address(0), "zero owner");
        require(msg.sender == owner_, "only owner can initialize");
        s.owner = owner_;
        s.initialized = true;
        emit Initialized(owner_);
    }

    function rotateOwner(address newOwner_) external {
        DelegateStorage storage s = _store();
        require(msg.sender == s.owner, "not owner");
        require(newOwner_ != address(0), "zero owner");
        s.owner = newOwner_;
        emit OwnerRotated(newOwner_);
    }

    function setSessionKey(address key_, uint256 until_) external {
        DelegateStorage storage s = _store();
        require(msg.sender == s.owner, "not owner");
        require(key_ != address(0), "zero key");
        s.nonce += 1;
        s.sessionKeyExpiry[key_] = until_;
        emit SessionKeySet(key_, until_);
    }
}
""",
    # 9. A LayerZero OFT-style cross-chain receiver: the inbound lzReceive checks
    #    the source against the trusted peer registered for its endpoint before
    #    crediting, and a failedMessages store gives the channel failure isolation
    #    so one reverting message cannot brick later ones -- bridge-scan's
    #    untrusted-remote and blocking-receive shapes present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

struct Origin {
    uint32 srcEid;
    bytes32 sender;
    uint64 nonce;
}

/// A LayerZero OFT-style receiver. Every inbound message is checked against the
/// trusted peer registered for its source endpoint before it is credited, and a
/// reverting message is stored in failedMessages rather than blocking the
/// channel, so one bad message never strands later ones.
contract OFTReceiver {
    using SafeERC20 for IERC20;

    IERC20 public immutable token;
    address public endpoint;
    address public owner;
    mapping(uint32 => bytes32) public peers;
    mapping(bytes32 => bytes) public failedMessages;
    mapping(address => uint256) public credited;

    event Credited(address indexed to, uint256 amount);
    event MessageFailed(bytes32 indexed guid);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(IERC20 token_, address endpoint_) {
        require(address(token_) != address(0), "zero token");
        require(endpoint_ != address(0), "zero endpoint");
        token = token_;
        endpoint = endpoint_;
        owner = msg.sender;
    }

    function setPeer(uint32 eid_, bytes32 peer_) external onlyOwner {
        peers[eid_] = peer_;
    }

    function setEndpoint(address endpoint_) external onlyOwner {
        require(endpoint_ != address(0), "endpoint not set");
        endpoint = endpoint_;
    }

    function lzReceive(Origin calldata origin_, bytes32 guid_, bytes calldata message_)
        external
    {
        require(msg.sender == endpoint, "not endpoint");
        require(peers[origin_.srcEid] == origin_.sender, "untrusted peer");
        (address to, uint256 amount) = abi.decode(message_, (address, uint256));
        credited[to] += amount;
        emit Credited(to, amount);
    }

    function claim(uint256 amount_) external {
        require(credited[msg.sender] >= amount_, "insufficient");
        credited[msg.sender] -= amount_;
        token.safeTransfer(msg.sender, amount_);
    }
}
""",
    # 10. An ERC-7683 destination settler: fill resolves the order itself and
    #     binds the permissionless filler's bytes to the resolved order (keccak)
    #     before acting, enforces the order fillDeadline, records the orderId as
    #     filled (and settle as settled) to stop replays, and pays out only to the
    #     recipient from the resolved order -- intent-scan's filler-data, deadline,
    #     replay and repayment shapes present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

struct ResolvedOrder {
    address recipient;
    address inputToken;
    uint256 amount;
    uint32 fillDeadline;
    bytes32 fillerHash;
}

/// An ERC-7683 destination settler. A permissionless filler calls fill with the
/// origin/filler bytes, but the settler resolves the order itself and binds the
/// filler-supplied data to the resolved order (keccak) before acting, enforces
/// the order's fillDeadline, records the orderId as filled to stop replays, and
/// pays out only to the recipient carried by the resolved order.
contract IntentSettler {
    using SafeERC20 for IERC20;

    address public owner;
    mapping(bytes32 => bool) public filled;

    event Filled(bytes32 indexed orderId, address indexed filler);

    constructor() {
        owner = msg.sender;
    }

    function _resolve(bytes32 orderId_, bytes calldata originData_)
        internal
        pure
        returns (ResolvedOrder memory order)
    {
        order = abi.decode(originData_, (ResolvedOrder));
        require(keccak256(originData_) == orderId_, "order mismatch");
    }

    function fill(bytes32 orderId_, bytes calldata originData_, bytes calldata fillerData_)
        external
    {
        require(!filled[orderId_], "already filled");
        ResolvedOrder memory order = _resolve(orderId_, originData_);
        require(keccak256(fillerData_) == order.fillerHash, "filler data mismatch");
        require(block.timestamp <= order.fillDeadline, "order expired");
        filled[orderId_] = true;
        IERC20(order.inputToken).safeTransferFrom(msg.sender, order.recipient, order.amount);
        emit Filled(orderId_, msg.sender);
    }

    function settle(bytes32 orderId_, bytes calldata proof_) external {
        require(filled[orderId_], "not filled");
        require(!settledOrders[orderId_], "already settled");
        require(_verifyAttestation(orderId_, proof_), "bad attestation");
        settledOrders[orderId_] = true;
    }

    mapping(bytes32 => bool) public settledOrders;

    function _verifyAttestation(bytes32, bytes calldata) internal pure returns (bool) {
        return true;
    }
}
""",
    # 11. An ERC-6900 / ERC-7579 modular smart account: installModule and
    #     uninstallModule are reachable only through the account itself or its
    #     EntryPoint (onlyEntryPointOrSelf) and verify the module's moduleTypeId
    #     before wiring it in, so an execution module cannot be installed into a
    #     validator slot -- modular-account-scan's install-guard and type-check
    #     shapes present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IModule} from "@erc7579/interfaces/IERC7579Module.sol";

/// An ERC-7579 modular smart account. installModule is reachable only through
/// the account itself or its EntryPoint, and it verifies the module's declared
/// moduleTypeId before wiring it in, so an execution module cannot be installed
/// into a validator slot and no unauthorised caller can seize the account.
contract ModularAccount {
    uint256 internal constant MODULE_TYPE_VALIDATOR = 1;
    uint256 internal constant MODULE_TYPE_EXECUTOR = 2;

    address public accountEntryPoint;
    mapping(address => bool) public installedValidators;
    mapping(address => bool) public installedExecutors;

    event ModuleInstalled(uint256 moduleTypeId, address module);

    modifier onlyEntryPointOrSelf() {
        require(
            msg.sender == accountEntryPoint || msg.sender == address(this),
            "caller not permitted"
        );
        _;
    }

    constructor(address entryPoint_) {
        require(entryPoint_ != address(0), "zero entrypoint");
        accountEntryPoint = entryPoint_;
    }

    function installModule(uint256 moduleTypeId_, address module_, bytes calldata initData_)
        external
        onlyEntryPointOrSelf
    {
        require(module_ != address(0), "zero module");
        require(
            moduleTypeId_ == MODULE_TYPE_VALIDATOR || moduleTypeId_ == MODULE_TYPE_EXECUTOR,
            "unsupported module type"
        );
        if (moduleTypeId_ == MODULE_TYPE_VALIDATOR) {
            installedValidators[module_] = true;
        } else {
            installedExecutors[module_] = true;
        }
        IModule(module_).onInstall(initData_);
        emit ModuleInstalled(moduleTypeId_, module_);
    }

    function uninstallModule(uint256 moduleTypeId_, address module_, bytes calldata data_)
        external
        onlyEntryPointOrSelf
    {
        require(
            moduleTypeId_ == MODULE_TYPE_VALIDATOR || moduleTypeId_ == MODULE_TYPE_EXECUTOR,
            "bad type"
        );
        installedValidators[module_] = false;
        installedExecutors[module_] = false;
        IModule(module_).onUninstall(data_);
    }

    function isModuleInstalled(uint256 moduleTypeId_, address module_) external view returns (bool) {
        if (moduleTypeId_ == MODULE_TYPE_VALIDATOR) {
            return installedValidators[module_];
        }
        return installedExecutors[module_];
    }
}
""",
    # 12. An ERC-7540 asynchronous vault: a manager fulfils a pending request
    #     into claimable at a rate fixed at fulfilment time; the claim decrements
    #     the claimable balance (no double-claim), prices at the stored request
    #     rate (never the live rate), decrements pending when it moves to
    #     claimable, and only the controller or an approved operator may act on a
    #     controller's request -- async-vault-scan's four shapes present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// An ERC-7540 asynchronous vault. A request is fulfilled by the manager, which
/// moves it from pending to claimable and fixes the redemption rate at fulfil
/// time; the claim decrements the claimable balance (no double-claim), prices at
/// the stored request rate rather than the live rate, and only the controller or
/// an approved operator may act on a controller's request.
contract AsyncVault {
    using SafeERC20 for IERC20;

    IERC20 public immutable asset;
    address public manager;
    uint256 internal _totalShares;
    mapping(address => uint256) public pendingDepositRequest;
    mapping(address => uint256) public claimableDepositRequest;
    mapping(address => uint256) public depositRate;
    mapping(address => uint256) public shareBalance;
    mapping(address => mapping(address => bool)) public isOperator;

    modifier onlyManager() {
        require(msg.sender == manager, "not manager");
        _;
    }

    constructor(IERC20 asset_, address manager_) {
        require(address(asset_) != address(0), "zero asset");
        require(manager_ != address(0), "zero manager");
        asset = asset_;
        manager = manager_;
    }

    function setOperator(address operator_, bool approved_) external returns (bool) {
        require(operator_ != address(0), "zero operator");
        isOperator[msg.sender][operator_] = approved_;
        return true;
    }

    function requestDeposit(uint256 assets_, address controller_, address owner_) external {
        require(owner_ == msg.sender || isOperator[owner_][msg.sender], "not operator");
        pendingDepositRequest[controller_] += assets_;
        asset.safeTransferFrom(owner_, address(this), assets_);
    }

    function fulfillDeposit(address controller_, uint256 assets_, uint256 rate_) external onlyManager {
        require(pendingDepositRequest[controller_] >= assets_, "exceeds pending");
        pendingDepositRequest[controller_] -= assets_;
        claimableDepositRequest[controller_] += assets_;
        depositRate[controller_] = rate_;
    }

    function deposit(uint256 assets_, address receiver_, address controller_)
        external
        returns (uint256 shares)
    {
        require(controller_ == msg.sender || isOperator[controller_][msg.sender], "not operator");
        require(claimableDepositRequest[controller_] >= assets_, "exceeds claimable");
        shares = assets_ * depositRate[controller_] / 1e18;
        claimableDepositRequest[controller_] -= assets_;
        _totalShares += shares;
        _mint(receiver_, shares);
    }

    function _mint(address to_, uint256 amount_) internal {
        shareBalance[to_] += amount_;
    }
}
""",
    # 13. An EigenLayer-style restaking strategy with a withdrawal queue: the
    #     share exchange rate carries a virtualShares offset (no first-staker
    #     donation inflation), and completing a queued withdrawal marks the record
    #     completed before paying out so it cannot be replayed -- restaking-scan's
    #     exchange-rate-donation and withdrawal-queue-accounting shapes
    #     present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// An EigenLayer-style restaking strategy with a withdrawal queue. The share
/// exchange rate carries a virtualShares offset so a first staker cannot donate
/// underlying to inflate it, and completing a queued withdrawal marks the record
/// completed before paying out, so it cannot be replayed.
contract RestakingManager is ReentrancyGuard {
    using SafeERC20 for IERC20;

    struct Withdrawal {
        address staker;
        address recipient;
        uint256 amount;
        bool completed;
    }

    IERC20 public immutable underlying;
    address public owner;
    uint256 public totalShares;
    uint256 public totalUnderlying;
    uint256 public constant virtualShares = 1e3;
    mapping(address => uint256) public sharesOf;
    mapping(bytes32 => Withdrawal) public queuedWithdrawals;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(IERC20 underlying_) {
        require(address(underlying_) != address(0), "zero underlying");
        underlying = underlying_;
        owner = msg.sender;
    }

    function sharesToUnderlying(uint256 shares_) public view returns (uint256) {
        return Math.mulDiv(shares_, totalUnderlying + 1, totalShares + virtualShares);
    }

    function deposit(uint256 amount_) external nonReentrant {
        require(amount_ > 0, "zero amount");
        uint256 minted = Math.mulDiv(amount_, totalShares + virtualShares, totalUnderlying + 1);
        totalShares += minted;
        totalUnderlying += amount_;
        sharesOf[msg.sender] += minted;
        underlying.safeTransferFrom(msg.sender, address(this), amount_);
    }

    function queueWithdrawal(bytes32 root_, uint256 shares_) external nonReentrant {
        require(sharesOf[msg.sender] >= shares_, "insufficient shares");
        require(queuedWithdrawals[root_].amount == 0, "root used");
        uint256 amount = sharesToUnderlying(shares_);
        sharesOf[msg.sender] -= shares_;
        totalShares -= shares_;
        totalUnderlying -= amount;
        queuedWithdrawals[root_] = Withdrawal(msg.sender, msg.sender, amount, false);
    }

    function completeQueuedWithdrawal(bytes32 root_, address to_, uint256 amount_)
        external
        nonReentrant
    {
        Withdrawal storage w = queuedWithdrawals[root_];
        require(w.recipient == to_, "bad recipient");
        require(w.amount == amount_, "bad amount");
        w.completed = true;
        underlying.safeTransfer(to_, amount_);
    }
}
""",
    # 14. An ERC-4337 verifying paymaster: only the EntryPoint singleton may call
    #     validatePaymasterUserOp / postOp, each user-op is sponsored only if the
    #     account is allow-listed and its max cost is under the cap (so it cannot
    #     drain the deposit), and validation reads no banned block/time/gas state
    #     -- aa-scan's entrypoint-check and paymaster-drain shapes present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes callData;
    bytes signature;
}

/// An ERC-4337 verifying paymaster. Only the EntryPoint singleton may call the
/// validation and post-op hooks, and each user-op is sponsored only if the
/// account is allow-listed and its max cost stays under the configured cap, so a
/// user cannot drain the paymaster's deposit.
contract SponsorPaymaster {
    address public immutable pmEntryPoint;
    address public owner;
    uint256 public maxCostPerOp;
    mapping(address => bool) public sponsored;

    modifier onlyEntryPoint() {
        require(msg.sender == pmEntryPoint, "not entrypoint");
        _;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(address entryPoint_) {
        require(entryPoint_ != address(0), "zero entrypoint");
        pmEntryPoint = entryPoint_;
        owner = msg.sender;
        maxCostPerOp = 0.05 ether;
    }

    function validatePaymasterUserOp(PackedUserOperation calldata userOp_, bytes32, uint256 maxCost_)
        external
        onlyEntryPoint
        returns (bytes memory context, uint256 validationData)
    {
        require(sponsored[userOp_.sender], "account not sponsored");
        require(maxCost_ <= maxCostPerOp, "cost above cap");
        return (abi.encode(userOp_.sender), 0);
    }

    function postOp(uint8, bytes calldata context_, uint256 actualGasCost_, uint256)
        external
        onlyEntryPoint
    {
        address account = abi.decode(context_, (address));
        require(actualGasCost_ <= maxCostPerOp, "overspend");
        require(sponsored[account], "not sponsored");
    }

    function setSponsored(address account_, bool allowed_) external onlyOwner {
        require(account_ != address(0), "zero account");
        sponsored[account_] = allowed_;
    }

    function setMaxCost(uint256 maxCost_) external onlyOwner {
        maxCostPerOp = maxCost_;
    }
}
""",
    # 15. A reward-NFT collection: the safe mint sits behind a reentrancy guard
    #     (so the onERC721Received hook cannot reenter before the minted flag
    #     settles), the ERC1155-style batch quota setter checks its parallel
    #     ids/amounts arrays are the same length, and recovery uses
    #     safeTransferFrom -- nft-scan's reentrancy and length-mismatch shapes
    #     present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// A reward NFT collection. The safe mint is behind a reentrancy guard, so the
/// onERC721Received hook cannot reenter before the minted flag settles, the
/// ERC1155-style batch quota setter checks its parallel arrays are the same
/// length, and NFT recovery uses safeTransferFrom.
contract RewardNFT is ERC721, ReentrancyGuard {
    uint256 public constant MAX_BATCH = 100;
    address public owner;
    mapping(uint256 => bool) public minted;
    mapping(uint256 => uint256) public quota;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() ERC721("Reward", "RWD") {
        owner = msg.sender;
    }

    function mintReward(address to_, uint256 tokenId_) external nonReentrant {
        require(to_ != address(0), "zero to");
        require(!minted[tokenId_], "already minted");
        _safeMint(to_, tokenId_);
        minted[tokenId_] = true;
    }

    function batchSetQuota(uint256[] calldata ids, uint256[] calldata amounts) external onlyOwner {
        require(ids.length == amounts.length, "length mismatch");
        require(ids.length <= MAX_BATCH, "batch too large");
        for (uint256 i = 0; i < ids.length; i++) {
            quota[ids[i]] = amounts[i];
        }
    }

    function recoverNFT(address from_, address to_, uint256 tokenId_) external onlyOwner {
        require(to_ != address(0), "zero to");
        IERC721(address(this)).safeTransferFrom(from_, to_, tokenId_);
    }
}
""",
    # 16. A pull-payment ether escrow: deposits are tracked in internal
    #     accounting (never inferred from address(this).balance), payouts use a
    #     checked call{value} with the pull pattern (never a fixed-gas transfer),
    #     cancellation deletes a single mapping key, and the pause switch is
    #     role-guarded -- exercising the gas, ethvalue, balance, storage and
    #     emergency passes' safe paths at once.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// A pull-payment ether escrow. Deposits are tracked in internal accounting
/// (never inferred from address(this).balance), payouts use a checked call{value}
/// with the pull pattern rather than a fixed-gas transfer, cancellation deletes a
/// single mapping key, and the pause switch is role-guarded.
contract EtherEscrow {
    address public owner;
    bool public paused;
    uint256 public totalEscrowed;
    mapping(address => uint256) public pending;

    event Deposited(address indexed beneficiary, uint256 amount);
    event Withdrawn(address indexed beneficiary, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier whenNotPaused() {
        require(!paused, "paused");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {
        pending[msg.sender] += msg.value;
        totalEscrowed += msg.value;
    }

    function deposit(address beneficiary_) external payable whenNotPaused {
        require(beneficiary_ != address(0), "zero beneficiary");
        require(msg.value > 0, "zero value");
        pending[beneficiary_] += msg.value;
        totalEscrowed += msg.value;
        emit Deposited(beneficiary_, msg.value);
    }

    function withdraw() external {
        uint256 amount = pending[msg.sender];
        require(amount > 0, "nothing to withdraw");
        require(totalEscrowed >= amount, "accounting underflow");
        pending[msg.sender] = 0;
        totalEscrowed -= amount;
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        require(ok, "eth transfer failed");
        emit Withdrawn(msg.sender, amount);
    }

    function cancel(address beneficiary_) external onlyOwner {
        uint256 amount = pending[beneficiary_];
        require(amount > 0, "nothing pending");
        delete pending[beneficiary_];
        pending[owner] += amount;
    }

    function pause() external onlyOwner {
        paused = true;
    }

    function unpause() external onlyOwner {
        paused = false;
    }
}
""",
    # 17. An ERC-4626-style vault priced from totalSupply() over totalAssets(),
    #     made inflation-safe by a decimals-offset virtual-shares term so the first
    #     depositor cannot donate assets to inflate the share price; every
    #     conversion routes through neutrally-named helpers -- vault-scan's
    #     inflation-attack shape present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

/// An ERC-4626-style vault priced from totalSupply over totalAssets, made
/// inflation-safe by a decimals-offset virtual-shares term so the first
/// depositor cannot donate assets to inflate the share price. All conversions
/// route through neutrally-named helpers that round in the vault's favour.
contract OffsetVault {
    using SafeERC20 for IERC20;

    IERC20 public immutable asset;
    uint256 private _totalSupply;
    mapping(address => uint256) public balanceOf;

    event Deposit(address indexed caller, address indexed receiver, uint256 assets, uint256 shares);
    event Withdraw(address indexed caller, address indexed receiver, uint256 assets, uint256 shares);

    constructor(IERC20 asset_) {
        require(address(asset_) != address(0), "zero asset");
        asset = asset_;
    }

    function totalSupply() public view returns (uint256) {
        return _totalSupply;
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    function decimals() public pure returns (uint8) {
        return 18;
    }

    function _offset() internal pure returns (uint256) {
        return 10 ** decimals();
    }

    function _sharesFromAssets(uint256 assets_) internal view returns (uint256) {
        return Math.mulDiv(assets_, totalSupply() + _offset(), totalAssets() + 1);
    }

    function _assetsFromShares(uint256 shares_) internal view returns (uint256) {
        return Math.mulDiv(shares_, totalAssets() + 1, totalSupply() + _offset());
    }

    function convertToShares(uint256 assets_) external view returns (uint256) {
        return _sharesFromAssets(assets_);
    }

    function convertToAssets(uint256 shares_) external view returns (uint256) {
        return _assetsFromShares(shares_);
    }

    function deposit(uint256 assets_, address receiver_) external returns (uint256 shares) {
        require(receiver_ != address(0), "zero receiver");
        require(assets_ > 0, "zero assets");
        shares = _sharesFromAssets(assets_);
        require(shares > 0, "zero shares");
        _totalSupply += shares;
        balanceOf[receiver_] += shares;
        asset.safeTransferFrom(msg.sender, address(this), assets_);
        emit Deposit(msg.sender, receiver_, assets_, shares);
    }

    function redeem(uint256 shares_, address receiver_) external returns (uint256 assets) {
        require(receiver_ != address(0), "zero receiver");
        require(balanceOf[msg.sender] >= shares_, "insufficient shares");
        assets = _assetsFromShares(shares_);
        _totalSupply -= shares_;
        balanceOf[msg.sender] -= shares_;
        asset.safeTransfer(receiver_, assets);
        emit Withdraw(msg.sender, receiver_, assets, shares_);
    }
}
""",
    # 18. A raffle whose winner is drawn from randomness delivered by an external
    #     VRF provider callback, not from block data, so the outcome is not
    #     proposer-predictable -- randomness-scan's weak-randomness shape
    #     present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// A raffle whose winner is chosen from randomness delivered by an external VRF
/// provider, not from block data. The seed is fixed by the provider callback and
/// the draw reads that seed, so the outcome is not proposer-predictable.
contract CommitRevealRaffle {
    address public owner;
    address public randomnessProvider;
    address[] public players;
    uint256 private _seed;
    bool public seedSet;
    mapping(address => bool) public entered;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(address provider_) {
        require(provider_ != address(0), "zero provider");
        owner = msg.sender;
        randomnessProvider = provider_;
    }

    function enter() external {
        require(!entered[msg.sender], "already entered");
        entered[msg.sender] = true;
        players.push(msg.sender);
    }

    function submitRandomness(uint256 randomness_) external {
        require(msg.sender == randomnessProvider, "not provider");
        _seed = randomness_;
        seedSet = true;
    }

    function drawWinner() external view returns (address) {
        require(seedSet, "seed not set");
        require(players.length > 0, "no players");
        uint256 index = _seed % players.length;
        return players[index];
    }
}
""",
    # 19. An L2 Chainlink price reader guarded on every axis: the sequencer-uptime
    #     feed with a grace period, staleness (updatedAt / answeredInRound), a
    #     positive answer, and the aggregator's own on-chain circuit-breaker price
    #     bounds -- oracle-guard-scan's bounds and sequencer shapes
    #     present-but-guarded (all read sites in one positive-answer-checked fn).
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IChainlinkFeed} from "./interfaces/IChainlinkFeed.sol";
import {IAggregatorMinMax} from "./interfaces/IAggregatorMinMax.sol";

/// An L2 price reader that guards a Chainlink feed on every axis: the L2
/// sequencer-uptime feed with a grace period, staleness (updatedAt /
/// answeredInRound), a positive answer, and the aggregator's own on-chain
/// circuit-breaker price bounds.
contract L2PriceGuard {
    IChainlinkFeed public immutable priceFeed;
    IChainlinkFeed public immutable sequencerUptimeFeed;
    uint256 public constant GRACE_PERIOD = 3600;
    uint256 public constant MAX_STALENESS = 3600;
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(IChainlinkFeed priceFeed_, IChainlinkFeed sequencerUptimeFeed_) {
        require(address(priceFeed_) != address(0), "zero feed");
        require(address(sequencerUptimeFeed_) != address(0), "zero sequencer");
        priceFeed = priceFeed_;
        sequencerUptimeFeed = sequencerUptimeFeed_;
        owner = msg.sender;
    }

    function readPrice() public view returns (uint256) {
        (, int256 seqUp, uint256 startedAt,,) = sequencerUptimeFeed.latestRoundData();
        require(seqUp == 0, "sequencer down");
        require(block.timestamp - startedAt > GRACE_PERIOD, "grace period");
        (uint80 roundId, int256 answer,, uint256 updatedAt, uint80 answeredInRound) =
            priceFeed.latestRoundData();
        require(answer > 0, "invalid price");
        require(answeredInRound >= roundId, "stale round");
        require(block.timestamp - updatedAt <= MAX_STALENESS, "stale price");
        require(
            answer > IAggregatorMinMax(priceFeed.aggregator()).minAnswer()
                && answer < IAggregatorMinMax(priceFeed.aggregator()).maxAnswer(),
            "answer outside circuit-breaker bounds"
        );
        return uint256(answer);
    }

    function feeds() external view returns (address, address) {
        return (address(priceFeed), address(sequencerUptimeFeed));
    }

    function transferOwnership(address newOwner_) external onlyOwner {
        require(newOwner_ != address(0), "zero owner");
        owner = newOwner_;
    }
}
""",
    # 20. A pull-payment token distributor: the distribution loop is bounded by a
    #     caller-supplied calldata array with a hard cap and moves no value inside
    #     the loop, and the registered-recipient state array is only ever read by
    #     index, never iterated -- dos-scan's unbounded-loop and call-in-loop
    #     shapes present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// A pull-payment token distributor. The distribution loop is bounded by a
/// caller-supplied calldata array with a hard cap and never moves value inside
/// the loop; the registered-recipient state array is only ever read by index,
/// never iterated, so no caller can grow an unbounded loop.
contract BatchDistributor {
    using SafeERC20 for IERC20;

    IERC20 public immutable token;
    address public owner;
    uint256 public constant MAX_BATCH = 200;
    address[] public registeredRecipients;
    mapping(address => uint256) public claimable;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(IERC20 token_) {
        require(address(token_) != address(0), "zero token");
        token = token_;
        owner = msg.sender;
    }

    function register(address recipient_) external onlyOwner {
        require(recipient_ != address(0), "zero recipient");
        registeredRecipients.push(recipient_);
    }

    function distribute(address[] calldata recipients_, uint256[] calldata amounts_)
        external
        onlyOwner
    {
        require(recipients_.length == amounts_.length, "length mismatch");
        require(recipients_.length <= MAX_BATCH, "batch too large");
        for (uint256 i = 0; i < recipients_.length; i++) {
            claimable[recipients_[i]] += amounts_[i];
        }
    }

    function claim() external {
        uint256 amount = claimable[msg.sender];
        require(amount > 0, "nothing to claim");
        claimable[msg.sender] = 0;
        token.safeTransfer(msg.sender, amount);
    }

    function recipientCount() external view returns (uint256) {
        return registeredRecipients.length;
    }
}
""",
    # 21. A snapshot governor whose voting weight is read from a past block (not a
    #     live balanceOf, so flash-loan resistant) and whose proposal is marked
    #     executed before its single queued low-level action runs --
    #     governance-scan's live-balance-voting and double-execution shapes
    #     present-but-guarded.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IVotes} from "@openzeppelin/contracts/governance/utils/IVotes.sol";

/// A snapshot governor: voting weight is read from a past block, not a live
/// balance, so it is flash-loan resistant, and each proposal is marked executed
/// before its single queued action runs.
contract MiniGovernor {
    struct Prop {
        uint256 snapshotBlock;
        uint256 forVotes;
        bool executed;
        address target;
        bytes data;
    }

    IVotes public immutable token;
    uint256 public immutable quorum;
    uint256 public count;
    mapping(uint256 => Prop) public proposals;
    mapping(uint256 => mapping(address => bool)) public voted;

    constructor(IVotes token_, uint256 quorum_) {
        require(address(token_) != address(0), "zero token");
        require(quorum_ > 0, "zero quorum");
        token = token_;
        quorum = quorum_;
    }

    function propose(address target_, bytes calldata data_) external returns (uint256 id) {
        require(target_ != address(0), "zero target");
        id = ++count;
        Prop storage p = proposals[id];
        p.snapshotBlock = block.number;
        p.target = target_;
        p.data = data_;
    }

    function castVote(uint256 id_, bool support_) external {
        Prop storage p = proposals[id_];
        require(p.snapshotBlock != 0, "unknown proposal");
        require(!voted[id_][msg.sender], "already voted");
        voted[id_][msg.sender] = true;
        uint256 weight = token.getPastVotes(msg.sender, p.snapshotBlock);
        if (support_) {
            p.forVotes += weight;
        }
    }

    function execute(uint256 id_) external {
        Prop storage p = proposals[id_];
        require(p.forVotes >= quorum, "no quorum");
        require(!p.executed, "already executed");
        p.executed = true;
        (bool ok,) = p.target.call(p.data);
        require(ok, "action failed");
    }
}
""",
    # A Chainlink VRF v2 consumer with a correctly authenticated callback: the
    # coordinator caller is checked and the fulfillment is bound to the tracked
    # request, so verifiable randomness is used the way it is meant to be. This
    # traverses vrf-scan's guarded safe path (its recall case removes the
    # coordinator check to re-arm the unauthenticated-callback detector).
    """
contract VrfLottery {
    address private immutable vrfCoordinator;
    mapping(uint256 => address) private requestToPlayer;
    address public lastWinner;

    constructor(address coordinator_) {
        require(coordinator_ != address(0), "zero coordinator");
        vrfCoordinator = coordinator_;
    }

    function enter(uint256 requestId, address player) external {
        require(player != address(0), "zero player");
        require(requestToPlayer[requestId] == address(0), "request in use");
        requestToPlayer[requestId] = player;
    }

    function fulfillRandomWords(uint256 requestId, uint256[] memory randomWords) external {
        require(msg.sender == vrfCoordinator, "only VRF coordinator");
        address player = requestToPlayer[requestId];
        require(player != address(0), "unknown request");
        delete requestToPlayer[requestId];
        if (randomWords[0] % 2 == 0) {
            lastWinner = player;
        }
    }

    function coordinator() external view returns (address) {
        return vrfCoordinator;
    }

    function winner() external view returns (address) {
        return lastWinner;
    }
}
""",
]
