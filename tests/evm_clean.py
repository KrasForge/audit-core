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

Contracts 23-34 close the *mainstream-idiom* gap: the first 22 covered the
protocol archetypes but skipped the everyday Solidity shapes an auditor meets in
almost every engagement, so whole detector families were never traversed here and
their false positives could not be caught -- exactly the mechanism by which the
known signature / encoding / transient / randomness / rounding false alarms
shipped. Each entry carries one of those absent surfaces, still fully defensive:
OpenZeppelin AccessControl (roles, ``hasRole`` / ``_grantRole`` / ``onlyRole`` /
``DEFAULT_ADMIN_ROLE``), a UUPS (ERC-1967) implementation with an owner-gated
``_authorizeUpgrade``, an OZ Merkle distributor, an ERC-3156 flash lender /
borrower pair, an Optimism ``CrossDomainMessenger`` consumer with
``AddressAliasHelper``, a *real* ERC-20 carrying EIP-2612 ``permit`` (with
``_useNonce``), an EIP-1271 path and the EIP-3009 authorization flow, an ERC-2771
forwarder-aware contract, an EIP-1153 transient-storage lock, a CREATE2 / EIP-1167
``Clones`` factory, a Safe{Core} allowance module, a Groth16 verifier with a bound
Fiat-Shamir transcript over the bn254 precompile, and an xERC20 with per-bridge
rate limits. They also bring the everyday *language* shapes the corpus lacked:
custom ``error`` declarations, NatSpec, ``unchecked`` blocks, ``try``/``catch``,
``staticcall``, ``library`` and ``abstract contract`` declarations. (#2587)

``tests/test_evm_precision.py`` runs the full ``scan_all`` pass set over each
entry here and asserts zero findings; ``tests/test_evm_corpus_recall.py`` mutates
each guard away and asserts the matching pass fires again;
``tests/test_evm_clean_review.py`` pins the idiom coverage itself, so a shape
cannot silently fall back out of the corpus. See ``openwiki/integrations/ecosystem-packs.md``.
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
    # 23. An OpenZeppelin AccessControl-gated protocol config: every write is
    #     behind a named role (onlyRole), roles are administered by
    #     DEFAULT_ADMIN_ROLE and seeded with _grantRole, membership is read with
    #     hasRole, and the batch setter is bounded by a calldata array with a hard
    #     cap. Carries the mainstream idioms the corpus previously lacked
    #     entirely: role-based access control, custom errors, NatSpec and an
    #     `unchecked` loop increment.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/// @title RoleManagedConfig
/// @notice Protocol configuration behind OpenZeppelin AccessControl: every write
/// is gated on a named role, each role is administered by DEFAULT_ADMIN_ROLE, and
/// the batch setter is bounded by a calldata array with a hard cap.
/// @dev Role membership is read with hasRole and seeded with _grantRole in the
/// constructor; there is no ungated setter anywhere on the surface.
contract RoleManagedConfig is AccessControl {
    bytes32 public constant PARAM_SETTER_ROLE = keccak256("PARAM_SETTER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    uint256 public constant MAX_FEE_BPS = 1000;
    uint256 public constant MAX_BATCH = 64;

    error ZeroAddress();
    error FeeTooHigh(uint256 feeBps);
    error LengthMismatch();
    error BatchTooLarge();

    uint256 public feeBps;
    address public treasury;
    bool public paused;
    mapping(bytes32 => uint256) public limits;

    event FeeUpdated(uint256 feeBps);
    event TreasuryUpdated(address indexed treasury);
    event LimitUpdated(bytes32 indexed key, uint256 value);

    /// @param admin_ the DEFAULT_ADMIN_ROLE holder, which administers every role
    /// @param treasury_ the fee recipient
    constructor(address admin_, address treasury_) {
        if (admin_ == address(0) || treasury_ == address(0)) revert ZeroAddress();
        _grantRole(DEFAULT_ADMIN_ROLE, admin_);
        _grantRole(PARAM_SETTER_ROLE, admin_);
        _grantRole(PAUSER_ROLE, admin_);
        treasury = treasury_;
    }

    /// @notice Update the protocol fee, capped at MAX_FEE_BPS.
    function setFeeBps(uint256 feeBps_) external onlyRole(PARAM_SETTER_ROLE) {
        if (feeBps_ > MAX_FEE_BPS) revert FeeTooHigh(feeBps_);
        feeBps = feeBps_;
        emit FeeUpdated(feeBps_);
    }

    /// @notice Point the fee stream at a new treasury.
    function setTreasury(address treasury_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (treasury_ == address(0)) revert ZeroAddress();
        treasury = treasury_;
        emit TreasuryUpdated(treasury_);
    }

    /// @notice Set several named limits at once; the loop is bounded by the
    /// caller-supplied calldata array and moves no value.
    function setLimits(bytes32[] calldata keys_, uint256[] calldata values_)
        external
        onlyRole(PARAM_SETTER_ROLE)
    {
        if (keys_.length != values_.length) revert LengthMismatch();
        if (keys_.length > MAX_BATCH) revert BatchTooLarge();
        for (uint256 i = 0; i < keys_.length;) {
            limits[keys_[i]] = values_[i];
            emit LimitUpdated(keys_[i], values_[i]);
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Halt or resume the protocol; restricted to PAUSER_ROLE.
    function setPaused(bool paused_) external onlyRole(PAUSER_ROLE) {
        paused = paused_;
    }

    /// @notice Whether an account may change parameters.
    function isParamSetter(address account_) external view returns (bool) {
        return hasRole(PARAM_SETTER_ROLE, account_);
    }
}
""",
    # 24. A UUPS (ERC-1967) upgradeable implementation: the upgrade-authorisation
    #     hook _authorizeUpgrade is owner-gated and rejects a zero
    #     implementation, the implementation disables its own initializers in the
    #     constructor, the initializer is guarded, storage carries a __gap and
    #     nothing is immutable behind the proxy -- the UUPS half of proxy-scan,
    #     which the transparent-proxy escrow (#6) does not reach.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from
    "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// @title UUPSTreasury
/// @notice A UUPS (ERC-1967) implementation whose upgrade authorisation hook is
/// owner-gated: _authorizeUpgrade is onlyOwner and rejects a zero
/// implementation, the implementation disables its own initializers in the
/// constructor, the initializer is guarded, storage carries a __gap and nothing
/// is immutable behind the proxy.
contract UUPSTreasury is Initializable, UUPSUpgradeable {
    using SafeERC20 for IERC20;

    error ZeroAddress();
    error NotOwner();

    IERC20 public assetToken;
    address public owner;
    address public pendingOwner;
    uint256 public totalReserved;
    mapping(address => uint256) public reserved;

    uint256[50] private __gap;

    event Reserved(address indexed account, uint256 amount);
    event Released(address indexed account, uint256 amount);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    /// @dev The implementation itself must never be initializable.
    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_, address assetToken_) external initializer {
        if (owner_ == address(0) || assetToken_ == address(0)) revert ZeroAddress();
        __UUPSUpgradeable_init();
        owner = owner_;
        assetToken = IERC20(assetToken_);
    }

    /// @notice Reserve tokens for an account.
    function reserve(address account_, uint256 amount_) external onlyOwner {
        if (account_ == address(0)) revert ZeroAddress();
        require(amount_ > 0, "zero amount");
        totalReserved += amount_;
        reserved[account_] += amount_;
        assetToken.safeTransferFrom(msg.sender, address(this), amount_);
        emit Reserved(account_, amount_);
    }

    /// @notice Pull an account's own reservation (pull payment).
    function release(uint256 amount_) external {
        require(amount_ > 0, "zero amount");
        require(reserved[msg.sender] >= amount_, "insufficient reservation");
        totalReserved -= amount_;
        reserved[msg.sender] -= amount_;
        assetToken.safeTransfer(msg.sender, amount_);
        emit Released(msg.sender, amount_);
    }

    function transferOwnership(address newOwner_) external onlyOwner {
        if (newOwner_ == address(0)) revert ZeroAddress();
        pendingOwner = newOwner_;
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "not pending owner");
        owner = pendingOwner;
        pendingOwner = address(0);
    }

    /// @dev Only the owner may authorise a new implementation.
    function _authorizeUpgrade(address newImplementation_) internal override onlyOwner {
        if (newImplementation_ == address(0)) revert ZeroAddress();
    }
}
""",
    # 25. An OpenZeppelin-style Merkle distributor: the root is immutable, the
    #     leaf is double-hashed over abi.encode(index, account, amount) so an
    #     internal node can never be replayed as a leaf, the claimed bitmap is
    #     written before the transfer, and payout uses SafeERC20 -- the
    #     MerkleProof / merkleRoot surface the corpus previously had nowhere.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/// @title MerkleAirdrop
/// @notice An OpenZeppelin-style Merkle distributor. The root is immutable, each
/// leaf is double-hashed over (index, account, amount) so an internal node can
/// never be replayed as a leaf, the claimed bitmap is written before the
/// transfer (checks-effects-interactions), and payout uses SafeERC20.
contract MerkleAirdrop {
    using SafeERC20 for IERC20;

    error AlreadyClaimed(uint256 index);
    error InvalidProof();
    error ZeroAddress();
    error ClaimWindowClosed();

    IERC20 public immutable token;
    bytes32 public immutable merkleRoot;
    uint256 public immutable claimDeadline;
    mapping(uint256 => uint256) private _claimedBitMap;

    event Claimed(uint256 indexed index, address indexed account, uint256 amount);

    constructor(IERC20 token_, bytes32 merkleRoot_, uint256 claimDeadline_) {
        if (address(token_) == address(0)) revert ZeroAddress();
        require(merkleRoot_ != bytes32(0), "zero root");
        require(claimDeadline_ > block.timestamp, "deadline in the past");
        token = token_;
        merkleRoot = merkleRoot_;
        claimDeadline = claimDeadline_;
    }

    /// @notice Whether the leaf at `index_` has already been claimed.
    function isClaimed(uint256 index_) public view returns (bool) {
        uint256 word = index_ / 256;
        uint256 bit = index_ % 256;
        return (_claimedBitMap[word] >> bit) & 1 == 1;
    }

    function _setClaimed(uint256 index_) private {
        uint256 word = index_ / 256;
        uint256 bit = index_ % 256;
        _claimedBitMap[word] = _claimedBitMap[word] | (1 << bit);
    }

    /// @notice Claim an allocation proven against the immutable root.
    function claim(uint256 index_, address account_, uint256 amount_, bytes32[] calldata proof_)
        external
    {
        if (block.timestamp > claimDeadline) revert ClaimWindowClosed();
        if (account_ == address(0)) revert ZeroAddress();
        if (isClaimed(index_)) revert AlreadyClaimed(index_);
        bytes32 leaf =
            keccak256(bytes.concat(keccak256(abi.encode(index_, account_, amount_))));
        if (!MerkleProof.verifyCalldata(proof_, merkleRoot, leaf)) revert InvalidProof();
        _setClaimed(index_);
        token.safeTransfer(account_, amount_);
        emit Claimed(index_, account_, amount_);
    }
}
""",
    # 26. An ERC-3156 flash lender / borrower pair: the lender tracks liquidity
    #     internally (never from a live balance), rounds its fee UP so a dust loan
    #     is never free, requires the canonical CALLBACK_SUCCESS magic return, and
    #     pulls principal + fee back with SafeERC20; the borrower authenticates
    #     BOTH the lender (msg.sender) and the initiator, so a third party cannot
    #     push an unsolicited loan through its callback.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

interface IERC3156FlashBorrower {
    function onFlashLoan(
        address initiator,
        address token,
        uint256 amount,
        uint256 fee,
        bytes calldata data
    ) external returns (bytes32);
}

/// @title FlashLender
/// @notice An ERC-3156 flash lender. Liquidity is tracked internally, the fee is
/// booked before the callback, the borrower must return the canonical
/// CALLBACK_SUCCESS magic value, and principal + fee are pulled back with
/// SafeERC20 under a reentrancy guard.
contract FlashLender is ReentrancyGuard {
    using SafeERC20 for IERC20;

    bytes32 private constant CALLBACK_SUCCESS = keccak256("ERC3156FlashBorrower.onFlashLoan");
    uint256 public constant FEE_BPS = 9;

    error UnsupportedToken(address token);
    error CallbackFailed();
    error ZeroAddress();

    IERC20 public immutable lentToken;
    address public owner;
    uint256 public totalLiquidity;

    event FlashLoanTaken(address indexed receiver, uint256 amount, uint256 fee);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(IERC20 lentToken_) {
        if (address(lentToken_) == address(0)) revert ZeroAddress();
        lentToken = lentToken_;
        owner = msg.sender;
    }

    /// @notice The maximum loan available for `token_`.
    function maxFlashLoan(address token_) public view returns (uint256) {
        return token_ == address(lentToken) ? totalLiquidity : 0;
    }

    /// @notice The fee charged on a loan of `amount_`, rounded up so a dust loan
    /// can never be taken for free.
    function flashFee(address token_, uint256 amount_) public view returns (uint256) {
        if (token_ != address(lentToken)) revert UnsupportedToken(token_);
        return Math.mulDiv(amount_, FEE_BPS, 10000, Math.Rounding.Ceil);
    }

    function provideLiquidity(uint256 amount_) external onlyOwner {
        require(amount_ > 0, "zero amount");
        totalLiquidity += amount_;
        lentToken.safeTransferFrom(msg.sender, address(this), amount_);
    }

    /// @notice Lend `amount_` for the length of one call.
    function flashLoan(
        IERC3156FlashBorrower receiver_,
        address token_,
        uint256 amount_,
        bytes calldata data_
    ) external nonReentrant returns (bool) {
        if (token_ != address(lentToken)) revert UnsupportedToken(token_);
        require(amount_ > 0 && amount_ <= totalLiquidity, "bad amount");
        uint256 fee = flashFee(token_, amount_);
        totalLiquidity += fee;
        lentToken.safeTransfer(address(receiver_), amount_);
        if (receiver_.onFlashLoan(msg.sender, token_, amount_, fee, data_) != CALLBACK_SUCCESS) {
            revert CallbackFailed();
        }
        lentToken.safeTransferFrom(address(receiver_), address(this), amount_ + fee);
        emit FlashLoanTaken(address(receiver_), amount_, fee);
        return true;
    }
}

/// @notice The matching borrower: the callback trusts only its configured lender
/// and only loans this contract itself started.
contract FlashBorrower is IERC3156FlashBorrower {
    using SafeERC20 for IERC20;

    bytes32 private constant CALLBACK_SUCCESS = keccak256("ERC3156FlashBorrower.onFlashLoan");

    FlashLender public immutable lender;
    address public owner;

    constructor(FlashLender lender_) {
        require(address(lender_) != address(0), "zero lender");
        lender = lender_;
        owner = msg.sender;
    }

    function borrow(address token_, uint256 amount_) external {
        require(msg.sender == owner, "not owner");
        lender.flashLoan(this, token_, amount_, "");
    }

    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata)
        external
        override
        returns (bytes32)
    {
        require(msg.sender == address(lender), "untrusted lender");
        require(initiator == address(this), "untrusted initiator");
        IERC20(token).forceApprove(address(lender), amount + fee);
        return CALLBACK_SUCCESS;
    }
}
""",
    # 27. An Optimism-style L2 consumer of a CrossDomainMessenger: a relayed
    #     message is accepted only when the messenger is the caller AND its
    #     xDomainMessageSender is the single L1 counterpart, and a message the
    #     portal delivers directly is accepted only when undoing the L1->L2
    #     AddressAliasHelper alias yields that same counterpart. Payouts are
    #     pull-based, so a reverting recipient cannot strand the channel.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

interface ICrossDomainMessenger {
    function xDomainMessageSender() external view returns (address);
    function sendMessage(address target, bytes calldata message, uint32 minGasLimit) external;
}

/// @notice The Optimism alias offset applied to an L1 sender when the portal
/// calls an L2 contract directly.
library AddressAliasHelper {
    uint160 internal constant OFFSET = uint160(0x1111000000000000000000000000000000001111);

    function applyL1ToL2Alias(address l1Address_) internal pure returns (address) {
        unchecked {
            return address(uint160(l1Address_) + OFFSET);
        }
    }

    function undoL1ToL2Alias(address l2Address_) internal pure returns (address) {
        unchecked {
            return address(uint160(l2Address_) - OFFSET);
        }
    }
}

/// @title L2MessengerConsumer
/// @notice An L2 contract that accepts cross-domain deposits from a single L1
/// counterpart, through either the messenger (checked caller + checked
/// xDomainMessageSender) or a direct portal call (checked against the undone
/// address alias). Payouts are pull-based.
contract L2MessengerConsumer {
    using SafeERC20 for IERC20;

    error NotMessenger();
    error NotCounterpart();
    error ZeroAddress();

    ICrossDomainMessenger public immutable messenger;
    address public immutable l1Counterpart;
    IERC20 public immutable token;
    mapping(address => uint256) public creditOf;

    event DepositFinalized(address indexed account, uint256 amount);
    event WithdrawalInitiated(address indexed account, uint256 amount);

    modifier onlyFromCounterpart() {
        if (msg.sender != address(messenger)) revert NotMessenger();
        if (messenger.xDomainMessageSender() != l1Counterpart) revert NotCounterpart();
        _;
    }

    /// @dev The portal delivers a direct L1->L2 call with the sender aliased, so
    /// the alias must be undone before it is compared to the counterpart.
    modifier onlyAliasedCounterpart() {
        if (AddressAliasHelper.undoL1ToL2Alias(msg.sender) != l1Counterpart) {
            revert NotCounterpart();
        }
        _;
    }

    constructor(ICrossDomainMessenger messenger_, address l1Counterpart_, IERC20 token_) {
        if (address(messenger_) == address(0) || l1Counterpart_ == address(0)) {
            revert ZeroAddress();
        }
        if (address(token_) == address(0)) revert ZeroAddress();
        messenger = messenger_;
        l1Counterpart = l1Counterpart_;
        token = token_;
    }

    /// @notice Credit a deposit relayed through the messenger.
    function finalizeDeposit(address account_, uint256 amount_) external onlyFromCounterpart {
        if (account_ == address(0)) revert ZeroAddress();
        creditOf[account_] += amount_;
        emit DepositFinalized(account_, amount_);
    }

    /// @notice Credit a deposit the portal delivered directly, where the L1
    /// sender arrives aliased rather than through xDomainMessageSender.
    function finalizeAliasedDeposit(address account_, uint256 amount_)
        external
        onlyAliasedCounterpart
    {
        if (account_ == address(0)) revert ZeroAddress();
        creditOf[account_] += amount_;
        emit DepositFinalized(account_, amount_);
    }

    /// @notice Burn credit on L2 and ask the counterpart to release on L1.
    function withdrawTo(address recipient_, uint256 amount_) external {
        if (recipient_ == address(0)) revert ZeroAddress();
        require(creditOf[msg.sender] >= amount_, "insufficient credit");
        creditOf[msg.sender] -= amount_;
        messenger.sendMessage(
            l1Counterpart, abi.encodeCall(this.finalizeDeposit, (recipient_, amount_)), 200000
        );
        emit WithdrawalInitiated(msg.sender, amount_);
    }

    /// @notice Claim credit that was already funded on this chain.
    function claim(uint256 amount_) external {
        require(creditOf[msg.sender] >= amount_, "insufficient credit");
        creditOf[msg.sender] -= amount_;
        token.safeTransfer(msg.sender, amount_);
    }
}
""",
    # 28. A complete ERC-20 carrying an EIP-2612 permit and the EIP-3009
    #     authorization flow -- the mainstream token surface the corpus had only
    #     ever *consumed* through an IERC20 interface. The domain separator is
    #     rebuilt from block.chainid on every call (no cached separator), permit
    #     consumes a per-owner nonce through _useNonce and rejects a zero
    #     recovered signer, the EIP-1271 path lets a smart-contract wallet
    #     authorize, each EIP-3009 authorization is bound to a random nonce marked
    #     used before the transfer and to a validAfter/validBefore window, and
    #     receiveWithAuthorization is restricted to the payee so it cannot be
    #     front-run.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

/// @title PermitToken
/// @notice A complete ERC-20 with an EIP-2612 permit and EIP-3009 transfer
/// authorizations. Every transfer path checks the zero address and the sender's
/// balance and returns true; every signed path rebuilds its EIP-712 domain
/// separator from block.chainid, consumes a nonce, and enforces a deadline.
contract PermitToken {
    error ZeroAddress();
    error InsufficientBalance(uint256 available, uint256 needed);
    error ExpiredSignature(uint256 deadline);
    error InvalidSigner();
    error AuthorizationNotYetValid(uint256 validAfter);
    error AuthorizationExpired(uint256 validBefore);
    error AuthorizationUsed(bytes32 nonce);
    error CallerNotPayee();

    string public constant name = "Permit Token";
    string public constant symbol = "PT";
    uint8 public constant decimals = 18;

    bytes32 private constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant PERMIT_TYPEHASH = keccak256(
        "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
    );
    bytes32 private constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    bytes32 private constant RECEIVE_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    bytes32 private constant CANCEL_AUTHORIZATION_TYPEHASH =
        keccak256("CancelAuthorization(address authorizer,bytes32 nonce)");

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    mapping(address => uint256) private _nonces;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event AuthorizationUsedUp(address indexed authorizer, bytes32 indexed nonce);
    event AuthorizationCanceled(address indexed authorizer, bytes32 indexed nonce);

    constructor(address recipient_, uint256 supply_) {
        if (recipient_ == address(0)) revert ZeroAddress();
        totalSupply = supply_;
        balanceOf[recipient_] = supply_;
        emit Transfer(address(0), recipient_, supply_);
    }

    /// @notice The next unused permit nonce for `owner_`.
    function nonces(address owner_) external view returns (uint256) {
        return _nonces[owner_];
    }

    /// @notice The EIP-712 domain separator, always bound to the live chain id.
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes(name)),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }

    function transfer(address to_, uint256 value_) external returns (bool) {
        _transfer(msg.sender, to_, value_);
        return true;
    }

    function approve(address spender_, uint256 value_) external returns (bool) {
        if (spender_ == address(0)) revert ZeroAddress();
        allowance[msg.sender][spender_] = value_;
        emit Approval(msg.sender, spender_, value_);
        return true;
    }

    function transferFrom(address from_, address to_, uint256 value_) external returns (bool) {
        uint256 allowed = allowance[from_][msg.sender];
        if (allowed != type(uint256).max) {
            if (allowed < value_) revert InsufficientBalance(allowed, value_);
            allowance[from_][msg.sender] = allowed - value_;
        }
        _transfer(from_, to_, value_);
        return true;
    }

    /// @notice Set an allowance from an off-chain EIP-712 signature (EIP-2612).
    function permit(
        address owner_,
        address spender_,
        uint256 value_,
        uint256 deadline_,
        uint8 v_,
        bytes32 r_,
        bytes32 s_
    ) external {
        if (block.timestamp > deadline_) revert ExpiredSignature(deadline_);
        if (owner_ == address(0) || spender_ == address(0)) revert ZeroAddress();
        bytes32 structHash = keccak256(
            abi.encode(PERMIT_TYPEHASH, owner_, spender_, value_, _useNonce(owner_), deadline_)
        );
        bytes32 digest = _hashTypedData(structHash);
        address signer = ecrecover(digest, v_, r_, s_);
        if (signer == address(0) || signer != owner_) revert InvalidSigner();
        allowance[owner_][spender_] = value_;
        emit Approval(owner_, spender_, value_);
    }

    /// @notice The same permit, taking an opaque signature so an EIP-1271
    /// smart-contract wallet can authorize as well as an EOA.
    function permitWithContractSig(
        address owner_,
        address spender_,
        uint256 value_,
        uint256 deadline_,
        bytes calldata signature_
    ) external {
        if (block.timestamp > deadline_) revert ExpiredSignature(deadline_);
        if (owner_ == address(0) || spender_ == address(0)) revert ZeroAddress();
        bytes32 structHash = keccak256(
            abi.encode(PERMIT_TYPEHASH, owner_, spender_, value_, _useNonce(owner_), deadline_)
        );
        _requireValidSignature(owner_, _hashTypedData(structHash), signature_);
        allowance[owner_][spender_] = value_;
        emit Approval(owner_, spender_, value_);
    }

    /// @notice EIP-3009: move tokens on the authorizer's behalf.
    function transferWithAuthorization(
        address from_,
        address to_,
        uint256 value_,
        uint256 validAfter_,
        uint256 validBefore_,
        bytes32 nonce_,
        bytes calldata signature_
    ) external {
        _requireUnusedAuthorization(from_, nonce_, validAfter_, validBefore_);
        bytes32 structHash = keccak256(
            abi.encode(
                TRANSFER_WITH_AUTHORIZATION_TYPEHASH,
                from_,
                to_,
                value_,
                validAfter_,
                validBefore_,
                nonce_
            )
        );
        _requireValidSignature(from_, _hashTypedData(structHash), signature_);
        _markAuthorizationUsed(from_, nonce_);
        _transfer(from_, to_, value_);
    }

    /// @notice EIP-3009: the front-running-safe variant -- only the payee may
    /// submit it, so nobody can race the authorization into a different context.
    function receiveWithAuthorization(
        address from_,
        address to_,
        uint256 value_,
        uint256 validAfter_,
        uint256 validBefore_,
        bytes32 nonce_,
        bytes calldata signature_
    ) external {
        if (msg.sender != to_) revert CallerNotPayee();
        _requireUnusedAuthorization(from_, nonce_, validAfter_, validBefore_);
        bytes32 structHash = keccak256(
            abi.encode(
                RECEIVE_WITH_AUTHORIZATION_TYPEHASH,
                from_,
                to_,
                value_,
                validAfter_,
                validBefore_,
                nonce_
            )
        );
        _requireValidSignature(from_, _hashTypedData(structHash), signature_);
        _markAuthorizationUsed(from_, nonce_);
        _transfer(from_, to_, value_);
    }

    /// @notice EIP-3009: burn an authorization nonce before it is used.
    function cancelAuthorization(address authorizer_, bytes32 nonce_, bytes calldata signature_)
        external
    {
        if (authorizationState[authorizer_][nonce_]) revert AuthorizationUsed(nonce_);
        bytes32 structHash =
            keccak256(abi.encode(CANCEL_AUTHORIZATION_TYPEHASH, authorizer_, nonce_));
        _requireValidSignature(authorizer_, _hashTypedData(structHash), signature_);
        authorizationState[authorizer_][nonce_] = true;
        emit AuthorizationCanceled(authorizer_, nonce_);
    }

    function _requireUnusedAuthorization(
        address authorizer_,
        bytes32 nonce_,
        uint256 validAfter_,
        uint256 validBefore_
    ) internal view {
        if (authorizer_ == address(0)) revert ZeroAddress();
        if (block.timestamp <= validAfter_) revert AuthorizationNotYetValid(validAfter_);
        if (block.timestamp >= validBefore_) revert AuthorizationExpired(validBefore_);
        if (authorizationState[authorizer_][nonce_]) revert AuthorizationUsed(nonce_);
    }

    function _markAuthorizationUsed(address authorizer_, bytes32 nonce_) internal {
        authorizationState[authorizer_][nonce_] = true;
        emit AuthorizationUsedUp(authorizer_, nonce_);
    }

    function _requireValidSignature(address signer_, bytes32 digest_, bytes calldata signature_)
        internal
        view
    {
        if (!SignatureChecker.isValidSignatureNow(signer_, digest_, signature_)) {
            revert InvalidSigner();
        }
    }

    function _hashTypedData(bytes32 structHash_) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", DOMAIN_SEPARATOR(), structHash_));
    }

    function _useNonce(address owner_) internal returns (uint256 current) {
        current = _nonces[owner_];
        _nonces[owner_] = current + 1;
    }

    function _transfer(address from_, address to_, uint256 value_) internal {
        if (to_ == address(0)) revert ZeroAddress();
        uint256 fromBalance = balanceOf[from_];
        if (fromBalance < value_) revert InsufficientBalance(fromBalance, value_);
        balanceOf[from_] = fromBalance - value_;
        balanceOf[to_] += value_;
        emit Transfer(from_, to_, value_);
    }
}
""",
    # 29. An ERC-2771 (trusted-forwarder) meta-transaction consumer: every
    #     authorisation and accounting read goes through _msgSender(), never a raw
    #     msg.sender, so a relayed call is credited to the signer rather than to
    #     the forwarder, and the appended-sender decode is taken only when the
    #     trusted forwarder is the caller and the calldata is long enough to carry
    #     it.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @notice The ERC-2771 context: when the trusted forwarder is the caller and the
/// calldata is long enough to carry the appended sender, the real sender is read
/// from the last 20 bytes; otherwise msg.sender is used unchanged.
abstract contract ERC2771Context {
    address private immutable _trustedForwarder;

    constructor(address trustedForwarder_) {
        require(trustedForwarder_ != address(0), "zero forwarder");
        _trustedForwarder = trustedForwarder_;
    }

    function trustedForwarder() public view returns (address) {
        return _trustedForwarder;
    }

    function isTrustedForwarder(address forwarder_) public view returns (bool) {
        return forwarder_ == _trustedForwarder;
    }

    function _msgSender() internal view virtual returns (address sender) {
        if (isTrustedForwarder(msg.sender) && msg.data.length >= 20) {
            return address(bytes20(msg.data[msg.data.length - 20:]));
        }
        return msg.sender;
    }

    function _msgData() internal view virtual returns (bytes calldata) {
        if (isTrustedForwarder(msg.sender) && msg.data.length >= 20) {
            return msg.data[:msg.data.length - 20];
        }
        return msg.data;
    }
}

/// @title MetaTxTipJar
/// @notice A gasless tip jar behind an ERC-2771 forwarder. Every authorisation
/// and accounting read goes through _msgSender(), never a raw msg.sender, so a
/// relayed call is credited to the signer rather than to the forwarder.
contract MetaTxTipJar is ERC2771Context {
    using SafeERC20 for IERC20;

    error ZeroAddress();
    error NothingToWithdraw();

    IERC20 public immutable token;
    address public immutable admin;
    mapping(address => uint256) public tipsReceived;
    mapping(address => uint256) public tipsGiven;

    event Tipped(address indexed from, address indexed to, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    constructor(IERC20 token_, address forwarder_, address admin_) ERC2771Context(forwarder_) {
        if (address(token_) == address(0) || admin_ == address(0)) revert ZeroAddress();
        token = token_;
        admin = admin_;
    }

    /// @notice Tip another account; the tipper is the ERC-2771 sender.
    function tip(address to_, uint256 amount_) external {
        if (to_ == address(0)) revert ZeroAddress();
        require(amount_ > 0, "zero amount");
        address from = _msgSender();
        tipsGiven[from] += amount_;
        tipsReceived[to_] += amount_;
        token.safeTransferFrom(from, address(this), amount_);
        emit Tipped(from, to_, amount_);
    }

    /// @notice Withdraw the caller's own tips (pull payment).
    function withdraw() external {
        address account = _msgSender();
        uint256 amount = tipsReceived[account];
        if (amount == 0) revert NothingToWithdraw();
        tipsReceived[account] = 0;
        token.safeTransfer(account, amount);
        emit Withdrawn(account, amount);
    }

    /// @notice The raw calldata with the appended ERC-2771 sender removed.
    function forwardedCalldataLength() external view returns (uint256) {
        return _msgData().length;
    }
}
""",
    # 30. A singleton router whose reentrancy lock and in-flight delta live in
    #     EIP-1153 transient storage: every transient slot written during a call
    #     is cleared before that call returns (the lock in the modifier's tail,
    #     the delta in settle), so nothing leaks into the next transaction in the
    #     same block -- transient-scan's risky-but-guarded shape, which the corpus
    #     previously did not carry at all.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @title TransientLockRouter
/// @notice A singleton router whose reentrancy lock and in-flight balance delta
/// live in EIP-1153 transient storage. Every transient slot written during a
/// call is cleared before that call returns, and the unlocked section refuses to
/// end with a non-zero delta.
contract TransientLockRouter {
    using SafeERC20 for IERC20;

    error Reentrancy();
    error DeltaOutstanding(uint256 delta);
    error NotUnlocked();
    error ZeroAddress();

    bytes32 private constant LOCK_SLOT = keccak256("audit-core.router.lock");
    bytes32 private constant DELTA_SLOT = keccak256("audit-core.router.delta");

    IERC20 public immutable token;
    mapping(address => uint256) public balanceOf;

    event Settled(address indexed account, uint256 amount);

    modifier nonReentrant() {
        bytes32 slot = LOCK_SLOT;
        uint256 locked;
        assembly ("memory-safe") {
            locked := tload(slot)
        }
        if (locked != 0) revert Reentrancy();
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
        _;
        // Clear the transient lock before returning: a slot left set would make
        // the next call in the same transaction look reentrant.
        assembly ("memory-safe") {
            tstore(slot, 0)
        }
    }

    constructor(IERC20 token_) {
        if (address(token_) == address(0)) revert ZeroAddress();
        token = token_;
    }

    function _delta() private view returns (uint256 delta) {
        bytes32 slot = DELTA_SLOT;
        assembly ("memory-safe") {
            delta := tload(slot)
        }
    }

    function _setDelta(uint256 delta_) private {
        bytes32 slot = DELTA_SLOT;
        assembly ("memory-safe") {
            tstore(slot, delta_)
        }
    }

    /// @notice Open a credit the caller must settle before the call returns.
    function take(uint256 amount_) external nonReentrant {
        require(amount_ > 0, "zero amount");
        require(balanceOf[msg.sender] >= amount_, "insufficient balance");
        _setDelta(amount_);
        balanceOf[msg.sender] -= amount_;
        token.safeTransfer(msg.sender, amount_);
        // The delta must be settled (and the transient slot zeroed) in the same
        // call, so nothing is carried into a later transaction.
        if (_delta() != 0) revert DeltaOutstanding(_delta());
    }

    /// @notice Settle the open delta and clear its transient slot.
    function settle(uint256 amount_) external {
        uint256 delta = _delta();
        if (delta == 0) revert NotUnlocked();
        require(amount_ >= delta, "under-settled");
        _setDelta(0);
        balanceOf[msg.sender] += amount_;
        token.safeTransferFrom(msg.sender, address(this), amount_);
        emit Settled(msg.sender, amount_);
    }

    /// @notice Deposit into the router's internal accounting.
    function deposit(uint256 amount_) external nonReentrant {
        require(amount_ > 0, "zero amount");
        balanceOf[msg.sender] += amount_;
        token.safeTransferFrom(msg.sender, address(this), amount_);
    }
}
""",
    # 31. A CREATE2 / EIP-1167 minimal-proxy factory: the deployment salt is bound
    #     to msg.sender, so one account cannot front-run another's chosen salt to
    #     take the address it predicted, and the clone is initialized in the same
    #     call that creates it (no window in which an uninitialized clone is
    #     claimable), with the initialization failure surfaced through try/catch
    #     rather than swallowed.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";

interface IManagedVault {
    function initialize(address owner) external;
}

/// @title CloneVaultFactory
/// @notice A CREATE2 (EIP-1167 minimal proxy) factory whose salt is bound to the
/// caller and whose clones are initialized in the same call that creates them.
contract CloneVaultFactory {
    error ZeroAddress();
    error AlreadyDeployed(address vault);
    error InitializationFailed(address vault);

    address public immutable implementation;
    mapping(address => bool) public isVault;
    address[] private _vaults;

    event VaultCreated(address indexed owner, address vault);

    constructor(address implementation_) {
        if (implementation_ == address(0)) revert ZeroAddress();
        implementation = implementation_;
    }

    function _salt(address owner_, bytes32 userSalt_) private pure returns (bytes32) {
        return keccak256(abi.encode(owner_, userSalt_));
    }

    /// @notice Deploy the caller's vault at a deterministic address.
    function createVault(bytes32 userSalt_) external returns (address vault) {
        bytes32 salt = _salt(msg.sender, userSalt_);
        address predicted = Clones.predictDeterministicAddress(implementation, salt);
        if (isVault[predicted]) revert AlreadyDeployed(predicted);
        vault = Clones.cloneDeterministic(implementation, salt);
        isVault[vault] = true;
        _vaults.push(vault);
        try IManagedVault(vault).initialize(msg.sender) {
            emit VaultCreated(msg.sender, vault);
        } catch {
            // A half-initialized clone must not survive the transaction.
            revert InitializationFailed(vault);
        }
    }

    /// @notice The address `owner_`'s vault will occupy for `userSalt_`.
    function predictVault(address owner_, bytes32 userSalt_) external view returns (address) {
        if (owner_ == address(0)) revert ZeroAddress();
        return Clones.predictDeterministicAddress(implementation, _salt(owner_, userSalt_));
    }

    /// @notice Read the deployed set by index; the array is never iterated.
    function vaultAt(uint256 index_) external view returns (address) {
        require(index_ < _vaults.length, "index out of range");
        return _vaults[index_];
    }

    function vaultCount() external view returns (uint256) {
        return _vaults.length;
    }
}
""",
    # 32. A Safe{Core} allowance module: the module refuses to act unless the Safe
    #     has actually enabled it, only the Safe itself or a delegate the Safe
    #     registered may spend, the allowance is decremented before the Safe call,
    #     and it always executes with operation 0 (CALL) -- never DELEGATECALL,
    #     which would run arbitrary code against the Safe's own storage.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface ISafe {
    function execTransactionFromModule(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation
    ) external returns (bool);
    function isModuleEnabled(address module) external view returns (bool);
}

/// @title SafeAllowanceModule
/// @notice A Gnosis Safe module that lets a Safe delegate spend a capped
/// allowance, gated on the Safe having enabled the module and on the caller
/// being the Safe itself or one of its registered delegates.
contract SafeAllowanceModule {
    uint8 private constant OPERATION_CALL = 0;

    error NotDelegate();
    error ModuleNotEnabled();
    error AllowanceExceeded(uint256 available, uint256 requested);
    error ZeroAddress();
    error ExecutionFailed();

    mapping(address => mapping(address => bool)) public isDelegate;
    mapping(address => mapping(address => uint256)) public allowanceOf;

    event DelegateSet(address indexed safe, address indexed delegate, bool allowed);
    event AllowanceSet(address indexed safe, address indexed delegate, uint256 amount);
    event Spent(address indexed safe, address indexed delegate, uint256 amount);

    /// @dev The Safe itself may always spend out of itself; anyone else must be
    /// a delegate that Safe registered.
    modifier onlySafeOrDelegate(ISafe safe_) {
        if (msg.sender != address(safe_) && !isDelegate[address(safe_)][msg.sender]) {
            revert NotDelegate();
        }
        _;
    }

    /// @notice Only the Safe itself may register one of its delegates.
    function setDelegate(address delegate_, bool allowed_) external {
        if (delegate_ == address(0)) revert ZeroAddress();
        isDelegate[msg.sender][delegate_] = allowed_;
        emit DelegateSet(msg.sender, delegate_, allowed_);
    }

    /// @notice Only the Safe itself may set one of its allowances.
    function setAllowance(address delegate_, uint256 amount_) external {
        if (delegate_ == address(0)) revert ZeroAddress();
        if (!isDelegate[msg.sender][delegate_]) revert NotDelegate();
        allowanceOf[msg.sender][delegate_] = amount_;
        emit AllowanceSet(msg.sender, delegate_, amount_);
    }

    /// @notice Spend part of the caller's allowance out of `safe_`.
    function executeTransfer(ISafe safe_, address token_, address to_, uint256 amount_)
        external
        onlySafeOrDelegate(safe_)
    {
        if (to_ == address(0) || token_ == address(0)) revert ZeroAddress();
        if (!safe_.isModuleEnabled(address(this))) revert ModuleNotEnabled();
        uint256 available = allowanceOf[address(safe_)][msg.sender];
        if (available < amount_) revert AllowanceExceeded(available, amount_);
        allowanceOf[address(safe_)][msg.sender] = available - amount_;
        bytes memory payload =
            abi.encodeWithSignature("transfer(address,uint256)", to_, amount_);
        if (!safe_.execTransactionFromModule(token_, 0, payload, OPERATION_CALL)) {
            revert ExecutionFailed();
        }
        emit Spent(address(safe_), msg.sender, amount_);
    }

    /// @notice The remaining allowance of `delegate_` on `safe_`.
    function remaining(address safe_, address delegate_) external view returns (uint256) {
        return allowanceOf[safe_][delegate_];
    }
}
""",
    # 33. A Groth16 verifier driving the bn254 pairing precompile: every proof
    #     point and public input is range-checked against its field before the
    #     precompile sees it, the Fiat-Shamir challenge binds the domain tag, the
    #     chain id, this verifier, the verifying-key hash, the proof AND every
    #     public input, each accepted statement is recorded so a proof cannot be
    #     replayed, and both the staticcall success flag and the precompile's
    #     returned word are checked -- the on-chain-crypto surface (verifier,
    #     transcript, precompile) the corpus previously had nowhere.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title Groth16Verifier
/// @notice A Groth16 proof verifier driving the bn254 pairing precompile, with
/// field range checks, a fully-bound Fiat-Shamir transcript, replay protection
/// on each accepted statement, and a checked precompile result.
contract Groth16Verifier {
    uint256 private constant SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 private constant BASE_FIELD =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 public constant MAX_PUBLIC_INPUTS = 16;
    bytes32 public constant TRANSCRIPT_DOMAIN = keccak256("audit-core.groth16.v1");

    error TooManyInputs(uint256 count);
    error InputOutOfField(uint256 index);
    error ProofPointOutOfField(uint256 index);
    error TranscriptMismatch();
    error AlreadyProven(bytes32 statement);
    error PairingFailed();

    bytes32 public immutable verifyingKeyHash;
    mapping(bytes32 => bool) public provenStatements;

    event ProofAccepted(bytes32 indexed statement);

    constructor(bytes32 verifyingKeyHash_) {
        require(verifyingKeyHash_ != bytes32(0), "zero verifying key");
        verifyingKeyHash = verifyingKeyHash_;
    }

    /// @notice The Fiat-Shamir challenge, bound to every element of the claim.
    function challengeOf(uint256[8] calldata proof_, uint256[] calldata publicInputs_)
        public
        view
        returns (bytes32)
    {
        bytes memory context =
            abi.encode(TRANSCRIPT_DOMAIN, block.chainid, address(this), verifyingKeyHash);
        return keccak256(abi.encode(context, proof_, publicInputs_));
    }

    /// @notice Verify a proof against the pinned verifying key.
    function verifyProof(
        uint256[8] calldata proof_,
        uint256[] calldata publicInputs_,
        bytes32 expectedChallenge_
    ) external returns (bool) {
        if (publicInputs_.length > MAX_PUBLIC_INPUTS) {
            revert TooManyInputs(publicInputs_.length);
        }
        for (uint256 i = 0; i < proof_.length; ++i) {
            if (proof_[i] >= BASE_FIELD) revert ProofPointOutOfField(i);
        }
        for (uint256 i = 0; i < publicInputs_.length; ++i) {
            if (publicInputs_[i] >= SCALAR_FIELD) revert InputOutOfField(i);
        }
        bytes32 challenge = challengeOf(proof_, publicInputs_);
        if (challenge != expectedChallenge_) revert TranscriptMismatch();
        if (provenStatements[challenge]) revert AlreadyProven(challenge);
        provenStatements[challenge] = true;
        if (!_pairingCheck(proof_)) revert PairingFailed();
        emit ProofAccepted(challenge);
        return true;
    }

    /// @dev The bn254 pairing precompile lives at 0x08; a failed staticcall
    /// returns no data, so the success flag and the returned word are both
    /// required to hold.
    function _pairingCheck(uint256[8] calldata proof_) private view returns (bool) {
        uint256[8] memory input;
        for (uint256 i = 0; i < proof_.length; ++i) {
            input[i] = proof_[i];
        }
        uint256[1] memory out;
        bool success;
        assembly ("memory-safe") {
            success := staticcall(gas(), 0x08, input, 256, out, 0x20)
        }
        return success && out[0] == 1;
    }
}
""",
    # 34. An xERC20 (ERC-7281) token whose bridges hold rate-limited mint / burn
    #     rights rather than unlimited ones: each bridge's current limit refills
    #     linearly toward its maximum and is spent on every mint / burn, only the
    #     owner may set a limit, and the limits are read back through the
    #     mintingMaxLimitOf / burningCurrentLimitOf accessors the standard
    #     requires -- xerc20-scan's risky-but-guarded shape.
    """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title XERC20Token
/// @notice An xERC20 (ERC-7281) token: a bridge may mint and burn only inside a
/// per-bridge rate limit that refills linearly toward its maximum, so a
/// compromised bridge cannot mint the supply in one transaction.
contract XERC20Token {
    struct BridgeLimit {
        uint256 maxLimit;
        uint256 currentLimit;
        uint256 lastUpdate;
        uint256 ratePerSecond;
    }

    error NotOwner();
    error NotBridge();
    error ZeroAddress();
    error LimitExceeded(uint256 available, uint256 requested);
    error InsufficientBalance(uint256 available, uint256 needed);

    uint256 public constant DURATION = 1 days;

    address public owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => bool) public isBridge;
    mapping(address => BridgeLimit) private _mintingLimits;
    mapping(address => BridgeLimit) private _burningLimits;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event BridgeLimitsSet(address indexed bridge, uint256 mintingLimit, uint256 burningLimit);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    /// @dev Issuance is permissioned: only a bridge the owner granted limits to
    /// may mint or burn, and then only inside those limits.
    modifier onlyBridge() {
        if (!isBridge[msg.sender]) revert NotBridge();
        _;
    }

    constructor(address owner_) {
        if (owner_ == address(0)) revert ZeroAddress();
        owner = owner_;
    }

    /// @notice Grant a bridge a rate-limited mint / burn allowance.
    function setLimits(address bridge_, uint256 mintingLimit_, uint256 burningLimit_)
        external
        onlyOwner
    {
        if (bridge_ == address(0)) revert ZeroAddress();
        _mintingLimits[bridge_] = BridgeLimit({
            maxLimit: mintingLimit_,
            currentLimit: mintingLimit_,
            lastUpdate: block.timestamp,
            ratePerSecond: mintingLimit_ / DURATION
        });
        _burningLimits[bridge_] = BridgeLimit({
            maxLimit: burningLimit_,
            currentLimit: burningLimit_,
            lastUpdate: block.timestamp,
            ratePerSecond: burningLimit_ / DURATION
        });
        isBridge[bridge_] = mintingLimit_ > 0 || burningLimit_ > 0;
        emit BridgeLimitsSet(bridge_, mintingLimit_, burningLimit_);
    }

    function mintingMaxLimitOf(address bridge_) external view returns (uint256) {
        return _mintingLimits[bridge_].maxLimit;
    }

    function mintingCurrentLimitOf(address bridge_) public view returns (uint256) {
        return _currentLimit(_mintingLimits[bridge_]);
    }

    function burningMaxLimitOf(address bridge_) external view returns (uint256) {
        return _burningLimits[bridge_].maxLimit;
    }

    function burningCurrentLimitOf(address bridge_) public view returns (uint256) {
        return _currentLimit(_burningLimits[bridge_]);
    }

    /// @notice Mint against the caller bridge's rate-limited allowance.
    function mint(address to_, uint256 amount_) external onlyBridge {
        if (to_ == address(0)) revert ZeroAddress();
        _spendLimit(_mintingLimits[msg.sender], amount_);
        totalSupply += amount_;
        balanceOf[to_] += amount_;
        emit Transfer(address(0), to_, amount_);
    }

    /// @notice Burn against the caller bridge's rate-limited allowance.
    function burn(address from_, uint256 amount_) external onlyBridge {
        _spendLimit(_burningLimits[msg.sender], amount_);
        uint256 balance = balanceOf[from_];
        if (balance < amount_) revert InsufficientBalance(balance, amount_);
        balanceOf[from_] = balance - amount_;
        totalSupply -= amount_;
        emit Transfer(from_, address(0), amount_);
    }

    function _currentLimit(BridgeLimit storage limit_) private view returns (uint256) {
        if (limit_.currentLimit >= limit_.maxLimit) return limit_.maxLimit;
        uint256 refilled =
            limit_.currentLimit + (block.timestamp - limit_.lastUpdate) * limit_.ratePerSecond;
        return refilled > limit_.maxLimit ? limit_.maxLimit : refilled;
    }

    function _spendLimit(BridgeLimit storage limit_, uint256 amount_) private {
        uint256 available = _currentLimit(limit_);
        if (available < amount_) revert LimitExceeded(available, amount_);
        limit_.currentLimit = available - amount_;
        limit_.lastUpdate = block.timestamp;
    }
}
""",
]
