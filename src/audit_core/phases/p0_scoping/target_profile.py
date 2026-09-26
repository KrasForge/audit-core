"""
Phase 0.3 — Target Profile

Auto-populate target-profile.json by:
 - Detecting protocol type from source code patterns
 - Mapping protocol type to priority attacker objectives
 - Pre-filling selection criteria from scope.json data
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

from audit_core.models import SelectionCriteria, TargetProfile
from audit_core.runner import log

PHASE = "0.3"

# ── protocol-type detection patterns ───────────────────────────────────────

_PROTOCOL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("restaking", re.compile(
        # EigenLayer / Symbiotic / Karak: operator delegation over borrowed
        # security. Kept first because the vocabulary is unambiguous and a
        # restaking protocol also reads as staking, vault and lending.
        r"IDelegationManager|IStrategyManager|AVSDirectory|IAVSDirectory"
        r"|operatorShares|registerOperatorToAVS|IEigenPod|ISlasher"
        r"|queueWithdrawal|IRewardsCoordinator",
        re.IGNORECASE,
    )),
    ("liquid-staking", re.compile(
        r"IStETH|getPooledEth|IRocketStorage|rETH|IWithdrawalQueue"
        r"|IStakingRouter|submitAndDeposit|getTotalPooledEther"
        r"|ILiquidStaking|IValidatorRegistry|depositContract",
        re.IGNORECASE,
    )),
    ("bridge", re.compile(
        r"IBridge|CrossChain|BridgeAdapter|MessageBridge|LayerZero|Hyperlane"
        r"|IMailbox|sendMessage|receiveMessage|relayMessage",
        re.IGNORECASE,
    )),
    ("zk", re.compile(
        # ``merkle_?proof`` used to sit in this alternation, so any contract
        # importing OpenZeppelin's ubiquitous ``MerkleProof`` library — a stock
        # airdrop/allowlist distributor — classified as ``zk`` and got the
        # proof-system attacker objectives. A Merkle inclusion proof is not a ZK
        # proof; it now only *corroborates* zk via ``_ZK_MERKLE_PATTERN`` below,
        # in a file that already carries a genuine proof-system signal (#2877).
        r"Verifier|IVerifier|verify_?proof|snark|plonk|groth16|circom"
        r"|zk[_-]?proof|ZKP",
        re.IGNORECASE,
    )),
    ("intents-solver", re.compile(
        # ERC-7683 / UniswapX / CoW: the user signs an intent, a solver fills it.
        r"ERC7683|ERC-7683|CrossChainOrder|GaslessCrossChainOrder"
        r"|ISettlementContract|IOriginSettler|IDestinationSettler|resolveFor"
        r"|IReactor|ExclusiveDutchOrder|GPv2Settlement|settleOrder",
        re.IGNORECASE,
    )),
    ("account-abstraction", re.compile(
        r"validateUserOp|validatePaymasterUserOp|IEntryPoint|PackedUserOperation"
        r"|UserOperation|IPaymaster|ERC4337|ERC-4337|ERC7579|ERC-7579|ERC6900"
        r"|IAccountExecute|executeUserOp|userOpHash",
        re.IGNORECASE,
    )),
    ("yield-tokenization", re.compile(
        r"PrincipalToken|IPPrincipalToken|StandardizedYield|IStandardizedYield"
        r"|ERC5115|ERC-5115|IPMarket|IPYieldToken|pyIndex|\bpendle\b",
        re.IGNORECASE,
    )),
    ("asset-management", re.compile(
        # Index / basket funds: Set Protocol, Index Coop, PieDAO, weighted
        # baskets. Placed before "vault" so a basket protocol is not smuggled in
        # as a 4626 vault — which is what dragged `convertToAssets`/`totalAssets`
        # boilerplate into the reconstructed spec and the formal model on a
        # target that has neither (#3410, #3408).
        r"ISetToken|SetToken|IBasket|BasketToken|IIndexToken|IIndexFund"
        r"|basketTokens|rebalanceIndex|setWeights|targetWeights|ibRatio"
        r"|publishNewIndex|IStreamingFeeModule|navPerShare",
        re.IGNORECASE,
    )),
    ("vault", re.compile(
        r"ERC4626|ERC-4626|IERC4626|convertToShares|convertToAssets"
        r"|totalAssets|maxDeposit|maxWithdraw|previewDeposit|previewRedeem",
        re.IGNORECASE,
    )),
    ("yield-aggregator", re.compile(
        # Auto-compounders / strategy routers (Yearn, Beefy, Sommelier): the
        # strategy layer above a vault, whose bugs are cross-system rather than
        # share-accounting.
        r"IStrategy\b|BaseStrategy|IYearn|IVaultStrategy|harvest\("
        r"|IStrategyRegistry|withdrawalQueue|IController\b|earn\(|compound\(",
        re.IGNORECASE,
    )),
    ("stablecoin", re.compile(
        r"IStablecoin|IPSM\b|PegStability|collateralRatio|IDssVat|\bVat\b"
        r"|mintStable|redeemStable|IStabilityPool|reserveRatio|rebase\("
        r"|IPegKeeper|targetPrice",
        re.IGNORECASE,
    )),
    ("lending", re.compile(
        # ``IPool(?!Manager)`` so Aave's ``IPool``/``IPoolAddressesProvider``
        # still hit, but Uniswap-v4 ``IPoolManager`` (an AMM, matched below)
        # does not spuriously accrue lending hits.
        r"ILendingPool|IPool(?!Manager)|borrow|repay|liquidat|collateral"
        r"|healthFactor|CDP|debtToken|aToken|cToken|comptroller",
        re.IGNORECASE,
    )),
    ("perpetuals", re.compile(
        r"IClearingHouse|fundingRate|IPerpetual|openPosition|closePosition"
        r"|IPositionManager|markPrice|indexPrice|positionSize|IFundingRate"
        r"|liquidatePosition|maintenanceMargin",
        re.IGNORECASE,
    )),
    ("options-derivatives", re.compile(
        r"IOption\b|strikePrice|expiryTimestamp|exercise\(|ICallOption"
        r"|IPutOption|premiumPaid|IOptionMarket|blackScholes|impliedVolatility"
        r"|settleOption",
        re.IGNORECASE,
    )),
    ("insurance", re.compile(
        r"IInsurance|ICover\b|coverAmount|policyholder|claimAssessor"
        r"|submitClaim|payoutClaim|IRiskPool|premiumRate|ICoverageManager",
        re.IGNORECASE,
    )),
    ("aggregator-router", re.compile(
        # DEX aggregators / swap routers — bug class 31 (approval-exposure /
        # arbitrary-call). 1inch, 0x, Paraswap, Odos, Uniswap Universal Router,
        # Permit2-pull routers. Placed before "amm" so a router that also emits a
        # bare swap( wins the tie on the more specific classification.
        r"AggregationRouter|IAggregationRouter|IAggregationExecutor|AugustusSwapper"
        r"|UniversalRouter|transformERC20|IZeroEx|unoswap|clipperSwap|SwapDescription"
        r"|permitWitnessTransferFrom|IAllowanceTransfer|ISignatureTransfer"
        r"|approvedTarget|allowedSelector",
        re.IGNORECASE,
    )),
    ("prediction-market", re.compile(
        # Prediction markets / Gnosis conditional-token forks — bug class 33.
        # Polymarket, Azuro, Zeitgeist, Omen: split/merge/redeem, payout vectors,
        # index-set partitions, FPMM/LMSR market makers.
        r"ConditionalTokens|IConditionalTokens|splitPosition|mergePositions"
        r"|redeemPositions|reportPayouts|prepareCondition|payoutNumerators"
        r"|payoutDenominator|outcomeSlotCount|conditionId|collectionId"
        r"|FixedProductMarketMaker|indexSet",
        re.IGNORECASE,
    )),
    ("orderbook-dex", re.compile(
        r"makerAsset|takerAsset|LimitOrderProtocol|IOrderBook|OrderBook"
        r"|makerTraits|takerTraits|cancelOrder|fillOrderTo|IMatchingEngine",
        re.IGNORECASE,
    )),
    ("nft-marketplace", re.compile(
        r"ISeaport|OrderComponents|fulfillBasicOrder|fulfillAdvancedOrder"
        r"|IMarketplace|listItem|createListing|makeOffer|acceptOffer"
        r"|IRoyaltyEngine|IERC2981|royaltyInfo",
        re.IGNORECASE,
    )),
    ("nft", re.compile(
        r"ERC721|ERC-721|IERC721|ERC1155|ERC-1155|IERC1155|tokenURI"
        r"|safeTransferFrom\(|_safeMint|setBaseURI|ERC721A",
        re.IGNORECASE,
    )),
    ("amm", re.compile(
        r"UniswapV[234]|ISwapRouter|IPoolManager|beforeSwap|afterSwap"
        r"|getAmountOut|swap\(|addLiquidity|removeLiquidity|IHook",
        re.IGNORECASE,
    )),
    ("launchpad", re.compile(
        r"ILaunchpad|IDutchAuction|tokenSale|ITokenSale|presale|whitelistSale"
        r"|bondingCurve|IBondingCurve|buyTokens\(|saleStart|saleEnd|ILBP",
        re.IGNORECASE,
    )),
    ("airdrop-distribution", re.compile(
        r"MerkleDistributor|IMerkleDistributor|claimAirdrop|IAirdrop"
        r"|isClaimed|setClaimed|IVesting|VestingWallet|releasableAmount"
        r"|cliffDuration|IMerkleClaim",
        re.IGNORECASE,
    )),
    ("payments-streaming", re.compile(
        r"ISablier|createStream|withdrawFromStream|cancelStream|streamId"
        r"|IPaymentStream|IStreamManager|ratePerSecond|IPayroll|Superfluid",
        re.IGNORECASE,
    )),
    ("escrow", re.compile(
        r"IEscrow\b|Escrow\b|releaseFunds|refundBuyer|IArbiter|arbiter"
        r"|depositIntoEscrow|escrowBalance",
        re.IGNORECASE,
    )),
    ("staking", re.compile(
        # MasterChef and Synthetix vocabulary, mirroring the p1 `staking-rewards`
        # bucket discriminators so p0 and p1 cannot disagree about the class.
        r"rewardPerToken|IStakingRewards|MasterChef|accRewardPerShare"
        r"|pendingReward|rewardRate|IStaking\b|unstake\(|earned\(|IGauge",
        re.IGNORECASE,
    )),
    ("governance", re.compile(
        r"IGovernor|GovernorBravo|propose\(|castVote|queue\(|TimelockController"
        r"|votingDelay|votingPeriod|quorum",
        re.IGNORECASE,
    )),
    ("rwa", re.compile(
        r"ERC3643|ERC-3643|IIdentityRegistry|ICompliance|ERC1400|IERC1400"
        r"|isVerified\(|forcedTransfer|IModularCompliance|ITrustedIssuers"
        r"|freezePartialTokens",
        re.IGNORECASE,
    )),
    ("wallet-multisig", re.compile(
        r"GnosisSafe|ISafe\b|execTransaction|IMultiSig|MultiSigWallet"
        r"|confirmTransaction|revokeConfirmation|IModuleManager"
        r"|IGuardManager|checkNSignatures",
        re.IGNORECASE,
    )),
    ("upgradeable", re.compile(
        r"UUPSUpgradeable|TransparentUpgradeableProxy|ProxyAdmin"
        r"|BeaconProxy|DiamondCut|IDiamondCut|_authorizeUpgrade",
        re.IGNORECASE,
    )),
    ("oracle", re.compile(
        # Last of the DeFi classes on purpose: nearly every protocol *reads* a
        # price feed, so these tokens are evidence of an oracle only when nothing
        # more specific outscores them. The tie-break position says so explicitly.
        r"AggregatorV3Interface|IAggregatorV3|IChainlinkAggregator|latestRoundData"
        r"|IPyth\b|getPriceUnsafe|sequencerUptimeFeed|IPriceOracle|IOracle\b"
        r"|updatePriceFeeds|consult\(",
        re.IGNORECASE,
    )),
]

# Position of each type in ``_PROTOCOL_PATTERNS`` = the intended specificity
# ranking (most specific first), used as the explicit tie-break in
# ``detect_protocol_type``. Without it the tie-break fell out of ``hits`` dict
# insertion order, i.e. the order files happened to be iterated (#3089).
_PROTOCOL_ORDER: dict[str, int] = {
    name: i for i, (name, _) in enumerate(_PROTOCOL_PATTERNS)
}

# Merkle-inclusion-proof mentions: a ZK corroborator, never a zk signal on its
# own. Counted only for a file whose text already matched the ``zk`` pattern, so
# a real proof system that merkleises its public inputs keeps the extra weight
# while a plain Merkle airdrop contributes zero zk hits (#2877).
_ZK_MERKLE_PATTERN = re.compile(r"merkle_?proof", re.IGNORECASE)

# Maps protocol type → priority attacker objective IDs (from docs/0.3, and the
# same 1..12 attack checklist p4 `semi_automated_review._OBJECTIVES` runs on).
#
# This is the **whole vocabulary**, not the subset that has a detection pattern:
# a key with no entry in ``_PROTOCOL_PATTERNS`` is never auto-detected but is a
# valid explicit ``run_target_profile(protocol_type=...)`` override — the
# arrangement ``new-deployment`` has always had (#1749).
#
# The eleven original keys covered a fraction of the protocol classes an audit
# actually meets, and a miss was silent: `priorityObjectives` came back ``[]``,
# which every consumer reads as "this target has no priority objectives" rather
# than "the taxonomy had no word for this target". That is never true, and it
# fails hardest exactly when the target is *interesting* — a protocol whose
# category is not one of the canned ones is the one whose threat model you least
# want defaulted to empty. An index/basket protocol (Kuiper, C4 2021-09) had to
# be smuggled in as `vault`, which then dragged ERC-4626 share-price assumptions
# into `spec_reconstruction` and `design_model_check` (#3410, #3408). (#3407)
_OBJECTIVE_MAP: dict[str, list[int]] = {
    # ── custody & share accounting ──────────────────────────────────────
    "vault":        [1, 5, 6, 7],
    "asset-management": [1, 3, 5, 6],
    "yield-aggregator": [1, 5, 6, 11],
    "yield-tokenization": [1, 3, 5, 7],
    # ── credit & stable value ───────────────────────────────────────────
    "lending":      [1, 5, 6, 11],
    "stablecoin":   [1, 3, 5, 6],
    # ── trading ─────────────────────────────────────────────────────────
    "amm":          [1, 3, 7, 9],
    "orderbook-dex": [1, 6, 7, 9],
    "aggregator-router": [1, 4, 7, 9],
    "intents-solver": [1, 6, 7, 11],
    "perpetuals":   [1, 3, 6, 7],
    "options-derivatives": [1, 3, 6, 7],
    "prediction-market": [1, 3, 5, 6],
    # ── staking & consensus-adjacent ────────────────────────────────────
    "staking":      [1, 5, 6, 7],
    "liquid-staking": [1, 5, 6, 7],
    "restaking":    [1, 2, 5, 11],
    # ── cross-domain ────────────────────────────────────────────────────
    "bridge":       [1, 2, 3, 11],
    # ── ownership & control ─────────────────────────────────────────────
    "governance":   [4, 6, 7, 8],
    "dao-treasury": [1, 4, 6, 8],
    "wallet-multisig": [1, 4, 8, 12],
    "account-abstraction": [1, 4, 6, 12],
    "upgradeable":  [4, 8, 12],
    "hooks-plugins": [1, 4, 5, 11],
    # ── distribution & flows ────────────────────────────────────────────
    "launchpad":    [1, 6, 7, 12],
    "airdrop-distribution": [1, 4, 5, 7],
    "payments-streaming": [1, 2, 5, 7],
    "escrow":       [1, 2, 4, 10],
    # ── assets ──────────────────────────────────────────────────────────
    "token":        [1, 3, 5, 10],
    "nft":          [1, 4, 7, 12],
    "nft-marketplace": [1, 4, 7, 9],
    "rwa":          [1, 2, 4, 9],
    "gaming":       [1, 3, 6, 7],
    # ── infrastructure ──────────────────────────────────────────────────
    "oracle":       [3, 5, 6, 11],
    "insurance":    [1, 5, 6, 10],
    "zk":           [1, 5, 9, 11],
    "new-deployment": [8, 10, 12],
}

#: The canonical vocabulary, for a caller that wants to pick correctly the first
#: time. Surfaced in the CLI help and the MCP tool description — the keys used to
#: be discoverable only by reading this file.
PROTOCOL_TYPES: tuple[str, ...] = tuple(sorted(_OBJECTIVE_MAP))

# How a human says it → the taxonomy key. ``protocol_type`` is free text handed
# in by the caller, so "asset management / index", "perp", "money market" and
# "DEX" all used to miss and yield [] in silence. Matching is on a slug, and the
# LONGEST alias contained in it wins, so "asset-management-index" resolves to
# `asset-management` rather than to the shorter `index`. (#3407)
_PROTOCOL_ALIASES: dict[str, str] = {
    "index": "asset-management", "index-fund": "asset-management",
    "basket": "asset-management", "portfolio": "asset-management",
    "fund": "asset-management", "asset-management": "asset-management",
    "etf": "asset-management",
    "dex": "amm", "swap": "amm", "exchange": "amm", "uniswap": "amm",
    "curve": "amm", "balancer": "amm",
    "money-market": "lending", "cdp": "lending", "borrow": "lending",
    "lending-market": "lending", "collateralized-debt": "lending",
    "erc4626": "vault", "erc-4626": "vault", "4626": "vault",
    "tokenized-vault": "vault",
    "lst": "liquid-staking", "lsd": "liquid-staking",
    "liquid-staked": "liquid-staking",
    "lrt": "restaking", "eigenlayer": "restaking",
    "liquid-restaking": "restaking", "avs": "restaking",
    "perp": "perpetuals", "perps": "perpetuals", "perpetual": "perpetuals",
    "futures": "perpetuals", "clearinghouse": "perpetuals",
    "options": "options-derivatives", "derivatives": "options-derivatives",
    "structured-products": "options-derivatives",
    "4337": "account-abstraction", "erc4337": "account-abstraction",
    "erc-4337": "account-abstraction", "smart-account": "account-abstraction",
    "smart-wallet": "account-abstraction", "paymaster": "account-abstraction",
    "7579": "account-abstraction", "6900": "account-abstraction",
    "cross-chain": "bridge", "crosschain": "bridge", "messaging": "bridge",
    "interoperability": "bridge", "omnichain": "bridge",
    "airdrop": "airdrop-distribution", "vesting": "airdrop-distribution",
    "merkle-distributor": "airdrop-distribution",
    "distribution": "airdrop-distribution",
    "streaming": "payments-streaming", "payments": "payments-streaming",
    "payroll": "payments-streaming", "sablier": "payments-streaming",
    "erc721": "nft", "erc-721": "nft", "erc1155": "nft", "erc-1155": "nft",
    "collectible": "nft", "nft-collection": "nft",
    "marketplace": "nft-marketplace", "seaport": "nft-marketplace",
    "ido": "launchpad", "ico": "launchpad", "presale": "launchpad",
    "token-sale": "launchpad", "bonding-curve": "launchpad",
    "dao": "governance", "voting": "governance", "timelock": "governance",
    "treasury": "dao-treasury",
    "proxy": "upgradeable", "upgrade": "upgradeable",
    "zero-knowledge": "zk", "snark": "zk", "stark": "zk", "zkp": "zk",
    "rollup": "zk", "prover": "zk", "verifier": "zk",
    "price-feed": "oracle", "price-oracle": "oracle",
    "multisig": "wallet-multisig", "safe": "wallet-multisig",
    "wallet": "wallet-multisig",
    "real-world-assets": "rwa", "security-token": "rwa", "erc3643": "rwa",
    "tokenized-security": "rwa",
    "game": "gaming", "gamefi": "gaming", "metaverse": "gaming",
    "yield-farm": "yield-aggregator", "farm": "yield-aggregator",
    "auto-compounder": "yield-aggregator",
    "strategy-vault": "yield-aggregator",
    "yield-optimizer": "yield-aggregator",
    "staking-rewards": "staking", "masterchef": "staking", "stake": "staking",
    "peg": "stablecoin", "stable": "stablecoin", "psm": "stablecoin",
    "algorithmic-stablecoin": "stablecoin",
    "intents": "intents-solver", "solver": "intents-solver",
    "erc7683": "intents-solver", "7683": "intents-solver",
    "router": "aggregator-router", "aggregator": "aggregator-router",
    "pendle": "yield-tokenization", "pt-yt": "yield-tokenization",
    "cover": "insurance", "coverage": "insurance",
    "erc20": "token", "erc-20": "token", "fungible-token": "token",
    "hooks": "hooks-plugins", "plugins": "hooks-plugins",
    "modules": "hooks-plugins",
    "prediction": "prediction-market",
    "conditional-tokens": "prediction-market",
    "orderbook": "orderbook-dex", "order-book": "orderbook-dex",
    "limit-order": "orderbook-dex", "clob": "orderbook-dex",
    "greenfield": "new-deployment", "pre-launch": "new-deployment",
}

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def normalise_protocol_type(raw: str) -> str:
    """The taxonomy key *raw* names, or ``""`` when nothing in it is recognised.

    Accepts the free text a caller actually types — "asset management / index",
    "Perp DEX", "ERC-4626 vault" — and resolves it to one key of
    :data:`PROTOCOL_TYPES`. Returning ``""`` is a real answer: it is what lets
    the caller be told the vocabulary instead of silently receiving no
    objectives. (#3407)
    """
    slug = _SLUG_RE.sub("-", (raw or "").strip().lower()).strip("-")
    if not slug:
        return ""
    if slug in _OBJECTIVE_MAP:
        return slug
    if slug in _PROTOCOL_ALIASES:
        return _PROTOCOL_ALIASES[slug]
    # Longest containment wins, so a compound phrase resolves to its most
    # specific component rather than to whichever word appears first.
    tokens = slug.split("-")
    best = ""
    for candidate, key in (
        *((k, k) for k in _OBJECTIVE_MAP), *_PROTOCOL_ALIASES.items(),
    ):
        parts = candidate.split("-")
        n = len(parts)
        if any(tokens[i:i + n] == parts for i in range(len(tokens) - n + 1)) and (
            len(candidate) > len(best)
        ):
            best, resolved = candidate, key
    return resolved if best else ""

# Source dirs to fall back on when scope declares no explicit ``inScope`` list.
_SOURCE_DIRS: tuple[str, ...] = ("src", "contracts", "solidity", "protocol")

# Source-file extensions to glob in the fallback, keyed by target framework —
# mirrors ``effort_estimation._EXT_BY_FRAMEWORK`` so a non-Solidity target
# (Rust/Vyper/Cairo/Move/Sway/…) isn't scanned blind for ``*.sol`` only, which
# left every non-``soroban`` Rust ecosystem resolving zero files (#1749).
# Solidity is the default.
_EXT_BY_FRAMEWORK: dict[str, tuple[str, ...]] = {
    "soroban": ("*.rs",),
    "solana": ("*.rs",),
    "anchor": ("*.rs",),
    "stylus": ("*.rs",),
    "ink": ("*.rs",),
    "cosmwasm": ("*.rs",),
    "near": ("*.rs",),
    "vyper": ("*.vy",),
    "cairo": ("*.cairo",),
    "starknet": ("*.cairo",),
    "move": ("*.move",),
    "aptos": ("*.move",),
    "sui": ("*.move",),
    "sway": ("*.sw",),
    "fuel": ("*.sw",),
    "ton": ("*.fc", "*.func", "*.tact"),
    "cardano": ("*.ak",),
    "aiken": ("*.ak",),
}
_DEFAULT_SOURCE_EXTS: tuple[str, ...] = ("*.sol",)

# Cap per-file reads so a hostile/oversized ``inScope`` entry (a giant blob, or a
# symlink to something like /dev/zero) can't trigger an unbounded read — contents
# are only regex-counted, so a bounded prefix is enough to classify (#1749).
_MAX_READ_BYTES = 5_000_000


def _log(msg: str) -> None:
    log(PHASE, msg)


def _dict(value: object) -> dict:
    """Return ``value`` if it's a dict, else ``{}``.

    Upstream scope.json is untrusted: a key can be present-but-``null`` or hold a
    scalar, so ``d.get(k, {})`` is not enough — it returns the ``None``/scalar and
    the next ``.get`` throws. Guarding here keeps detection degrading gracefully
    instead of aborting the whole tool (#1749).
    """
    return value if isinstance(value, dict) else {}


def _is_blank(value: object) -> bool:
    """True when ``value`` carries no content, recursing into containers.

    Used to tell a *real* scope.json entry from the all-empty placeholder the
    shipped template ships (``audit-core init`` copies it verbatim), so a
    placeholder can't be counted as data (#2872). ``None`` and whitespace-only
    strings are blank; a container is blank when every element is; any other
    scalar (number, bool) counts as content.
    """
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, dict):
        return all(_is_blank(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return all(_is_blank(v) for v in value)
    return False


def _engagement_duration_days(scope: dict) -> int:
    """Inclusive calendar days in the scope's engagement window; 0 if unknown.

    Mirrors ``effort_estimation._window_days`` — inclusive, and degrading to 0
    on a missing / non-string / unparseable / inverted window — so the duration
    recorded in target-profile.json cannot contradict the window the effort
    estimate reports off the same scope.json. Nothing produced this field before,
    so it stayed 0 on every real engagement (#3095).
    """
    eng = _dict(scope.get("engagement"))
    start, end = eng.get("startDate"), eng.get("endDate")
    # Untrusted dates may be null or numeric — degrade to "no window" rather
    # than letting ``start[:10]`` raise TypeError.
    if not isinstance(start, str) or not isinstance(end, str):
        return 0
    try:
        d0 = date.fromisoformat(start[:10])
        d1 = date.fromisoformat(end[:10])
    except ValueError:
        return 0
    return (d1 - d0).days + 1 if d1 >= d0 else 0


def _forked_from_known(fork_delta: object) -> str:
    """Best fork-base label from a p1 ``fork-delta.json``, ``""`` when unknown.

    ``forkedFromKnown`` had no producer anywhere in the tree, so
    ``effort_estimation``'s 0.6x "forked-from-audited" reducing factor was
    unreachable: auditing a Compound/Aave fork that ``fork_delta`` had already
    identified was still estimated as if it were novel code (#3095).

    The artefact is untrusted — absent, degraded, or a scalar — so every shape is
    guarded and anything unreadable yields ``""``, i.e. the same as "no fork
    established". A guessed base would buy a 40% effort cut on no evidence.
    The highest-confidence fork wins, ties broken on the label so the answer does
    not depend on ``forks[]`` file order (the ordering trap of #3089).
    """
    forks = _dict(fork_delta).get("forks")
    if not isinstance(forks, list):
        return ""
    labels: list[tuple[float, str]] = []
    for entry in forks:
        if not isinstance(entry, dict):
            continue
        base = entry.get("forkBase")
        if not isinstance(base, str) or not base.strip():
            continue
        label = base.strip()
        version = entry.get("version")
        if isinstance(version, str) and version.strip():
            label = f"{label}@{version.strip()}"
        confidence = entry.get("confidence")
        score = float(confidence) if isinstance(confidence, (int, float)) else 0.0
        labels.append((score, label))
    if not labels:
        return ""
    return min(labels, key=lambda t: (-t[0], t[1]))[1]


def _source_exts(scope: dict) -> tuple[str, ...]:
    """Glob extensions for the scope's target framework (Solidity by default)."""
    framework = str(_dict(scope.get("target")).get("framework", "")).lower()
    return _EXT_BY_FRAMEWORK.get(framework, _DEFAULT_SOURCE_EXTS)


def _read_capped(path: Path) -> str | None:
    """Read up to ``_MAX_READ_BYTES`` chars of ``path``; ``None`` on OSError."""
    try:
        with path.open("r", errors="replace") as fh:
            return fh.read(_MAX_READ_BYTES)
    except OSError:
        return None


def _resolve_source_files(repo: Path, scope: dict) -> list[Path]:
    """Resolve the source files to scan, respecting ``inScope``.

    With an explicit ``inScope`` list only those entries are scanned — so an
    out-of-scope math lib/mock can't skew detection (#1749); otherwise the common
    source dirs are globbed for the framework's extensions. Untrusted entries are
    filtered: non-string items are dropped, and entries that resolve *outside* the
    repo — an absolute path (``repo / "/etc/passwd" == "/etc/passwd"``) or a ``..``
    traversal — are skipped rather than read (#1749). A directory entry is expanded
    to the source files under it instead of being silently dropped by the later
    ``is_file()`` gate.
    """
    exts = _source_exts(scope)
    in_scope = scope.get("inScope")
    if isinstance(in_scope, list) and in_scope:
        repo_root = repo.resolve()
        files: list[Path] = []
        for entry in in_scope:
            if not isinstance(entry, str):
                continue
            candidate = repo / entry
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(repo_root):
                continue  # absolute path or ../ traversal escapes the repo
            if resolved.is_dir():
                for ext in exts:
                    files.extend(sorted(resolved.rglob(ext)))
            else:
                files.append(candidate)
        return files

    files = []
    for d in _SOURCE_DIRS:
        src = repo / d
        if not src.is_dir():
            continue
        for ext in exts:
            files.extend(sorted(src.rglob(ext)))
    return files


def detect_protocol_type(repo: Path, scope: dict) -> str:
    """Detect protocol type from Solidity/Rust source code patterns."""
    scope = _dict(scope)
    files = _resolve_source_files(repo, scope)

    # Count matches per protocol type
    hits: dict[str, int] = {}
    for p in files:
        if not p.is_file():
            continue
        text = _read_capped(p)
        if text is None:
            continue
        per_file: dict[str, int] = {}
        for ptype, pat in _PROTOCOL_PATTERNS:
            matches = pat.findall(text)
            if matches:
                per_file[ptype] = len(matches)
        # Merkle-proof mentions only add weight to a file that independently
        # looks like a proof system; on their own they are not a zk signal, so a
        # MerkleProof airdrop no longer outvotes the real classification (#2877).
        if "zk" in per_file:
            per_file["zk"] += len(_ZK_MERKLE_PATTERN.findall(text))
        for ptype, count in per_file.items():
            hits[ptype] = hits.get(ptype, 0) + count

    if not hits:
        return ""

    # Most matches wins; a tie goes to the earlier entry in
    # ``_PROTOCOL_PATTERNS`` — the intended specificity ranking, which is what
    # "placed before amm so a router that also emits a bare swap( wins the tie"
    # above promises. ``max(hits, key=hits.get)`` did not honour that: ``max``
    # keeps the *first* key it saw, so the winner of a tie was decided by
    # ``hits`` insertion order, i.e. by the order files happened to be iterated.
    # The same repo then classified as "amm" or "aggregator-router" purely from
    # how ``inScope`` was listed, and a different protocolType means different
    # priorityObjectives (#3089).
    return min(hits, key=lambda t: (-hits[t], _PROTOCOL_ORDER[t]))


def map_priority_objectives(protocol_type: str) -> list[int]:
    """Map protocol type to priority attacker objectives.

    Free text is normalised first (:func:`normalise_protocol_type`), so "perp",
    "money market" and "asset management / index" resolve instead of silently
    yielding ``[]``. An unresolvable type still returns ``[]`` — the caller is
    the one that can say *why* it is empty, and `run_target_profile` does.
    (#3407)
    """
    return list(_OBJECTIVE_MAP.get(normalise_protocol_type(protocol_type), []))


def detect_selection_criteria(
    repo: Path, scope: dict, *, fork_delta: dict | None = None,
) -> SelectionCriteria:
    """Pre-fill selection criteria from scope.json data.

    ``fork_delta`` is the parsed p1 ``fork-delta.json`` when one already exists
    for this target (fork_delta is a cross-cutting tool, so it may have run
    before or after p0); ``None`` — profiling ahead of p1 — simply leaves
    ``forkedFromKnown`` empty.
    """
    scope = _dict(scope)
    criteria = SelectionCriteria()

    # Check if previous audits are available. ``previousAudits`` is untrusted:
    # guard non-list shapes (null / scalar) so ``len(None)`` can't crash and a
    # bare scalar isn't mistaken for a non-empty list (#1749). Length alone was
    # not enough either — the shipped scope.json template carries one all-blank
    # placeholder audit, so a freshly-``init``ed engagement with zero audits read
    # as ``previousAuditsAvailable=True`` and earned the 0.8x prior-audits
    # reducing factor in the effort estimate. Only entries that actually carry
    # content count (#2872).
    prev_audits = scope.get("previousAudits", [])
    criteria.previousAuditsAvailable = isinstance(prev_audits, list) and any(
        not _is_blank(entry) for entry in prev_audits
    )

    # Engagement duration and fork lineage: both are derivable here but had no
    # producer anywhere in the tree, so they reached effort_estimation at their
    # zero defaults and its ``forkedFromKnown`` → 0.6x "forked-from-audited"
    # branch was unreachable dead code (#3095).
    criteria.durationDays = _engagement_duration_days(scope)
    criteria.forkedFromKnown = _forked_from_known(fork_delta)

    # Detect ZK/math-heavy over the *same* files protocol detection scans —
    # respecting ``inScope`` so an out-of-scope math lib/mock can't force a false
    # ``zkOrMathHeavy`` (which doubles the effort estimate downstream, #1749).
    files = _resolve_source_files(repo, scope)
    zk_pat = re.compile(
        r"Verifier|snark|plonk|groth16|circom|zk[_-]?proof"
        # WAD/RAY are short all-caps fixed-point unit names; anchor them on word
        # boundaries so the ``ray`` inside the ubiquitous word ``array`` (and
        # ``wad`` inside e.g. ``downward``) can't force a false ``zkOrMathHeavy``
        # — which doubles the effort estimate downstream.
        r"|FixedPoint|\bWAD\b|\bRAY\b|mulDiv|PRBMath|SignedMath|FullMath",
        re.IGNORECASE,
    )
    for f in files:
        if not f.is_file():
            continue
        text = _read_capped(f)
        if text is None:
            continue
        if zk_pat.search(text):
            criteria.zkOrMathHeavy = True
            break

    return criteria


# ── orchestrator ────────────────────────────────────────────────────────────


def run_target_profile(
    repo: Path,
    scope: dict,
    *,
    protocol_type: str = "",
    fork_delta: dict | None = None,
    output_dir: Path | None = None,
) -> TargetProfile:
    """Build a target-profile.json from repo analysis and scope.json.

    Parameters
    ----------
    repo:
        Path to the target repository.
    scope:
        Parsed scope.json dict (from Phase 0.1).
    protocol_type:
        Override auto-detected protocol type (e.g. "vault", "lending").
    fork_delta:
        Parsed p1 ``fork-delta.json`` when one already exists for this target,
        used to fill ``selection.forkedFromKnown``; ``None`` leaves it empty.
    output_dir:
        Accepted for signature parity with the sibling p0 ``run_*`` entrypoints
        (the caller persists ``target-profile.json`` into it); this function
        builds the profile in memory and writes nothing. The docstring used to
        advertise it as a "phase working directory for raw output", which no
        line of the body ever honoured (#3097).
    """
    _log("starting target profile generation")
    profile = TargetProfile()
    # The typed-model session (#3712): off without TYPESAFE_API_KEY, and every
    # consumer below runs only through `js.enabled`.
    from audit_core.phases.p0_scoping import jev_p0

    js = jev_p0.session(output_dir)
    jev_limits: list[str] = []

    # 1. Detect or use provided protocol type
    if protocol_type:
        resolved = normalise_protocol_type(protocol_type)
        profile.protocolType = resolved or protocol_type
        if resolved and resolved != protocol_type.strip().lower():
            _log(f"protocol type (override): {protocol_type!r} read as {resolved}")
        else:
            _log(f"protocol type (override): {profile.protocolType}")
    else:
        detected = detect_protocol_type(repo, scope)
        profile.protocolType = detected
        # 0.7: a Choice over the taxonomy, overriding the regex only above
        # the bench threshold; an override set by the caller is never asked
        # about, so it is never clobbered. (#3751)
        if js.enabled:
            jev_limits.extend(_jev_protocol_type(js, repo, _dict(scope), profile))
            detected = profile.protocolType
        if detected:
            _log(f"protocol type (detected): {detected}")
        else:
            _log("protocol type: could not auto-detect")

    # 2. Map to priority attacker objectives
    if profile.protocolType:
        profile.priorityObjectives = [
            str(obj) for obj in map_priority_objectives(profile.protocolType)
        ]
        _log(f"priority objectives: {profile.priorityObjectives}")

    # 2b. An empty objective list says *why* it is empty.
    #
    # `priorityObjectives` is what steers attacker-objective routing downstream,
    # and `[]` is indistinguishable, to every consumer, from "this target has no
    # priority objectives" — which is never true. The operator had no reason to
    # look: the tool returned 200-shaped output. Mirrors how `get_spec` reports
    # an unknown phase-input key, naming the vocabulary rather than defaulting.
    # (#3407)
    if not profile.priorityObjectives:
        vocabulary = ", ".join(PROTOCOL_TYPES)
        if profile.protocolType:
            profile.coverageLimitation = (
                f"protocolType {profile.protocolType!r} is not in the taxonomy, "
                f"so no priority attacker objectives were mapped. Re-run with "
                f"one of: {vocabulary}"
            )
        else:
            profile.coverageLimitation = (
                "protocol type could not be detected from source, so no "
                "priority attacker objectives were mapped. This is a gap in "
                "the analysis, not a property of the target. Re-run with an "
                f"explicit protocol_type from: {vocabulary}"
            )
        _log(profile.coverageLimitation)

    # 3. Pre-fill selection criteria
    profile.selection = detect_selection_criteria(
        repo, scope, fork_delta=fork_delta,
    )
    # 0.8: one Noul per in-scope contract, aggregated to the flag. (#3756)
    if js.enabled:
        jev_limits.extend(_jev_math_heavy(js, repo, _dict(scope), profile.selection))
    if jev_limits:
        profile.coverageLimitation = " ".join(
            filter(None, [profile.coverageLimitation, *jev_limits]))
    _log(
        f"selection: zkOrMathHeavy={profile.selection.zkOrMathHeavy}, "
        f"previousAudits={profile.selection.previousAuditsAvailable}, "
        f"durationDays={profile.selection.durationDays}, "
        f"forkedFromKnown={profile.selection.forkedFromKnown or '-'}"
    )

    # profile.competitiveEdge and profile.notes are intentionally left at their
    # empty defaults here: they capture reviewer judgement (team edge, scoping
    # caveats) that is filled in manually / by the driving agent, not auto-derived
    # from source. They stay in the artifact schema for that later pass (#1749).
    # ``selection.prizePool`` and ``selection.scannerAlignment`` are manual-fill
    # for the same reason: neither has a p0-derivable source — the prize pool
    # lives on the competition page, scanner alignment is a reviewer call — and
    # inventing either would be a guess, so they stay at 0/"" (#3095).

    js.flush()
    _log("done")
    return profile


# ── typed-model (Jev) consumers, rows 0.7 and 0.8 (#3712) ──────────────────

_PROFILE = "p0_scoping/target-profile.json"


def _in_scope_rels(repo: Path, scope: dict) -> list[str]:
    out: list[str] = []
    for p in _resolve_source_files(repo, scope):
        if not p.is_file():
            continue
        try:
            out.append(str(p.resolve().relative_to(repo.resolve())))
        except (ValueError, OSError):
            continue
    return sorted(dict.fromkeys(out))


def apply_protocol_type_answer(heuristic: str, answer) -> tuple[str, dict, str]:
    """``(protocolType, jev stamp, limitation)`` from the 0.7 Choice. Pure.

    The regex counted hits per type and broke a tie by list order (#3089),
    and a basket protocol read as a vault (#3410). The Choice's top label is
    taken only when its confidence clears ``PROTOCOL_TYPE_CONFIDENCE``;
    otherwise the regex answer stands and the limitation says so. ``other``
    (no listed kind fits) is not a label the taxonomy can map, so it too
    leaves the regex answer in place. The per-label distribution stays on the
    decision record, where p1 row 1.2 reads it.
    """
    from audit_core.phases.p0_scoping import jev_p0

    label = answer.label(jev_p0.PROTOCOL_TYPE_CONFIDENCE)
    applied = label not in ("unknown", "other")
    stamp = jev_p0.stamp(answer, heuristic, value=label, applied=applied)
    if applied:
        return label, stamp, ""
    conf = answer.confidence if answer.confidence is not None else answer.probability
    return heuristic, stamp, (
        f"The typed protocol-type answer was {label} (confidence "
        f"{(conf or 0.0):.2f}), so the regex answer "
        f"{heuristic or 'none'} stands.")


def _jev_protocol_type(js, repo: Path, scope: dict, profile: TargetProfile) -> list[str]:
    """0.7 shell: one Choice for the whole target over its in-scope skeletons."""
    from audit_core.jev_questions import protocol_type_request

    state, qs = protocol_type_request(repo, _in_scope_rels(repo, scope))
    if not state.get("files"):
        return []
    res = js.ask(state, qs, consumer=f"{_PROFILE}#protocolType")
    ans = res.get("protocolType")
    if ans is None:
        profile.jev["protocolType"] = {"heuristicValue": profile.protocolType,
                                       "skippedReason": res.skippedReason}
        return []
    value, stamp, limit = apply_protocol_type_answer(profile.protocolType, ans)
    profile.jev["protocolType"] = stamp
    if value != profile.protocolType:
        _log(f"protocol type (Jev): {value} (regex: {profile.protocolType or 'none'})")
    profile.protocolType = value
    return [limit] if limit else []


def apply_math_heavy_answers(heuristic: bool, answers: dict[str, object]
                             ) -> tuple[bool, dict, str]:
    """``(zkOrMathHeavy, jev stamp, limitation)`` from the 0.8 Nouls. Pure.

    The flag is "any contract implements non-trivial cryptography or
    fixed-point math". It is set when any contract clears ``MATH_HEAVY_TAU``
    and cleared only when every contract is at or below ``MATH_HEAVY_LOW``;
    anything else leaves the regex value (which doubles the effort estimate,
    #1749) in place and records the row as a limitation. The per-contract
    answers are kept, because row 0.9 reads them.
    """
    from audit_core.phases.p0_scoping import jev_p0

    contracts: dict[str, dict] = {}
    verdicts = []
    for rel in sorted(answers):
        ans = answers[rel]
        v = jev_p0.band(ans.probability, jev_p0.MATH_HEAVY_TAU, jev_p0.MATH_HEAVY_LOW)
        verdicts.append(v)
        contracts[rel] = jev_p0.stamp(ans, value=v)
    if "yes" in verdicts:
        value, limit = True, ""
    elif verdicts and all(v == "no" for v in verdicts):
        value, limit = False, ""
    else:
        value = heuristic
        limit = ("The typed math-heavy answer was not confident for every in-scope "
                 f"contract, so the regex value zkOrMathHeavy={str(heuristic).lower()} "
                 "stands.")
    stamp = {"heuristicValue": heuristic, "value": value, "contracts": contracts}
    return value, stamp, limit


def _jev_math_heavy(js, repo: Path, scope: dict, sel: SelectionCriteria) -> list[str]:
    """0.8 shell: one Noul per in-scope contract, its skeleton + flagged bodies."""
    from audit_core.phases.p0_scoping import jev_p0

    items, rels = [], []
    for rel in _in_scope_rels(repo, scope):
        text = jev_p0.read_text(repo, rel)
        st = jev_p0.file_skeleton(repo, rel, text)
        if "skippedReason" in st or text is None:
            continue
        st["flaggedFunctions"] = jev_p0.flagged_bodies(text)
        items.append((st, {"mathHeavy": jev_p0.MATH_HEAVY}))
        rels.append(rel)
    if not items:
        return []
    results = js.ask_many(items, consumers=[
        f"{_PROFILE}#selection.zkOrMathHeavy" for _ in rels])
    answers = {rel: res.get("mathHeavy") for rel, res in zip(rels, results, strict=True)
               if res.get("mathHeavy") is not None}
    if not answers:
        sel.jev["zkOrMathHeavy"] = {"heuristicValue": sel.zkOrMathHeavy,
                                    "skippedReason": results[0].skippedReason}
        return []
    value, stamp, limit = apply_math_heavy_answers(sel.zkOrMathHeavy, answers)
    sel.jev["zkOrMathHeavy"] = stamp
    sel.zkOrMathHeavy = value
    return [limit] if limit else []
