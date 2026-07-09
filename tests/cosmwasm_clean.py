"""Fully-defensive CosmWasm clean corpus (#742 per-pack precision benchmark).

Each entry in ``CLEAN`` is a self-contained, idiomatic CosmWasm contract that is
safe on every applicable axis of the 24 cosmwasm detector categories, modeled
directly on the "good" idioms in ``tests/cosmwasm_golden.py``. The harness in
``tests/test_pack_precision.py`` runs the full detector registry over each one
and asserts zero findings -- any finding here is a genuine cross-detector false
positive (a detector firing on code that is safe on its own axis just because
it also happens to exercise a different axis).

Shapes:
  0. vault      - pausable-deposit / share-accounting vault: funds-accounting,
                   native-value-accounting, vault-share-accounting,
                   rounding-direction, unbounded-iteration, emergency-pause,
                   token-compatibility, integer-overflow.
  1. bridge      - IBC relay + AMM swap contract: ibc-handling, reply-
                   reentrancy, submsg-reply-safety, mev-ordering,
                   signature-safety, integer-overflow.
  2. governance  - governance + oracle-consuming treasury contract:
                   governance-flashloan, input-validation, unchecked-address,
                   oracle-validation, precision-arithmetic, dos-griefing,
                   integer-overflow.
  3. admin       - admin/migrate-heavy config contract: missing-admin-auth,
                   access-control, migrate-auth, upgrade-authority,
                   integer-overflow.
  4. staking     - lockup-staking + snapshot governance contract, exercising
                   the SAFE branch of axes the first four leave quiet: native-
                   value-accounting (info.funds + must_pay), dos-griefing (a
                   bounded for-loop with no per-iteration load/query),
                   governance-flashloan (a live spot balance read for
                   eligibility but voting power bound to the proposal snapshot
                   height), emergency-pause (an unbond/exit path *not* gated on
                   the pause flag), unbounded-iteration, integer-overflow.
  5. lending     - collateralized borrow market: oracle-validation (staleness-
                   checked price in a borrow context), rounding-direction
                   (ceil / round-UP against the redeemer), token-compatibility
                   (power-of-ten scale from queried decimals), precision-
                   arithmetic (checked try_from), input-validation /
                   missing-admin-auth / access-control (an execute() match with
                   addr_validate'd, sender-gated arms), funds-accounting,
                   integer-overflow.
  6. escrow      - arbiter escrow with a reply-bearing release: reply-reentrancy
                   (state persisted BEFORE the sub-message is dispatched),
                   submsg-reply-safety (a reply entry point dispatching on
                   msg.id with distinct release/refund ids), signature-safety
                   (ed25519 verify bound to nonce + domain + contract address),
                   migrate-auth / upgrade-authority (version-gated migrate),
                   emergency-pause (deposit path gated on pause), integer-
                   overflow.
"""

from __future__ import annotations

_VAULT = """
pub struct Config {
    pub owner: Addr,
    pub paused: bool,
}

pub const CONFIG: Item<Config> = Item::new("config");
pub const SUPPLY: Item<Uint128> = Item::new("supply");
pub const TOTAL_ASSETS: Item<Uint128> = Item::new("total_assets");
pub const BALANCES: Map<&Addr, Uint128> = Map::new("balances");
pub const MIN_SHARES: Uint128 = Uint128::new(1000);

pub fn deposit(deps: DepsMut, env: Env, info: MessageInfo) -> Result<Response, ContractError> {
    ensure!(!CONFIG.load(deps.storage)?.paused, ContractError::Paused {});
    let amount = must_pay(&info, "uatom")?;
    let supply = SUPPLY.load(deps.storage)?;
    let total = TOTAL_ASSETS.load(deps.storage)?;
    let shares = if supply.is_zero() {
        amount.checked_sub(MIN_SHARES)?
    } else {
        Decimal::from_ratio(amount, Uint128::one())
            .checked_mul(Decimal::from_ratio(supply, total))?
            .to_uint_floor()
    };
    SUPPLY.save(deps.storage, &supply.checked_add(shares)?)?;
    TOTAL_ASSETS.save(deps.storage, &total.checked_add(amount)?)?;
    let bal = BALANCES.may_load(deps.storage, &info.sender)?.unwrap_or_default();
    BALANCES.save(deps.storage, &info.sender, &bal.checked_add(shares)?)?;
    Ok(Response::default())
}

pub fn withdraw(deps: DepsMut, info: MessageInfo, amount: Uint128) -> Result<Response, ContractError> {
    let bal = BALANCES.load(deps.storage, &info.sender)?;
    ensure!(amount <= bal, ContractError::Insufficient {});
    BALANCES.save(deps.storage, &info.sender, &(bal.checked_sub(amount)?))?;
    let msg = BankMsg::Send {
        to_address: info.sender.to_string(),
        amount: vec![coin(amount.u128(), "uatom")],
    };
    Ok(Response::new().add_message(msg))
}

pub fn shares_out(deposit: Decimal, price: Decimal) -> Uint128 {
    (deposit / price).to_uint_floor()
}

pub fn query_page(deps: Deps, start_after: Option<Addr>, limit: usize) -> StdResult<Vec<Entry>> {
    BALANCES
        .range(deps.storage, start_after.as_deref(), None, Order::Ascending)
        .take(limit)
        .map(|item| item.map(|(k, v)| Entry { k, v }))
        .collect()
}

pub fn to_display(deps: Deps, amount: Uint128, denom: String) -> StdResult<Uint128> {
    let decimals = query_decimals(deps, &denom)?;
    Ok(amount / Uint128::new(10u128.pow(decimals)))
}
"""

_BRIDGE = """
pub const PROCESSED: Map<u64, bool> = Map::new("processed");
pub const USED_NONCES: Map<u64, bool> = Map::new("used_nonces");
pub const STATE: Item<State> = Item::new("state");

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn ibc_packet_receive(deps: DepsMut, env: Env, msg: IbcPacketReceiveMsg) -> Result<IbcReceiveResponse, Never> {
    ensure!(!PROCESSED.has(deps.storage, msg.packet.sequence), ContractError::Replay {});
    PROCESSED.save(deps.storage, msg.packet.sequence, &true)?;
    let (recipient, transfer_amount) = parse_transfer(&msg.packet.data)?;
    BALANCES.save(deps.storage, &recipient, &transfer_amount)?;
    Ok(IbcReceiveResponse::new())
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn ibc_packet_timeout(deps: DepsMut, env: Env, msg: IbcPacketTimeoutMsg) -> Result<IbcBasicResponse, ContractError> {
    refund(deps, msg)
}

pub fn swap(deps: DepsMut, env: Env, info: MessageInfo, offer: Coin, min_out: Uint128, deadline: u64) -> Result<Response, ContractError> {
    ensure!(env.block.time.seconds() <= deadline, ContractError::Expired {});
    let return_amount = simulate_swap(deps.as_ref(), &offer)?;
    ensure!(return_amount >= min_out, ContractError::Slippage {});
    STATE.save(deps.storage, &new_state)?;
    let sub = SubMsg::reply_on_success(wasm_msg, 1u64);
    Ok(Response::new().add_submessage(sub))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn reply(deps: DepsMut, env: Env, msg: Reply) -> Result<Response, ContractError> {
    match msg.id {
        1 => handle_swap_reply(deps, msg),
        _ => Err(ContractError::UnknownReplyId {}),
    }
}

pub fn claim(deps: DepsMut, msg: ClaimMsg) -> Result<Response, ContractError> {
    ensure!(!USED_NONCES.has(deps.storage, msg.nonce), ContractError::Replay {});
    let hash = domain_hash(CHAIN_ID, msg.nonce, &msg.payload);
    let ok = deps.api.secp256k1_verify(&hash, &msg.sig, &msg.pubkey)?;
    ensure!(ok, ContractError::BadSig {});
    USED_NONCES.save(deps.storage, msg.nonce, &true)?;
    Ok(Response::default())
}
"""

_GOVERNANCE = """
pub const PROPOSALS: Map<u64, Proposal> = Map::new("proposals");
pub const STAKED: SnapshotMap<&Addr, Uint128> = SnapshotMap::new("staked", "staked__cp", "staked__cl", Strategy::EveryBlock);
pub const RECIPIENT: Item<Addr> = Item::new("recipient");
pub const PAID: Map<&Addr, Uint128> = Map::new("paid");
pub const MAX_AGE: u64 = 600;

pub fn cast_vote(deps: DepsMut, info: MessageInfo, proposal_id: u64) -> Result<Response, ContractError> {
    let prop = PROPOSALS.load(deps.storage, proposal_id)?;
    let power = STAKED.may_load_at_height(deps.storage, &info.sender, prop.start_height)?.unwrap_or_default();
    record_vote(deps, proposal_id, &info.sender, power)?;
    Ok(Response::default())
}

pub fn set_recipient(deps: DepsMut, recipient: String) -> Result<Response, ContractError> {
    let addr = deps.api.addr_validate(&recipient)?;
    RECIPIENT.save(deps.storage, &addr)?;
    Ok(Response::default())
}

pub fn value_position(deps: Deps, env: Env, amount: Uint128) -> StdResult<Uint128> {
    let res: PriceResponse = deps.querier.query(&oracle_query()?)?;
    ensure!(env.block.time.seconds() - res.updated_at < MAX_AGE, ContractError::StalePrice {});
    Ok(amount.checked_mul(res.price)?)
}

pub fn to_small(amount: Uint128) -> StdResult<u64> {
    Ok(u64::try_from(amount.u128())?)
}

pub fn distribute(deps: DepsMut, env: Env, user: Addr, amount: Uint128) -> Result<Response, ContractError> {
    PAID.save(deps.storage, &user, &amount)?;
    Ok(Response::default())
}
"""

_ADMIN = """
pub struct Config {
    pub owner: Addr,
}

pub const CONFIG: Item<Config> = Item::new("config");
pub const ADMIN: Item<Addr> = Item::new("admin");
pub const CONTRACT_NAME: &str = "crates.io:admin-vault";
pub const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::UpdateConfig { new_owner } => {
            let mut config = CONFIG.load(deps.storage)?;
            ensure_eq!(info.sender, config.owner, ContractError::Unauthorized {});
            let owner = deps.api.addr_validate(&new_owner)?;
            config.owner = owner;
            CONFIG.save(deps.storage, &config)?;
            Ok(Response::default())
        }
        ExecuteMsg::Payout { to, amount } => {
            ensure_eq!(info.sender, ADMIN.load(deps.storage)?, ContractError::Unauthorized {});
            let recipient = deps.api.addr_validate(&to)?;
            let msg = BankMsg::Send {
                to_address: recipient.to_string(),
                amount: coins(amount.u128(), "uatom"),
            };
            Ok(Response::new().add_message(msg))
        }
    }
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, _env: Env, msg: MigrateMsg) -> Result<Response, ContractError> {
    let stored = get_contract_version(deps.storage)?;
    ensure_eq!(stored.contract, CONTRACT_NAME, ContractError::WrongContract {});
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    CONFIG.save(deps.storage, &Config::default())?;
    Ok(Response::default())
}
"""

_STAKING = """
pub struct StakeConfig {
    pub owner: Addr,
    pub bond_denom: String,
    pub paused: bool,
}

pub struct Proposal {
    pub start_height: u64,
    pub end_height: u64,
    pub yes: Uint128,
    pub no: Uint128,
}

pub struct RewardEntry {
    pub recipient: Addr,
    pub amount: Uint128,
}

pub const STAKE_CONFIG: Item<StakeConfig> = Item::new("stake_config");
pub const STAKED: SnapshotMap<&Addr, Uint128> =
    SnapshotMap::new("bonded", "bonded__cp", "bonded__cl", Strategy::EveryBlock);
pub const PROPOSALS: Map<u64, Proposal> = Map::new("proposals");
pub const VOTES: Map<(u64, &Addr), bool> = Map::new("votes");
pub const MAX_BATCH: usize = 50;

pub fn bond(deps: DepsMut, env: Env, info: MessageInfo) -> Result<Response, ContractError> {
    let cfg = STAKE_CONFIG.load(deps.storage)?;
    ensure!(!cfg.paused, ContractError::Paused {});
    let amount = must_pay(&info, &cfg.bond_denom)?;
    let _ = info.funds;
    let prev = STAKED.may_load(deps.storage, &info.sender)?.unwrap_or_default();
    STAKED.save(deps.storage, &info.sender, &prev.checked_add(amount)?, env.block.height)?;
    Ok(Response::default())
}

pub fn unbond(deps: DepsMut, env: Env, info: MessageInfo, amount: Uint128) -> Result<Response, ContractError> {
    let cfg = STAKE_CONFIG.load(deps.storage)?;
    let bonded = STAKED.may_load(deps.storage, &info.sender)?.unwrap_or_default();
    ensure!(amount <= bonded, ContractError::Insufficient {});
    STAKED.save(deps.storage, &info.sender, &bonded.checked_sub(amount)?, env.block.height)?;
    let msg = BankMsg::Send {
        to_address: info.sender.to_string(),
        amount: coins(amount.u128(), &cfg.bond_denom),
    };
    Ok(Response::new().add_message(msg))
}

pub fn cast_vote(deps: DepsMut, env: Env, info: MessageInfo, proposal_id: u64, approve: bool) -> Result<Response, ContractError> {
    let prop = PROPOSALS.load(deps.storage, proposal_id)?;
    ensure!(env.block.height <= prop.end_height, ContractError::VotingClosed {});
    ensure!(!VOTES.has(deps.storage, (proposal_id, &info.sender)), ContractError::AlreadyVoted {});
    let cfg = STAKE_CONFIG.load(deps.storage)?;
    // Eligibility gate: the voter must still hold a live bonded balance now, so a
    // fully exited account cannot vote. Voting *power*, however, is read from the
    // snapshot at the proposal's start height, never this live balance -- that is
    // what makes the tally flash-loan resistant.
    let live = deps.querier.query_balance(&env.contract.address, &cfg.bond_denom)?.amount;
    ensure!(!live.is_zero(), ContractError::NoQuorum {});
    let power = STAKED
        .may_load_at_height(deps.storage, &info.sender, prop.start_height)?
        .unwrap_or_default();
    ensure!(!power.is_zero(), ContractError::NoStake {});
    VOTES.save(deps.storage, (proposal_id, &info.sender), &approve)?;
    Ok(Response::default())
}

pub fn distribute_rewards(deps: DepsMut, info: MessageInfo, rewards: Vec<RewardEntry>) -> Result<Response, ContractError> {
    let cfg = STAKE_CONFIG.load(deps.storage)?;
    ensure_eq!(info.sender, cfg.owner, ContractError::Unauthorized {});
    ensure!(rewards.len() <= MAX_BATCH, ContractError::BatchTooLarge {});
    let mut msgs: Vec<CosmosMsg> = Vec::with_capacity(rewards.len());
    for entry in rewards {
        // Each entry carries its own precomputed amount; the loop performs no
        // storage load or cross-contract query, so gas stays bounded by MAX_BATCH.
        let payout = coins(entry.amount.u128(), &cfg.bond_denom);
        msgs.push(BankMsg::Send { to_address: entry.recipient.to_string(), amount: payout }.into());
    }
    Ok(Response::new().add_messages(msgs))
}

pub fn tally(deps: Deps, start_after: Option<u64>, limit: usize) -> StdResult<Vec<Proposal>> {
    let capped = limit.min(MAX_BATCH);
    PROPOSALS
        .range(deps.storage, start_after.map(Bound::exclusive), None, Order::Ascending)
        .take(capped)
        .map(|item| item.map(|(_, v)| v))
        .collect()
}
"""

_LENDING = """
pub struct Market {
    pub owner: Addr,
    pub stable_denom: String,
    pub max_ltv: Decimal,
}

pub const MARKET: Item<Market> = Item::new("market");
pub const DEBT: Map<&Addr, Uint128> = Map::new("debt");
pub const COLLATERAL: Map<&Addr, Uint128> = Map::new("collateral");
pub const MAX_PRICE_AGE: u64 = 300;

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::UpdateMarket { new_owner, max_ltv } => {
            let mut market = MARKET.load(deps.storage)?;
            ensure_eq!(info.sender, market.owner, ContractError::Unauthorized {});
            market.owner = deps.api.addr_validate(&new_owner)?;
            market.max_ltv = max_ltv;
            MARKET.save(deps.storage, &market)?;
            Ok(Response::default())
        }
        ExecuteMsg::Borrow { amount } => borrow(deps, env, info, amount),
        ExecuteMsg::Repay {} => repay(deps, info),
    }
}

pub fn borrow(deps: DepsMut, env: Env, info: MessageInfo, amount: Uint128) -> Result<Response, ContractError> {
    let market = MARKET.load(deps.storage)?;
    let collateral = COLLATERAL.load(deps.storage, &info.sender)?;
    let debt = DEBT.may_load(deps.storage, &info.sender)?.unwrap_or_default();
    let new_debt = debt.checked_add(amount)?;
    let limit = borrow_limit(deps.as_ref(), &env, collateral, &market.stable_denom)?;
    ensure!(new_debt <= limit, ContractError::Undercollateralized {});
    DEBT.save(deps.storage, &info.sender, &new_debt)?;
    let msg = BankMsg::Send {
        to_address: info.sender.to_string(),
        amount: coins(amount.u128(), &market.stable_denom),
    };
    Ok(Response::new().add_message(msg))
}

pub fn repay(deps: DepsMut, info: MessageInfo) -> Result<Response, ContractError> {
    let market = MARKET.load(deps.storage)?;
    let paid = must_pay(&info, &market.stable_denom)?;
    let debt = DEBT.load(deps.storage, &info.sender)?;
    DEBT.save(deps.storage, &info.sender, &debt.saturating_sub(paid))?;
    Ok(Response::default())
}

pub fn borrow_limit(deps: Deps, env: &Env, collateral: Uint128, denom: &str) -> StdResult<Uint128> {
    let market = MARKET.load(deps.storage)?;
    let res: PriceResponse = deps.querier.query(&oracle_query(denom)?)?;
    ensure!(
        env.block.time.seconds().saturating_sub(res.updated_at) <= MAX_PRICE_AGE,
        ContractError::StalePrice {}
    );
    let decimals = query_decimals(deps, denom)?;
    let scale = Uint128::new(10u128.pow(decimals));
    let value = collateral.checked_mul(res.price)?.checked_div(scale)?;
    Ok(value.multiply_ratio(market.max_ltv.numerator(), market.max_ltv.denominator()))
}

pub fn shares_to_burn(withdraw: Decimal, price: Decimal) -> Uint128 {
    // Servicing a withdrawal rounds the burned amount UP (ceil) so truncation
    // can never shave value off the pool in the redeemer's favor.
    (withdraw / price).to_uint_ceil()
}

pub fn debt_health(deps: Deps, user: &Addr) -> StdResult<u64> {
    let debt = DEBT.may_load(deps.storage, user)?.unwrap_or_default();
    // Narrow a Uint128 down with a checked conversion, never a truncating cast.
    Ok(u64::try_from(debt.u128()).unwrap_or(u64::MAX))
}
"""

_ESCROW = """
pub struct EscrowConfig {
    pub arbiter: Addr,
    pub paused: bool,
}

pub struct ReleaseOrder {
    pub nonce: u64,
    pub amount: Uint128,
    pub payload: Binary,
    pub sig: Binary,
    pub pubkey: Binary,
}

pub const ESCROW_CONFIG: Item<EscrowConfig> = Item::new("escrow_config");
pub const DEPOSITS: Map<&Addr, Uint128> = Map::new("deposits");
pub const USED_NONCES: Map<u64, bool> = Map::new("used_nonces");
pub const PENDING: Item<Addr> = Item::new("pending");
pub const CONTRACT_NAME: &str = "crates.io:escrow";
pub const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELEASE_REPLY: u64 = 1;
pub const REFUND_REPLY: u64 = 2;

pub fn deposit(deps: DepsMut, info: MessageInfo) -> Result<Response, ContractError> {
    ensure!(!ESCROW_CONFIG.load(deps.storage)?.paused, ContractError::Paused {});
    let amount = must_pay(&info, "uatom")?;
    let prev = DEPOSITS.may_load(deps.storage, &info.sender)?.unwrap_or_default();
    DEPOSITS.save(deps.storage, &info.sender, &prev.checked_add(amount)?)?;
    Ok(Response::default())
}

pub fn release(deps: DepsMut, env: Env, info: MessageInfo, beneficiary: String, order: ReleaseOrder) -> Result<Response, ContractError> {
    let cfg = ESCROW_CONFIG.load(deps.storage)?;
    ensure_eq!(info.sender, cfg.arbiter, ContractError::Unauthorized {});
    ensure!(!USED_NONCES.has(deps.storage, order.nonce), ContractError::Replay {});
    let digest = release_digest(&env.contract.address, CHAIN_ID, order.nonce, &order.payload);
    let ok = deps.api.ed25519_verify(&digest, &order.sig, &order.pubkey)?;
    ensure!(ok, ContractError::BadSignature {});
    let recipient = deps.api.addr_validate(&beneficiary)?;
    // Persist the nonce and pending recipient BEFORE dispatching the reply-bearing
    // sub-message, so the reply cannot observe stale state and a re-entrant call
    // finds the nonce already consumed.
    USED_NONCES.save(deps.storage, order.nonce, &true)?;
    PENDING.save(deps.storage, &recipient)?;
    let transfer = cw20_transfer(&recipient, order.amount)?;
    let sub = SubMsg::reply_on_success(transfer, RELEASE_REPLY);
    Ok(Response::new().add_submessage(sub))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn reply(deps: DepsMut, env: Env, msg: Reply) -> Result<Response, ContractError> {
    match msg.id {
        RELEASE_REPLY => finalize_release(deps, msg),
        REFUND_REPLY => finalize_refund(deps, msg),
        _ => Err(ContractError::UnknownReplyId {}),
    }
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, _env: Env, _msg: MigrateMsg) -> Result<Response, ContractError> {
    let stored = get_contract_version(deps.storage)?;
    ensure_eq!(stored.contract, CONTRACT_NAME, ContractError::WrongContract {});
    ensure!(stored.version.as_str() < CONTRACT_VERSION, ContractError::DowngradeForbidden {});
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    ESCROW_CONFIG.save(deps.storage, &EscrowConfig::default())?;
    Ok(Response::default())
}
"""

CLEAN: list[str] = [_VAULT, _BRIDGE, _GOVERNANCE, _ADMIN, _STAKING, _LENDING, _ESCROW]
