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

CLEAN: list[str] = [_VAULT, _BRIDGE, _GOVERNANCE, _ADMIN]
