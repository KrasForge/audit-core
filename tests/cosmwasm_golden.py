"""Golden good/bad CosmWasm fixtures, one pair per CosmWasm detector.

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
contract (which the detector must flag) and a ``good`` contract (which it must
leave quiet). These are the golden corpus behind ``test_cosmwasm_fixtures.py``,
which parametrizes over the live detector registry so every detector is proven
to have both fixtures.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "missing-admin-auth": {
        "bad": """
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::UpdateConfig { new_owner } => {
            let mut config = CONFIG.load(deps.storage)?;
            config.owner = new_owner;
            CONFIG.save(deps.storage, &config)?;
            Ok(Response::default())
        }
    }
}
""",
        "good": """
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::UpdateConfig { new_owner } => {
            let mut config = CONFIG.load(deps.storage)?;
            ensure_eq!(info.sender, config.owner, ContractError::Unauthorized {});
            config.owner = new_owner;
            CONFIG.save(deps.storage, &config)?;
            Ok(Response::default())
        }
    }
}
""",
    },
    "migrate-auth": {
        "bad": """
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, _env: Env, msg: MigrateMsg) -> Result<Response, ContractError> {
    let mut config = CONFIG.load(deps.storage)?;
    config.value = msg.value;
    CONFIG.save(deps.storage, &config)?;
    Ok(Response::default())
}
""",
        "good": """
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, _env: Env, msg: MigrateMsg) -> Result<Response, ContractError> {
    let ver = get_contract_version(deps.storage)?;
    ensure_eq!(ver.contract, CONTRACT_NAME, ContractError::WrongContract {});
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    CONFIG.save(deps.storage, &Config::default())?;
    Ok(Response::default())
}
""",
    },
    "reply-reentrancy": {
        "bad": """
pub fn swap(deps: DepsMut, env: Env, info: MessageInfo) -> Result<Response, ContractError> {
    let sub = SubMsg::reply_on_success(wasm_msg, 1u64);
    STATE.save(deps.storage, &new_state)?;
    Ok(Response::new().add_submessage(sub))
}
""",
        "good": """
pub fn swap(deps: DepsMut, env: Env, info: MessageInfo) -> Result<Response, ContractError> {
    STATE.save(deps.storage, &new_state)?;
    let sub = SubMsg::reply_on_success(wasm_msg, 1u64);
    Ok(Response::new().add_submessage(sub))
}
""",
    },
    "unbounded-iteration": {
        "bad": """
pub fn query_all(deps: Deps) -> StdResult<Vec<Entry>> {
    BALANCES
        .range(deps.storage, None, None, Order::Ascending)
        .map(|item| item.map(|(k, v)| Entry { k, v }))
        .collect()
}
""",
        "good": """
pub fn query_page(deps: Deps, start_after: Option<Addr>, limit: usize) -> StdResult<Vec<Entry>> {
    BALANCES
        .range(deps.storage, start.as_deref(), None, Order::Ascending)
        .take(limit)
        .map(|item| item.map(|(k, v)| Entry { k, v }))
        .collect()
}
""",
    },
    "ibc-handling": {
        "bad": """
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn ibc_packet_receive(deps: DepsMut, env: Env, msg: IbcPacketReceiveMsg) -> Result<IbcReceiveResponse, Never> {
    let amount = parse(&msg.packet.data)?;
    BALANCES.save(deps.storage, &recipient, &amount)?;
    Ok(IbcReceiveResponse::new())
}
""",
        "good": """
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn ibc_packet_receive(deps: DepsMut, env: Env, msg: IbcPacketReceiveMsg) -> Result<IbcReceiveResponse, Never> {
    ensure!(!PROCESSED.has(deps.storage, msg.packet.sequence), ContractError::Replay {});
    PROCESSED.save(deps.storage, msg.packet.sequence, &true)?;
    BALANCES.save(deps.storage, &recipient, &amount)?;
    Ok(IbcReceiveResponse::new())
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn ibc_packet_timeout(deps: DepsMut, env: Env, msg: IbcPacketTimeoutMsg) -> Result<IbcBasicResponse, ContractError> {
    refund(deps, msg)
}
""",
    },
    "funds-accounting": {
        "bad": """
pub fn withdraw(deps: DepsMut, info: MessageInfo, amount: Uint128) -> Result<Response, ContractError> {
    let msg = BankMsg::Send {
        to_address: info.sender.to_string(),
        amount: vec![coin(amount.u128(), "uatom")],
    };
    Ok(Response::new().add_message(msg))
}
""",
        "good": """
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
""",
    },
    "integer-overflow": {
        "bad": "fn credit(balance: u128, amount: u128) -> u128 { balance + amount }",
        "good": "fn credit(balance: Uint128, amount: Uint128) -> StdResult<Uint128> { balance.checked_add(amount) }",
    },
    "oracle-validation": {
        "bad": """
pub fn value_position(deps: Deps, amount: Uint128) -> StdResult<Uint128> {
    let res: PriceResponse = deps.querier.query(&oracle_query()?)?;
    Ok(amount * res.price)
}
""",
        "good": """
pub fn value_position(deps: Deps, env: Env, amount: Uint128) -> StdResult<Uint128> {
    let res: PriceResponse = deps.querier.query(&oracle_query()?)?;
    ensure!(env.block.time.seconds() - res.updated_at < MAX_AGE, ContractError::StalePrice {});
    Ok(amount * res.price)
}
""",
    },
    "precision-arithmetic": {
        "bad": """
pub fn to_small(amount: Uint128) -> u64 {
    amount.u128() as u64
}
""",
        "good": """
pub fn to_small(amount: Uint128) -> StdResult<u64> {
    Ok(u64::try_from(amount.u128())?)
}
""",
    },
    "access-control": {
        "bad": """
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::Payout { to, amount } => {
            let msg = BankMsg::Send { to_address: to, amount: coins(amount.u128(), "uatom") };
            Ok(Response::new().add_message(msg))
        }
    }
}
""",
        "good": """
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::Payout { to, amount } => {
            ensure_eq!(info.sender, ADMIN.load(deps.storage)?, ContractError::Unauthorized {});
            let msg = BankMsg::Send { to_address: to, amount: coins(amount.u128(), "uatom") };
            Ok(Response::new().add_message(msg))
        }
    }
}
""",
    },
    "upgrade-authority": {
        "bad": """
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, _env: Env, _msg: MigrateMsg) -> Result<Response, ContractError> {
    let stored = get_contract_version(deps.storage)?;
    ensure_eq!(stored.contract, CONTRACT_NAME, ContractError::WrongContract {});
    Ok(Response::default())
}
""",
        "good": """
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, _env: Env, _msg: MigrateMsg) -> Result<Response, ContractError> {
    let stored = get_contract_version(deps.storage)?;
    ensure_eq!(stored.contract, CONTRACT_NAME, ContractError::WrongContract {});
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    Ok(Response::default())
}
""",
    },
    "submsg-reply-safety": {
        "bad": """
pub fn swap(deps: DepsMut, env: Env, info: MessageInfo) -> Result<Response, ContractError> {
    let sub = SubMsg::reply_on_success(wasm_msg, 1u64);
    Ok(Response::new().add_submessage(sub))
}
""",
        "good": """
pub fn swap(deps: DepsMut, env: Env, info: MessageInfo) -> Result<Response, ContractError> {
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
""",
    },
    "dos-griefing": {
        "bad": """
pub fn distribute(deps: DepsMut, env: Env, users: Vec<Addr>) -> Result<Response, ContractError> {
    for user in users {
        let bal = BALANCES.load(deps.storage, &user)?;
        PAID.save(deps.storage, &user, &bal)?;
    }
    Ok(Response::default())
}
""",
        "good": """
pub fn distribute(deps: DepsMut, env: Env, user: Addr, amount: Uint128) -> Result<Response, ContractError> {
    PAID.save(deps.storage, &user, &amount)?;
    Ok(Response::default())
}
""",
    },
    "rounding-direction": {
        "bad": """
pub fn shares_out(deposit: Decimal, price: Decimal) -> Decimal {
    deposit / price
}
""",
        "good": """
pub fn shares_out(deposit: Decimal, price: Decimal) -> Uint128 {
    (deposit / price).to_uint_floor()
}
""",
    },
    "vault-share-accounting": {
        "bad": """
pub fn deposit(deps: DepsMut, env: Env, info: MessageInfo, amount: Uint128) -> Result<Response, ContractError> {
    let total = deps.querier.query_balance(&env.contract.address, "uatom")?.amount;
    let shares = amount.multiply_ratio(SUPPLY.load(deps.storage)?, total);
    SUPPLY.update(deps.storage, |s| Ok(s + shares))?;
    Ok(Response::default())
}
""",
        "good": """
pub fn deposit(deps: DepsMut, env: Env, info: MessageInfo, amount: Uint128) -> Result<Response, ContractError> {
    let supply = SUPPLY.load(deps.storage)?;
    let shares = if supply.is_zero() {
        amount.checked_sub(MIN_SHARES)?
    } else {
        amount.multiply_ratio(supply, TOTAL_ASSETS.load(deps.storage)?)
    };
    SUPPLY.update(deps.storage, |s| Ok(s + shares))?;
    Ok(Response::default())
}
""",
    },
    "signature-safety": {
        "bad": """
pub fn claim(deps: DepsMut, msg: ClaimMsg) -> Result<Response, ContractError> {
    let ok = deps.api.secp256k1_verify(&msg.hash, &msg.sig, &msg.pubkey)?;
    ensure!(ok, ContractError::BadSig {});
    Ok(Response::default())
}
""",
        "good": """
pub fn claim(deps: DepsMut, msg: ClaimMsg) -> Result<Response, ContractError> {
    ensure!(!USED_NONCES.has(deps.storage, msg.nonce), ContractError::Replay {});
    let hash = domain_hash(CHAIN_ID, msg.nonce, &msg.payload);
    let ok = deps.api.secp256k1_verify(&hash, &msg.sig, &msg.pubkey)?;
    ensure!(ok, ContractError::BadSig {});
    USED_NONCES.save(deps.storage, msg.nonce, &true)?;
    Ok(Response::default())
}
""",
    },
    "token-compatibility": {
        "bad": """
pub fn to_display(amount: Uint128) -> Uint128 {
    amount / Uint128::new(10u128.pow(6))
}
""",
        "good": """
pub fn to_display(deps: Deps, amount: Uint128, denom: String) -> StdResult<Uint128> {
    let decimals = query_decimals(deps, &denom)?;
    Ok(amount / Uint128::new(10u128.pow(decimals)))
}
""",
    },
    "input-validation": {
        "bad": """
pub fn set_recipient(deps: DepsMut, recipient: String) -> Result<Response, ContractError> {
    RECIPIENT.save(deps.storage, &Addr::unchecked(recipient))?;
    Ok(Response::default())
}
""",
        "good": """
pub fn set_recipient(deps: DepsMut, recipient: String) -> Result<Response, ContractError> {
    let addr = deps.api.addr_validate(&recipient)?;
    RECIPIENT.save(deps.storage, &addr)?;
    Ok(Response::default())
}
""",
    },
    "emergency-pause": {
        "bad": """
pub fn withdraw(deps: DepsMut, info: MessageInfo, amount: Uint128) -> Result<Response, ContractError> {
    ensure!(!CONFIG.load(deps.storage)?.paused, ContractError::Paused {});
    let msg = BankMsg::Send { to_address: info.sender.into_string(), amount: coins(amount.u128(), "uatom") };
    Ok(Response::new().add_message(msg))
}
""",
        "good": """
pub fn withdraw(deps: DepsMut, info: MessageInfo, amount: Uint128) -> Result<Response, ContractError> {
    let msg = BankMsg::Send { to_address: info.sender.into_string(), amount: coins(amount.u128(), "uatom") };
    Ok(Response::new().add_message(msg))
}
""",
    },
    "native-value-accounting": {
        "bad": """
pub fn deposit(deps: DepsMut, info: MessageInfo) -> Result<Response, ContractError> {
    let amount = info.funds[0].amount;
    BALANCES.update(deps.storage, &info.sender, |b| Ok(b.unwrap_or_default() + amount))?;
    Ok(Response::default())
}
""",
        "good": """
pub fn deposit(deps: DepsMut, info: MessageInfo) -> Result<Response, ContractError> {
    let amount = must_pay(&info, "uatom")?;
    let _ = info.funds;
    BALANCES.update(deps.storage, &info.sender, |b| Ok(b.unwrap_or_default() + amount))?;
    Ok(Response::default())
}
""",
    },
    "mev-ordering": {
        "bad": """
pub fn swap(deps: DepsMut, env: Env, info: MessageInfo, offer: Coin) -> Result<Response, ContractError> {
    let return_amount = simulate_swap(deps.as_ref(), &offer)?;
    let msg = BankMsg::Send { to_address: info.sender.into_string(), amount: coins(return_amount.u128(), "uusd") };
    Ok(Response::new().add_message(msg))
}
""",
        "good": """
pub fn swap(deps: DepsMut, env: Env, info: MessageInfo, offer: Coin, min_out: Uint128, deadline: u64) -> Result<Response, ContractError> {
    ensure!(env.block.time.seconds() <= deadline, ContractError::Expired {});
    let return_amount = simulate_swap(deps.as_ref(), &offer)?;
    ensure!(return_amount >= min_out, ContractError::Slippage {});
    let msg = BankMsg::Send { to_address: info.sender.into_string(), amount: coins(return_amount.u128(), "uusd") };
    Ok(Response::new().add_message(msg))
}
""",
    },
    "governance-flashloan": {
        "bad": """
pub fn cast_vote(deps: DepsMut, info: MessageInfo, proposal_id: u64) -> Result<Response, ContractError> {
    let power = deps.querier.query_balance(&info.sender, "ugov")?.amount;
    record_vote(deps, proposal_id, &info.sender, power)?;
    Ok(Response::default())
}
""",
        "good": """
pub fn cast_vote(deps: DepsMut, info: MessageInfo, proposal_id: u64) -> Result<Response, ContractError> {
    let prop = PROPOSALS.load(deps.storage, proposal_id)?;
    let power = STAKED.may_load_at_height(deps.storage, &info.sender, prop.start_height)?.unwrap_or_default();
    record_vote(deps, proposal_id, &info.sender, power)?;
    Ok(Response::default())
}
""",
    },
    "unchecked-address": {
        "bad": """
pub fn set_owner(deps: DepsMut, msg: ExecuteMsg) -> Result<Response, ContractError> {
    let owner = Addr::unchecked(msg.new_owner);
    CONFIG.save(deps.storage, &Config { owner })?;
    Ok(Response::default())
}
""",
        "good": """
pub fn set_owner(deps: DepsMut, msg: ExecuteMsg) -> Result<Response, ContractError> {
    let owner = deps.api.addr_validate(&msg.new_owner)?;
    CONFIG.save(deps.storage, &Config { owner })?;
    Ok(Response::default())
}
""",
    },
}
