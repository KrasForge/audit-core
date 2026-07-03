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
}
