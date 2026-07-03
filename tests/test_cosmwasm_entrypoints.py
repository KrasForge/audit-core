"""Tests for CosmWasm entry-point detection (#111)."""

from __future__ import annotations

from audit_core.cosmwasm import source
from audit_core.cosmwasm.detectors import SourceFile

CONTRACT = '''
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(deps: DepsMut, env: Env, info: MessageInfo, msg: InstantiateMsg) -> Result<Response, ContractError> { Ok(Response::default()) }

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::Transfer { recipient, amount } => {
            STATE.save(deps.storage, &recipient)?;
            Ok(Response::default())
        }
        ExecuteMsg::Freeze => exec_freeze(deps),
    }
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, env: Env, msg: MigrateMsg) -> Result<Response, ContractError> { Ok(Response::default()) }

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn ibc_packet_receive(deps: DepsMut, env: Env, msg: IbcPacketReceiveMsg) -> Result<IbcReceiveResponse, Never> { unimplemented!() }
'''


def _sources(text: str) -> list[SourceFile]:
    return [SourceFile("contract.rs", text)]


class TestEntryPoints:
    def test_detects_entry_points(self):
        eps = source.entry_points(_sources(CONTRACT))
        assert eps == ["instantiate", "execute", "migrate", "ibc_packet_receive"]

    def test_risk_entry_points(self):
        eps = source.entry_points(_sources(CONTRACT))
        risk = source.risk_entry_points(eps)
        assert "migrate" in risk
        assert "ibc_packet_receive" in risk
        assert "execute" not in risk

    def test_has_ibc(self):
        eps = source.entry_points(_sources(CONTRACT))
        assert source.has_ibc(eps) is True
        assert source.has_ibc(["execute", "query"]) is False


class TestExecuteArms:
    def test_extracts_arms(self):
        arms = {a.variant: a for a in source.execute_arms(_sources(CONTRACT))}
        assert set(arms) == {"Transfer", "Freeze"}
        assert "STATE.save" in arms["Transfer"].body
        assert "exec_freeze" in arms["Freeze"].body
