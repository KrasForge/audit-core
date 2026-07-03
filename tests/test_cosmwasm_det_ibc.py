"""Detector test: IBC packet replay / timeout / ack handling (#120)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.checks.ibc_handling import DETECTOR
from audit_core.cosmwasm.detectors import DetectorContext

BAD = '''
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn ibc_packet_receive(deps: DepsMut, env: Env, msg: IbcPacketReceiveMsg) -> Result<IbcReceiveResponse, Never> {
    let amount = parse(&msg.packet.data)?;
    BALANCES.save(deps.storage, &recipient, &amount)?;
    Ok(IbcReceiveResponse::new())
}
'''

GOOD = '''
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
'''

NO_IBC = '''
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    Ok(Response::default())
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("contract.rs", text)])


def test_flags_missing_timeout_and_replay():
    findings = DETECTOR.run(_ctx(BAD))
    assert findings
    assert all(f.category == "ibc-handling" for f in findings)
    messages = " ".join(f.message for f in findings)
    assert "timeout" in messages or "replay" in messages


def test_quiet_on_guarded_ibc():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_without_ibc():
    assert DETECTOR.run(_ctx(NO_IBC)) == []
