"""Detector test: funds / BankMsg accounting (#121)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.checks.funds_accounting import DETECTOR
from audit_core.cosmwasm.detectors import DetectorContext

BAD = '''
pub fn withdraw(deps: DepsMut, info: MessageInfo, amount: Uint128) -> Result<Response, ContractError> {
    let msg = BankMsg::Send {
        to_address: info.sender.to_string(),
        amount: vec![coin(amount.u128(), "uatom")],
    };
    Ok(Response::new().add_message(msg))
}
'''

GOOD = '''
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
'''

NO_BANK = '''
pub fn ping(deps: DepsMut, info: MessageInfo) -> Result<Response, ContractError> {
    Ok(Response::default())
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("contract.rs", text)])


def test_flags_unvalidated_payout():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "funds-accounting"


def test_quiet_with_validation():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_without_bankmsg():
    assert DETECTOR.run(_ctx(NO_BANK)) == []
