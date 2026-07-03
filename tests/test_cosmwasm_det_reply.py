"""Detector test: reply / sub-message reentrancy (#118)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.checks.reply_reentrancy import DETECTOR
from audit_core.cosmwasm.detectors import DetectorContext

BAD = '''
pub fn swap(deps: DepsMut, env: Env, info: MessageInfo) -> Result<Response, ContractError> {
    let sub = SubMsg::reply_on_success(wasm_msg, 1u64);
    STATE.save(deps.storage, &new_state)?;
    Ok(Response::new().add_submessage(sub))
}
'''

GOOD = '''
pub fn swap(deps: DepsMut, env: Env, info: MessageInfo) -> Result<Response, ContractError> {
    STATE.save(deps.storage, &new_state)?;
    let sub = SubMsg::reply_on_success(wasm_msg, 1u64);
    Ok(Response::new().add_submessage(sub))
}
'''

NO_SUBMSG = '''
pub fn swap(deps: DepsMut, env: Env, info: MessageInfo) -> Result<Response, ContractError> {
    STATE.save(deps.storage, &new_state)?;
    Ok(Response::default())
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("contract.rs", text)])


def test_flags_write_after_dispatch():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "reply-reentrancy"


def test_quiet_when_saved_before_dispatch():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_without_submessage():
    assert DETECTOR.run(_ctx(NO_SUBMSG)) == []
