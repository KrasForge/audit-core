"""Detector test: migrate() authorization / unsafe migration (#117)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.checks.migrate_auth import DETECTOR
from audit_core.cosmwasm.detectors import DetectorContext

BAD = '''
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, _env: Env, msg: MigrateMsg) -> Result<Response, ContractError> {
    let mut config = CONFIG.load(deps.storage)?;
    config.value = msg.value;
    CONFIG.save(deps.storage, &config)?;
    Ok(Response::default())
}
'''

GOOD = '''
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, _env: Env, msg: MigrateMsg) -> Result<Response, ContractError> {
    let ver = get_contract_version(deps.storage)?;
    ensure_eq!(ver.contract, CONTRACT_NAME, ContractError::WrongContract {});
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    CONFIG.save(deps.storage, &Config::default())?;
    Ok(Response::default())
}
'''

NO_MIGRATE = '''
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    Ok(Response::default())
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("contract.rs", text)])


def test_flags_unguarded_migrate():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "migrate-auth"


def test_quiet_with_version_guard():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_without_migrate():
    assert DETECTOR.run(_ctx(NO_MIGRATE)) == []
