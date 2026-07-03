"""Detector test: missing admin / authorization on execute (#116)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.checks.missing_admin import DETECTOR
from audit_core.cosmwasm.detectors import DetectorContext

BAD = '''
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
'''

GOOD = '''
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
'''

UNPRIVILEGED = '''
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::Increment {} => {
            COUNTER.update(deps.storage, |c| Ok(c + 1))?;
            Ok(Response::default())
        }
    }
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("contract.rs", text)])


def test_flags_unauthorized_privileged_arm():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "missing-admin-auth"


def test_quiet_with_sender_check():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_on_unprivileged_arm():
    assert DETECTOR.run(_ctx(UNPRIVILEGED)) == []


def test_detect_command_writes_findings(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "contract.rs").write_text(BAD)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cosmwasm-detect", str(tmp_path), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "cosmwasm" / "findings.json").read_text())
    assert data["counts"]["high"] >= 1
    assert "cosmwasm.missing-admin-auth" in data["detectorsRun"]
