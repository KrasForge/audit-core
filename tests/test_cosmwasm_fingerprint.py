"""Tests for the CosmWasm fingerprint emit (#112)."""

from __future__ import annotations

import json

from audit_core.cosmwasm.fingerprint import run_fingerprint

CONTRACT = '''
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(deps: DepsMut, env: Env, info: MessageInfo, msg: InstantiateMsg) -> Result<Response, ContractError> { Ok(Response::default()) }
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> { Ok(Response::default()) }
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, env: Env, msg: MigrateMsg) -> Result<Response, ContractError> { Ok(Response::default()) }
'''

EXECUTE_SCHEMA = {
    "title": "ExecuteMsg",
    "oneOf": [
        {"type": "object", "required": ["transfer"],
         "properties": {"transfer": {"type": "object", "properties": {"amount": {}}}}},
        {"type": "object", "required": ["burn"],
         "properties": {"burn": {"type": "object", "properties": {}}}},
    ],
}

INSTANTIATE_SCHEMA = {
    "title": "InstantiateMsg", "type": "object",
    "required": ["admin"], "properties": {"admin": {}, "decimals": {}},
}


def _pkg(tmp_path, with_schema=False):
    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "contract.rs").write_text(CONTRACT)
    (tmp_path / "Cargo.toml").write_text('[dependencies]\ncosmwasm-std = "1.5"\n')
    if with_schema:
        raw = tmp_path / "schema" / "raw"
        raw.mkdir(parents=True)
        (raw / "execute.json").write_text(json.dumps(EXECUTE_SCHEMA))
        (raw / "instantiate.json").write_text(json.dumps(INSTANTIATE_SCHEMA))
    return tmp_path


class TestFingerprint:
    def test_entry_points_and_ibc(self, tmp_path):
        fp = run_fingerprint(_pkg(tmp_path))
        assert fp["chain"] == "cosmos"
        assert fp["entryPoints"] == ["instantiate", "execute", "migrate"]
        assert fp["riskEntryPoints"] == ["migrate"]
        assert fp["hasIbc"] is False
        assert "cosmwasm-std" in fp["crates"]
        assert fp["codeId"] == ""
        assert "code id" in fp["notes"]

    def test_schema_messages(self, tmp_path):
        fp = run_fingerprint(_pkg(tmp_path, with_schema=True))
        assert set(fp["executeMsgs"]) == {"transfer", "burn"}
        assert fp["instantiateFields"] == ["admin", "decimals"]


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = _pkg(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cosmwasm-fingerprint", str(pkg), "--output-dir", str(out),
         "--skip-tools"],
    )
    main()
    data = json.loads((out / "cosmwasm" / "fingerprint.json").read_text())
    assert data["chain"] == "cosmos"
