"""Tests for the CosmWasm one-command pipeline runner (``cosmwasm-run``, #700)."""

from __future__ import annotations

import json
import sys

from audit_core.cli import main

# A contract with instantiate/execute/migrate entry points and an execute schema
# so fingerprint, threat-model, detect and exploit-gen all have surfaces to work
# with in a single run.
CONTRACT = '''
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(deps: DepsMut, env: Env, info: MessageInfo, msg: InstantiateMsg) -> Result<Response, ContractError> { Ok(Response::default()) }
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::Withdraw { amount } => { Ok(Response::default()) }
        ExecuteMsg::SetAdmin { new_admin } => { Ok(Response::default()) }
    }
}
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, env: Env, msg: MigrateMsg) -> Result<Response, ContractError> { Ok(Response::default()) }
'''

EXECUTE_SCHEMA = {
    "title": "ExecuteMsg",
    "oneOf": [
        {"type": "object", "required": ["withdraw"],
         "properties": {"withdraw": {"type": "object", "properties": {"amount": {}}}}},
        {"type": "object", "required": ["set_admin"],
         "properties": {"set_admin": {"type": "object", "properties": {"new_admin": {}}}}},
    ],
}


def _pkg(tmp_path):
    pkg = tmp_path / "src"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "contract.rs").write_text(CONTRACT)
    (tmp_path / "Cargo.toml").write_text('[dependencies]\ncosmwasm-std = "1.5"\n')
    raw = tmp_path / "schema" / "raw"
    raw.mkdir(parents=True)
    (raw / "execute.json").write_text(json.dumps(EXECUTE_SCHEMA))
    return tmp_path


def _run(contract, out, monkeypatch, *, extra=None):
    argv = ["audit-core", "cosmwasm-run", str(contract), "--output-dir", str(out)]
    if extra:
        argv += extra
    monkeypatch.setattr(sys, "argv", argv)
    main()


class TestCosmwasmRun:
    def test_writes_all_core_artefacts(self, tmp_path, monkeypatch):
        # Pretend cargo-kani is absent so the prover step degrades gracefully.
        import shutil

        monkeypatch.setattr(shutil, "which", lambda _name: None)

        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        _run(pkg, out, monkeypatch)

        cw = out / "cosmwasm"
        for name in (
            "fingerprint.json", "threat-model.json",
            "findings.json", "exploit-prep.json",
        ):
            assert (cw / name).is_file(), f"{name} not written"

        exploit = json.loads((cw / "exploit-prep.json").read_text())
        assert exploit["framework"] == "cw-multi-test"

    def test_prints_summary(self, tmp_path, monkeypatch, capsys):
        import shutil

        monkeypatch.setattr(shutil, "which", lambda _name: None)

        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        _run(pkg, out, monkeypatch)

        text = capsys.readouterr().out
        assert "cosmwasm-run summary" in text
        assert "artefacts:" in text
        assert "findings by severity:" in text
        assert "tools available:" in text

    def test_skip_tools_tolerates_missing_kani(self, tmp_path, monkeypatch):
        # With --skip-tools the prover step is skipped entirely; the run must
        # still produce every source-only artefact even with no kani binary.
        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        _run(pkg, out, monkeypatch, extra=["--skip-tools"])

        cw = out / "cosmwasm"
        assert (cw / "fingerprint.json").is_file()
        assert (cw / "threat-model.json").is_file()
        assert (cw / "findings.json").is_file()
        assert (cw / "exploit-prep.json").is_file()

    def test_bridges_findings(self, tmp_path, monkeypatch):
        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        _run(pkg, out, monkeypatch, extra=["--skip-tools"])

        bridged_path = out / "cosmwasm" / "validated-findings.json"
        assert bridged_path.is_file()
        bridged = json.loads(bridged_path.read_text())
        assert bridged["pack"] == "cosmwasm"
        assert "findings" in bridged and isinstance(bridged["findings"], list)

    def test_missing_contract_dir_exits(self, tmp_path, monkeypatch):
        import pytest

        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "cosmwasm-run", str(tmp_path / "nope"),
             "--output-dir", str(out)],
        )
        with pytest.raises(SystemExit):
            main()
