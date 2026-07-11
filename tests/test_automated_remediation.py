"""Lock-in tests for Phase 9A ``_check_bytecode_match`` (#1217).

These guard the regression where the deployment bytecode check returned
``True`` for *any* deployed contract with non-empty on-chain code, without ever
comparing the on-chain bytecode against the audited build artefacts.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from audit_core.phases.p9_remediation.automated_remediation import (
    _check_bytecode_match,
)

MODULE = "audit_core.phases.p9_remediation.automated_remediation.run"


def _write_artifact(repo: Path, name: str, deployed_hex: str) -> None:
    """Write a Foundry-style build artefact under ``out/<name>.sol/``."""
    art = repo / "out" / f"{name}.sol" / f"{name}.json"
    art.parent.mkdir(parents=True, exist_ok=True)
    art.write_text(json.dumps({"deployedBytecode": {"object": deployed_hex}}))


def _cast_returning(code: str):
    """Fake ``run`` that emulates ``cast code`` returning *code*."""

    def _run(*_args, **_kwargs):
        return SimpleNamespace(returncode=0, stdout=code, stderr="")

    return _run


def test_matching_bytecode_returns_true(tmp_path: Path) -> None:
    """On-chain code equal to the artefact's deployed bytecode → True."""
    code = "0x60806040526004361061003f"
    _write_artifact(tmp_path, "Vault", code)
    info = {"rpcUrl": "http://rpc", "addresses": {"Vault": "0xabc"}}
    with patch(MODULE, _cast_returning(code)):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is True


def test_matching_bytecode_ignores_metadata(tmp_path: Path) -> None:
    """Same code with a differing CBOR metadata trailer still matches."""
    core = "60806040526004361061003f"
    # trailer = <metadata bytes> + <2-byte length>; length 0x0003 = 3 bytes.
    artefact_code = "0x" + core + "aabbcc" + "0003"
    on_chain_code = "0x" + core + "ddeeff" + "0003"
    _write_artifact(tmp_path, "Vault", artefact_code)
    info = {"rpcUrl": "http://rpc", "addresses": {"Vault": "0xabc"}}
    with patch(MODULE, _cast_returning(on_chain_code)):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is True


def test_differing_bytecode_returns_false(tmp_path: Path) -> None:
    """On-chain code differing from the artefact → False (mismatch)."""
    _write_artifact(tmp_path, "Vault", "0x60806040526004361061003f")
    info = {"rpcUrl": "http://rpc", "addresses": {"Vault": "0xabc"}}
    with patch(MODULE, _cast_returning("0xdeadbeefdeadbeefdeadbeef")):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is False


def test_nonempty_but_unverified_is_not_a_match(tmp_path: Path) -> None:
    """Deployed code present but NO local baseline → unverified, not True.

    This is the exact #1217 false positive: previously any non-empty on-chain
    code returned True. With no artefact/expectedBytecode for the label the
    check must degrade to False.
    """
    info = {"rpcUrl": "http://rpc", "addresses": {"Unknown": "0xabc"}}
    with patch(MODULE, _cast_returning("0x60806040deadbeef")):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is False


def test_explicit_expected_bytecode_mismatch(tmp_path: Path) -> None:
    """An explicit expectedBytecode baseline is honoured and compared."""
    info = {
        "rpcUrl": "http://rpc",
        "addresses": {"Vault": "0xabc"},
        "expectedBytecode": {"Vault": "0x60806040aaaa"},
    }
    with patch(MODULE, _cast_returning("0x60806040bbbb")):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is False


def test_no_rpc_returns_false(tmp_path: Path) -> None:
    """Without an RPC URL the check cannot run → False."""
    _write_artifact(tmp_path, "Vault", "0x60806040")
    info = {"addresses": {"Vault": "0xabc"}}
    assert _check_bytecode_match(tmp_path, info["addresses"], info) is False


def test_cast_error_returns_false(tmp_path: Path) -> None:
    """A ``cast`` failure degrades to False rather than a match."""
    _write_artifact(tmp_path, "Vault", "0x60806040")
    info = {"rpcUrl": "http://rpc", "addresses": {"Vault": "0xabc"}}

    def _fail(*_args, **_kwargs):
        return SimpleNamespace(returncode=1, stdout="", stderr="boom")

    with patch(MODULE, _fail):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is False
