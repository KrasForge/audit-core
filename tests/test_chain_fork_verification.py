"""Tests for the Phase 6.7 chain fork-verifier (fork-verify).

The forge subprocess is mocked, the same way the p6 PoC-execution tests mock it:
`run` and `which` are monkeypatched on the module. A chain is `reproduced` only
when the composed fork test executes and passes; a missing fork config, absent
forge, or a step PoC that does not follow the separable convention leaves the
chain undecided, never refuted.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.phases.p6_exploit_development import chain_fork_verification as mod

_FORK_CONFIG = {
    "rpcUrl": "https://eth.example/[REDACTED]",
    "blockNumber": 18000000,
    "chainId": 1,
    "addresses": {},
}

_GREEN = (
    "Ran 1 test for test/audit-core-poc/ChainForkVerify_CHAIN_01.t.sol\n"
    "[PASS] test_chain_CHAIN_01() (gas: 1)\n"
    "Suite result: ok. 1 passed; 0 failed; 0 skipped\n"
)
_RED = (
    "Ran 1 test\n[FAIL] test_chain_CHAIN_01()\n"
    "Suite result: FAILED. 0 passed; 1 failed; 0 skipped\n"
)


class _Proc:
    def __init__(self, rc: int, out: str) -> None:
        self.returncode = rc
        self.stdout = out
        self.stderr = ""


def _separable_poc(name: str) -> str:
    return (
        "pragma solidity ^0.8.0;\n"
        f"contract {name} {{\n"
        "  function chainSetUp() external {}\n"
        "  function chainAttack() external {}\n"
        "  function chainAssert() external {}\n}\n"
    )


def _project(tmp_path: Path) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    poc_dir = repo / "test" / "audit-core-poc"
    poc_dir.mkdir(parents=True)
    (repo / "foundry.toml").write_text('[profile.default]\ntest = "test"\n')
    a = poc_dir / "Exploit_A.t.sol"
    b = poc_dir / "Exploit_B.t.sol"
    a.write_text(_separable_poc("StepA"))
    b.write_text(_separable_poc("StepB"))
    return repo, a, b


def _chain_and_validated(a: Path, b: Path) -> tuple[dict, dict]:
    validated = {"findings": [
        {"id": "F-1", "title": "enabler", "pocPath": str(a)},
        {"id": "F-2", "title": "extractor", "pocPath": str(b)},
    ]}
    chains = {"chains": [{
        "id": "CHAIN-01",
        "steps": [
            {"findingId": "F-1", "role": "enabler", "title": "enabler"},
            {"findingId": "F-2", "role": "extractor", "title": "extractor"},
        ],
    }]}
    return chains, validated


def _patch_forge(monkeypatch, rc: int, out: str) -> list[dict]:
    calls: list[dict] = []

    def _fake_run(cmd, cwd, timeout=600, env=None, **kw):
        calls.append({"cmd": list(cmd), "cwd": Path(cwd)})
        return _Proc(rc, out)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)
    return calls


def test_reproduced_when_green(tmp_path, monkeypatch):
    repo, a, b = _project(tmp_path)
    chains, validated = _chain_and_validated(a, b)
    out = tmp_path / "out"
    calls = _patch_forge(monkeypatch, 0, _GREEN)

    payload = mod.run_verify_exploit_chains(
        repo, chains, validated, _FORK_CONFIG, output_dir=out)

    assert payload["forkConfigured"] is True
    assert payload["chainsVerified"] == 1
    v = payload["verifications"][0]
    assert v["reproduced"] is True
    assert v["status"] == "verified"
    # A composed fork test was actually written and run against the project root.
    assert calls and calls[0]["cwd"] == repo
    test_path = Path(v["testPath"])
    assert test_path.exists()
    body = test_path.read_text()
    assert "vm.createSelectFork(" in body
    assert "step0.chainAttack();" in body and "step1.chainAttack();" in body
    assert "step1.chainAssert();" in body  # terminal impact check


def test_refuted_when_forge_fails(tmp_path, monkeypatch):
    repo, a, b = _project(tmp_path)
    chains, validated = _chain_and_validated(a, b)
    _patch_forge(monkeypatch, 1, _RED)

    payload = mod.run_verify_exploit_chains(
        repo, chains, validated, _FORK_CONFIG, output_dir=tmp_path / "out")

    v = payload["verifications"][0]
    assert v["reproduced"] is False
    assert v["status"] == "refuted"
    assert payload["chainsRefuted"] == 1


def test_no_fork_config_is_undecided_not_refuted(tmp_path, monkeypatch):
    repo, a, b = _project(tmp_path)
    chains, validated = _chain_and_validated(a, b)
    _patch_forge(monkeypatch, 0, _GREEN)

    payload = mod.run_verify_exploit_chains(
        repo, chains, validated, None, output_dir=tmp_path / "out")

    assert payload["forkConfigured"] is False
    v = payload["verifications"][0]
    assert v["reproduced"] is False
    assert v["status"] == "unconstrained"
    assert "no live deployment" in v["reason"]


def test_non_separable_poc_is_undecided(tmp_path, monkeypatch):
    # A step whose PoC does not expose chainAttack() cannot be composed.
    repo, a, b = _project(tmp_path)
    a.write_text("pragma solidity ^0.8.0;\ncontract StepA { function x() external {} }\n")
    chains, validated = _chain_and_validated(a, b)
    _patch_forge(monkeypatch, 0, _GREEN)

    payload = mod.run_verify_exploit_chains(
        repo, chains, validated, _FORK_CONFIG, output_dir=tmp_path / "out")

    v = payload["verifications"][0]
    assert v["reproduced"] is False
    assert v["status"] == "unconstrained"
    assert "separable" in v["reason"]


def test_forge_absent_is_undecided(tmp_path, monkeypatch):
    repo, a, b = _project(tmp_path)
    chains, validated = _chain_and_validated(a, b)
    monkeypatch.setattr(mod, "which", lambda name: None)

    payload = mod.run_verify_exploit_chains(
        repo, chains, validated, _FORK_CONFIG,
        output_dir=tmp_path / "out", skip_tools=True)

    v = payload["verifications"][0]
    assert v["reproduced"] is False
    assert v["status"] == "unconstrained"
    assert "forge is not available" in v["reason"]


def test_zero_tests_executed_is_undecided(tmp_path, monkeypatch):
    repo, a, b = _project(tmp_path)
    chains, validated = _chain_and_validated(a, b)
    _patch_forge(monkeypatch, 0, "No tests to run\n")

    payload = mod.run_verify_exploit_chains(
        repo, chains, validated, _FORK_CONFIG, output_dir=tmp_path / "out")

    v = payload["verifications"][0]
    assert v["reproduced"] is False
    assert v["status"] == "unconstrained"
    assert "0 tests" in v["reason"]


def test_empty_chains_reports_no_work(tmp_path, monkeypatch):
    repo, _a, _b = _project(tmp_path)
    _patch_forge(monkeypatch, 0, _GREEN)
    payload = mod.run_verify_exploit_chains(
        repo, {"chains": []}, {"findings": []}, _FORK_CONFIG,
        output_dir=tmp_path / "out")
    assert payload["verifications"] == []
    assert "no composed chains" in payload["notes"]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))
