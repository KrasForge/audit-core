"""What a change does to attacker flows and to invariants that held before."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from audit_core.cli import main
from audit_core.gitdiff import UnresolvableRef, sources_at
from audit_core.reaudit_delta import behaviour_delta, flow_delta, invariant_delta
from audit_core.render import _render_reaudit_delta

BASE = "contract Base { mapping(address => uint256) public balances; }\n"
VAULT = """import "./Base.sol";
contract Vault is Base {
    function credit(address to, uint256 amount) external {
        require(amount == 0);
    }
}
"""
CHANGED = VAULT.replace("require(amount == 0);", "balances[to] += amount;")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
                   cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src/Base.sol").write_text(BASE)
    (root / "src/Vault.sol").write_text(VAULT)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    (root / "src/Vault.sol").write_text(CHANGED)
    return root


def _results(root: Path, **rows: list[dict]) -> Path:
    path = root / "p5_dynamic_analysis" / "test-results.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(rows))
    return root


def test_a_new_flow_into_state_that_an_unchanged_file_declares():
    delta = flow_delta([("Base.sol", BASE), ("Vault.sol", VAULT)],
                       [("Base.sol", BASE), ("Vault.sol", CHANGED)])
    assert [f["variable"] for f in delta["newFlows"]] == ["Vault.credit:Base.balances"]
    assert delta["removedFlows"] == [] and delta["unchangedFlows"] == 0


def test_the_old_source_comes_from_the_commit(repo: Path):
    assert dict(sources_at(repo, "HEAD"))["src/Vault.sol"] == VAULT
    with pytest.raises(UnresolvableRef):
        sources_at(repo, "no-such-commit")


def test_only_a_property_that_held_and_now_fails_is_broken():
    before = {"testRuns": [{"property": "solvency", "result": "pass"},
                           {"property": "cap", "result": "pass"},
                           {"property": "old_bug", "result": "fail"},
                           {"property": "slow", "result": "timeout"}],
              "provenProperties": [{"property": "supply"}]}
    after = {"violations": [{"property": "solvency"}, {"property": "old_bug"},
                            {"property": "slow"}],
             "testRuns": [{"property": "supply", "result": "pass"}]}
    assert invariant_delta(before, after) == {
        "broken": ["solvency"], "notRechecked": ["cap"], "stillHold": 1}


def test_a_missing_input_is_named(tmp_path: Path):
    current = _results(tmp_path / "now")
    delta = behaviour_delta(tmp_path, None, tmp_path / "old", current, None)
    assert "--since" in delta["flows"]["skippedReason"]
    assert "baseline" in delta["invariants"]["skippedReason"]


def test_the_command_writes_both(repo: Path, tmp_path: Path, monkeypatch):
    old = _results(tmp_path / "old", testRuns=[{"property": "solvency", "result": "pass"}])
    now = _results(tmp_path / "now", violations=[{"property": "solvency"}])
    monkeypatch.setattr("sys.argv", [
        "audit-core", "--allow-open-phases", "reaudit-delta", str(repo), "--baseline", str(old),
        "--since", "HEAD", "--output-dir", str(now)])
    main()
    data = json.loads((now / "p10_monitoring/reaudit-delta.json").read_text())
    assert data["invariants"]["broken"] == ["solvency"]
    assert [f["variable"] for f in data["flows"]["newFlows"]] == ["Vault.credit:Base.balances"]
    text = _render_reaudit_delta(data)
    assert "Invariants the Change Broke (1)" in text and "Vault.credit:Base.balances" in text
