"""chora-sweep: what it accepts as input, and what it lets through as a candidate. (#3957)"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from audit_core.phases.p6_exploit_development import chora_sweep as cs

LENDING = "contract V { function f() external { feed.latestRoundData(); } uint liquidationThreshold; function liquidate(uint id) external {} }"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "t/src").mkdir(parents=True)
    (tmp_path / "t/src/V.sol").write_text(LENDING)
    return tmp_path / "t"


def filled(value: object) -> object:
    if isinstance(value, dict):
        return {k: v if k == "schema" else filled(v) for k, v in value.items()}
    if isinstance(value, list):
        return [filled(v) for v in value]
    return 1


def fake_chora(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, finding: str | None, forge: str = "{}") -> None:
    folder = tmp_path / "bin"
    folder.mkdir()
    write = f"echo '{finding}' > \"$out/finding.json\"" if finding else 'echo \'{"error": "econ.window"}\' >&2'
    (folder / "chora").write_text(f'#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = --out ] && out="$2"; shift; done\n{write}\n')
    (folder / "chora").chmod(0o755)
    (folder / "forge").write_text(f"#!/bin/sh\necho '{forge}'\n")
    (folder / "forge").chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}:/usr/bin:/bin")
    monkeypatch.setattr(cs, "run", lambda cmd, cwd, **_: __import__("subprocess").run(cmd, cwd=cwd, capture_output=True, text=True, check=False))


def with_market(tmp_path: Path) -> Path:
    out = tmp_path / "p6"
    out.mkdir()
    (out / cs.MARKET).write_text(json.dumps(filled(cs.TEMPLATE)))
    return out


def test_surface_needs_a_price_and_a_way_to_lose(repo: Path) -> None:
    assert cs.applies(cs.detect_surface(repo))
    (repo / "src/V.sol").write_text("contract V { function f() external { feed.latestRoundData(); } }")
    assert not cs.applies(cs.detect_surface(repo))


def test_test_code_is_not_the_target(repo: Path) -> None:
    (repo / "src/V.sol").unlink()
    (repo / "test").mkdir()
    (repo / "test/V.sol").write_text(LENDING)
    assert cs.detect_surface(repo) == {}


def test_a_missing_market_is_asked_for_and_not_invented(repo: Path, tmp_path: Path) -> None:
    report = cs.run_chora_sweep(repo, tmp_path / "p6")
    assert report["status"] == "needs-market" and not report["ran"] and "oracle" in report["missing"]
    template = json.loads((tmp_path / "p6/chora-market.template.json").read_text())
    assert cs.missing_values(template) and "oracle.heartbeat_blocks" in cs.missing_values(template)


def test_every_missing_value_is_named() -> None:
    market = copy.deepcopy(filled(cs.TEMPLATE))
    assert cs.missing_values(market) == []
    market["liquidator"]["gas_cost"] = None  # type: ignore[index]
    del market["lending"]["positions"][0]["debt"]  # type: ignore[index]
    assert cs.missing_values(market) == ["lending.positions[0].debt", "liquidator.gas_cost"]


def forge_says(status: str) -> str:
    return json.dumps({"test/x.t.sol:C": {"test_results": {"test_badDebtBuildsUp()": {"status": status, "reason": "why"}}}})


@pytest.mark.parametrize(
    ("status", "forge", "expected"),
    [
        ("model_result", forge_says("Success"), "reproduced"),
        ("model_result", forge_says("Failure"), "model_result"),
        ("model_result", "Compiler run failed", "model_result"),
        ("model_result", "{}", "model_result"),
        ("reproduced", forge_says("Failure"), "model_result"),  # Chora's own word is not enough here
        ("none", "{}", "none"),
    ],
)
def test_only_what_the_target_shows_is_a_candidate(repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str, forge: str, expected: str) -> None:
    (tmp_path / "x.t.sol").write_text("contract C {}")
    fake_chora(tmp_path, monkeypatch, json.dumps({"status": status, "seed": 1, "block": 61, "bad_debt": 103.3, "test": str(tmp_path / "x.t.sol")}), forge)
    report = cs.run_chora_sweep(repo, with_market(tmp_path))
    assert (report["status"], bool(report["candidate"]), bool(report["lead"])) == (expected, expected == "reproduced", expected == "model_result")


def test_a_sweep_that_failed_is_not_a_clean_result(repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_chora(tmp_path, monkeypatch, None)
    report = cs.run_chora_sweep(repo, with_market(tmp_path))
    assert report["status"] == "failed" and not report["ok"] and "econ.window" in report["skippedReason"]


def test_without_chora_nothing_is_claimed(repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", "/nonexistent")
    report = cs.run_chora_sweep(repo, with_market(tmp_path))
    assert report["status"] == "not-run" and report["skippedReason"]
