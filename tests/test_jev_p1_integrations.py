"""Phase 1 consumers of the typed-decision model (#3713): integrations.

Row 1.11: is an integration hazard's import really the protocol, and is the
hazard's guard present at the call site? Stub transport and fixtures:
``tests/jev_p1_stub.py``.
"""

from __future__ import annotations

from dataclasses import asdict

import pytest

from tests.jev_p1_stub import (  # noqa: F401 - fixtures are used by name
    _clean,
    _decision_ids,
    _has_jev,
    _p1,
    _write,
    keyed,
    keyless,
)

_POOLS = {
    # The TWAP is checked in a helper, which the regex guard cannot see.
    "src/A.sol": (
        "pragma solidity ^0.8.0;\n"
        "interface IUniswapV3Pool { function slot0() external view returns (uint160); }\n"
        "contract A {\n"
        "  IUniswapV3Pool pool;\n"
        "  function _checkTwap(uint160 p) internal view {}\n"
        "  function price() external view returns (uint160 p) {\n"
        "    p = pool.slot0(); _checkTwap(p);\n"
        "  }\n"
        "}\n"),
    "src/B.sol": (
        "pragma solidity ^0.8.0;\n"
        "interface IUniswapV3Pool { function slot0() external view returns (uint160); }\n"
        "contract B {\n"
        "  IUniswapV3Pool pool;\n"
        "  function price() external view returns (uint160 p) { p = pool.slot0(); }\n"
        "}\n"),
}


def _run(tmp_path, repo):
    from audit_core.phases.p1_fingerprinting.integration_version_packs import (
        run_integration_packs_scan,
    )

    return run_integration_packs_scan(repo, {}, output_dir=_p1(tmp_path))


@pytest.mark.usefixtures("keyless")
def test_1_11_keyless_is_unchanged(tmp_path):
    out = _run(tmp_path, _write(tmp_path / "repo", _POOLS))
    assert [h["file"] for h in out["integrationHazards"]] == ["src/A.sol", "src/B.sol"]
    assert not _has_jev(out)


def test_1_11_rows_carry_both_answers_and_are_reranked_not_removed(tmp_path, monkeypatch):
    def rule(name, q, state):
        if name.endswith(".isIntegration"):
            return 0.9
        if name.endswith(".guardPresent"):
            return 0.9 if state["file"] == "src/A.sol" else 0.1
        return None

    keyed(monkeypatch, rule)
    out = _run(tmp_path, _write(tmp_path / "repo", _POOLS))
    rows = out["integrationHazards"]
    # Both rows stay; the one whose guard the model observes sorts below.
    assert [h["file"] for h in rows] == ["src/B.sol", "src/A.sol"]
    assert out["summary"]["total"] == 2
    ids = _decision_ids(tmp_path / "out")
    for h in rows:
        assert h["jev"]["isIntegration"]["decisionId"] in ids
        assert h["jev"]["guardPresent"]["decisionId"] in ids
        assert h["jev"]["guardPresent"]["heuristicValue"] is False
        assert h["guardFound"] is False  # the regex verdict is never overwritten
    assert rows[1]["jev"]["guardObserved"] is True
    assert "guardObserved" not in rows[0]["jev"]


def test_1_11_dependency_import_answer_is_recorded_never_dropped(tmp_path, monkeypatch):
    from audit_core.phases.p1_fingerprinting.dependency_scan import run_dependency_scan

    keyed(monkeypatch, lambda name, q, state: 0.05 if name.startswith("dep.") else None)
    repo = _write(tmp_path / "repo", _POOLS)
    deps = [asdict(d) for d in run_dependency_scan(repo, {}, {}, {}, output_dir=_p1(tmp_path),
                                                   skip_tools=True)]
    uni = next(d for d in deps if d["name"] == "Uniswap V3")
    assert set(uni["files"]) == {"src/A.sol", "src/B.sol"}
    assert uni["jev"]["isIntegration"]["src/A.sol"]["probability"] < 0.3
    assert uni["jev"]["isIntegration"]["src/A.sol"]["heuristicValue"] is True


@pytest.mark.usefixtures("keyless")
def test_1_11_dependency_keyless_has_no_jev(tmp_path):
    from audit_core.models import _strip_empty_jev
    from audit_core.phases.p1_fingerprinting.dependency_scan import run_dependency_scan

    repo = _write(tmp_path / "repo", _POOLS)
    deps = [_strip_empty_jev(asdict(d)) for d in run_dependency_scan(
        repo, {}, {}, {}, output_dir=_p1(tmp_path), skip_tools=True)]
    assert deps and not _has_jev(deps)
