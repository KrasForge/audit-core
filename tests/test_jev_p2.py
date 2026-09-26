"""Phase-2 Jev consumers, rows 2.1 to 2.15 (#3714).

Every consumer is exercised twice: with no ``TYPESAFE_API_KEY`` (the conftest
default), where the artifact must be exactly the heuristic one and no decision
record is written, and with a :class:`~audit_core.jev.StubTransport`, where the
answer fills the field, the heuristic value is kept beside it and the
decision id resolves in ``jev-decisions.json``.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport


def _p2(tmp_path: Path) -> Path:
    d = tmp_path / "p2_threat_modeling"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _decisions(root: Path) -> dict[str, dict]:
    return {r["id"]: r for r in jev.load_decisions(root)}


def _no_jev_keys(obj) -> None:
    text = json.dumps(obj)
    assert '"jev"' not in text and "jevSuppressed" not in text and "guardJoins" not in text
    assert "JEV-" not in text


def _validate_clean(root: Path, artefact: dict, name: str = "threat-model.json") -> None:
    (root / "p2_threat_modeling").mkdir(parents=True, exist_ok=True)
    (root / "p2_threat_modeling" / name).write_text(json.dumps(artefact))
    errors = [i for i in jev.validation_issues(root) if i[0] == "error"]
    assert errors == []


# ── 2.1 / 2.2: trust boundaries (#3741, #3742) ─────────────────────────────

_SOL = """pragma solidity ^0.8.0;
import "@openzeppelin/contracts/access/Ownable.sol";
contract Proxy is Ownable {
    address public impl;
    function upgradeTo(address n) external onlyOwner { impl = n; }
}
"""


def _tb_inputs(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Proxy.sol").write_text(_SOL)
    actors = {"actors": [
        {"name": "guardian", "trustLevel": "trusted", "powers": ["upgradeTo (src/Proxy.sol)"]},
        {"name": "ProxyAdmin", "instant": True},
        {"name": "none detected"},
    ], "authModel": "none detected"}
    attack_surface = {"dependencies": [
        {"name": "eslint", "type": "npm"},
        {"name": "@openzeppelin/contracts", "type": "npm", "files": ["src/Proxy.sol"]},
    ]}
    return repo, actors, attack_surface


def _tb_answer(name, q, state):
    actor = (state.get("actor") or {}).get("name") if isinstance(state, dict) else None
    dep = (state.get("dependency") or {}).get("name") if isinstance(state, dict) else None
    if name == "real":
        return 0.1 if actor == "none detected" else 0.95
    if name == "template":
        return "proxy_admin"
    if name == "risk":
        return 2
    if name == "runtime":
        return 0.9 if dep == "@openzeppelin/contracts" else 0.05
    raise AssertionError(name)


def test_trust_boundaries_no_key_is_the_heuristic_run(tmp_path):
    from audit_core.phases.p2_threat_modeling.trust_boundaries import run_trust_boundaries

    repo, actors, surface = _tb_inputs(tmp_path)
    out = run_trust_boundaries(repo, actors, {}, surface, {}, output_dir=_p2(tmp_path)).to_dict()
    _no_jev_keys(out)
    names = [b["name"] for b in out["trustBoundaries"]]
    # #1005: ProxyAdmin maps to the proxy boundary; guardian matches no name.
    assert names == ["Proxy to implementation", "Protocol to @openzeppelin/contracts"]
    assert not (tmp_path / jev.DECISIONS_FILE).exists()


def test_trust_boundaries_model_template_risk_and_runtime(tmp_path):
    from audit_core.phases.p2_threat_modeling.trust_boundaries import run_trust_boundaries

    repo, actors, surface = _tb_inputs(tmp_path)
    with jev.override_transport(StubTransport(_tb_answer)):
        tm = run_trust_boundaries(repo, actors, {}, surface, {}, output_dir=_p2(tmp_path))
    out = tm.to_dict()
    by_name = {b["name"]: b for b in out["trustBoundaries"]}
    proxy = by_name["Proxy to implementation"]
    # guardian (no name match) and ProxyAdmin both land on the proxy boundary.
    assert "Actor: guardian" in proxy["validation"]
    assert proxy["riskLevel"] == "high"
    ids = _decisions(tmp_path)
    assert proxy["jev"]["template"]["jevDecisionId"] in ids
    assert proxy["jev"]["template"]["heuristicValue"] == ""
    # #3511: the placeholder actor is not model-labelled into a boundary.
    assert all("none detected" not in b["validation"] for b in out["trustBoundaries"])
    # #3742: eslint is filtered, recorded with its decision id, not dropped.
    dep_boundaries = [n for n in by_name if n.startswith("Protocol to ")]
    assert dep_boundaries == ["Protocol to @openzeppelin/contracts"]
    filtered = out["jevSuppressed"]["filteredDependencies"]
    assert [f["name"] for f in filtered] == ["eslint"]
    assert filtered[0]["jevDecisionId"] in ids and filtered[0]["heuristicValue"] is False
    assert by_name["Protocol to @openzeppelin/contracts"]["jev"]["runtimeDependency"][
        "heuristicValue"] is True
    _validate_clean(tmp_path, out)


def test_low_confidence_template_keeps_the_substring_answer():
    from audit_core.phases.p2_threat_modeling.trust_boundaries import (
        _boundaries_from_actors,
        actor_questions,
    )

    stub = StubTransport(lambda n, q, s: {
        "type": "choice", "choice": "minter", "confidence": 0.3,
        "probabilities": {"minter": 0.3}} if n == "template" else (0.9 if n == "real" else 1))
    with jev.override_transport(stub):
        res = jev.session(None).ask({"actor": {"name": "owner"}}, actor_questions())
    out = _boundaries_from_actors({"actors": [{"name": "owner"}]}, {0: res.answers})
    assert out[0].name == "Privileged role to configuration"
    assert "template" not in out[0].jev and out[0].jev["riskLevel"]["heuristicValue"] == "medium"
