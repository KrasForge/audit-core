"""Jev 3.3: drop out-of-scope findings by the shared per-file target-code Noul (#3748)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.jev_questions import IN_SCOPE_FILE
from audit_core.phases.p3_automated_triage._sa_merge import (
    drop_out_of_scope_findings,
    jev_scope_beside,
    merge_into,
)

SRC = "pragma solidity ^0.8.20;\ncontract C { function f() external {} }\n"


def _tree(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "target"
    for rel in ("test/Core.sol", "lib/forge-std/Test.sol", "src/Vault.sol"):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(SRC)
    sa_path = tmp_path / "target-audit-output" / "p3_automated_triage" / "static-analysis.json"
    sa_path.parent.mkdir(parents=True)
    return repo, sa_path


def _data() -> dict:
    return {"runs": [{"tool": "slither", "findings": [
        {"detector": "a", "file": "test/Core.sol", "line": 2},
        {"detector": "b", "file": "lib/forge-std/Test.sol", "line": 2},
        {"detector": "c", "file": "src/Vault.sol", "line": 2},
    ]}]}


def _files(d: dict) -> list[str]:
    return [f["file"] for r in d["runs"] for f in r["findings"]]


def _scope_by_path(name, q, state):
    # audited code under test/ and src/, vendored lib/ is not.
    assert q["instructions"] == IN_SCOPE_FILE.instructions
    return 0.05 if state["path"].startswith("lib/") else 0.95


def test_no_key_no_answers_and_unchanged(tmp_path):
    repo, sa_path = _tree(tmp_path)
    assert jev_scope_beside(sa_path, _data(), repo) is None
    base = drop_out_of_scope_findings(_data())
    same = drop_out_of_scope_findings(_data(), jev_scope=None)
    assert base == same and "outOfScopeJev" not in base
    assert "test/Core.sol" not in _files(base)  # #3514 today, without a scope.json


def test_model_keeps_audited_test_dir_and_drops_vendored(tmp_path):
    repo, sa_path = _tree(tmp_path)
    with jev.override_transport(StubTransport(_scope_by_path)):
        answers = jev_scope_beside(sa_path, _data(), repo)
        out = merge_into(None, _data(), jev_scope=answers)
    assert _files(out) == ["test/Core.sol", "src/Vault.sol"]
    rows = out["outOfScopeJev"]
    assert rows["test/Core.sol"]["decision"] == "keep"
    assert rows["test/Core.sol"]["heuristicValue"] != "keep"  # the path rule would drop it
    assert rows["lib/forge-std/Test.sol"]["decision"] == "drop"
    assert out["outOfScopeDropReasons"] == {"jev: not audited target code": 1}
    root = sa_path.parent.parent
    ids = {r["id"] for r in jev.load_decisions(root)}
    assert all(r["jevDecisionId"] in ids for r in rows.values())
    rec = next(r for r in jev.load_decisions(root))
    assert rec["consumer"].startswith("p3_automated_triage/static-analysis.json#outOfScopeJev")


def test_shared_request_hits_the_p0_cache(tmp_path):
    from audit_core.jev_questions import in_scope_file_request

    repo, sa_path = _tree(tmp_path)
    stub = StubTransport(_scope_by_path)
    with jev.override_transport(stub):
        # p0 asks first, from the same audit-output root.
        s, q = in_scope_file_request(repo, "src/Vault.sol")
        p0 = jev.session(sa_path.parent.parent, phase="p0").ask(s, q, consumer="p0_scoping/scope.json#x")
        n = len(stub.calls)
        answers = jev_scope_beside(sa_path, _data(), repo)
    assert answers["src/Vault.sol"]["jevDecisionId"] == p0.get("inScope").decisionId
    assert len(stub.calls) == n + 2  # only the two files p0 did not ask about
    assert answers["src/Vault.sol"]["probability"] == pytest.approx(0.95)


def test_write_path_keeps_the_model_decision(tmp_path):
    repo, sa_path = _tree(tmp_path)
    with jev.override_transport(StubTransport(_scope_by_path)):
        data = drop_out_of_scope_findings(
            _data(), jev_scope=jev_scope_beside(sa_path, _data(), repo))
    sa_path.write_text(json.dumps(data))
    assert "test/Core.sol" in _files(data)
