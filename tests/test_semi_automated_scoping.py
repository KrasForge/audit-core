"""Tests for Phase 0B — Semi-Automated Scoping (#541)."""

from __future__ import annotations

import json

from audit_core.models import ScopeConflicts
from audit_core.phases.p0_scoping.semi_automated_scoping import (
    detect_scope_conflicts,
    reconcile_dependencies,
    run_semi_automated_scoping,
)


def _repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(
        'import "./Lib.sol";\n'
        'import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";\n'
        "contract Vault {}\n"
    )
    (tmp_path / "src" / "Lib.sol").write_text("library Lib {}\n")
    return tmp_path


def test_detects_out_of_scope_reference(tmp_path):
    repo = _repo(tmp_path)
    # Lib.sol is imported by Vault.sol but not in scope.
    out_of_scope, boundary = detect_scope_conflicts(repo, ["src/Vault.sol"])
    targets = {c.referencedFile for c in out_of_scope}
    assert "src/Lib.sol" in targets
    assert any(c.kind == "boundary-suggestion" for c in boundary)


def test_no_conflict_when_all_in_scope(tmp_path):
    repo = _repo(tmp_path)
    out_of_scope, _ = detect_scope_conflicts(
        repo, ["src/Vault.sol", "src/Lib.sol"],
    )
    assert out_of_scope == []


def test_reconcile_dependencies_referenced(tmp_path):
    repo = _repo(tmp_path)
    scope = {"dependencies": [
        {"name": "openzeppelin-contracts", "type": "git-submodule"},
        {"name": "unused-dep", "type": "npm"},
    ]}
    recon = reconcile_dependencies(repo, scope, ["src/Vault.sol"])
    by_name = {r.name: r for r in recon}
    assert by_name["openzeppelin-contracts"].recommendation == "review"
    assert by_name["unused-dep"].recommendation == "exclude"


def test_run_orchestrator(tmp_path):
    repo = _repo(tmp_path)
    scope = {
        "inScope": ["src/Vault.sol"],
        "dependencies": [{"name": "openzeppelin-contracts", "type": "git-submodule"}],
    }
    result = run_semi_automated_scoping(repo, scope, output_dir=tmp_path)
    assert isinstance(result, ScopeConflicts)
    assert result.outOfScopeReferenced
    assert result.dependencyReconciliation


def test_run_serialisable(tmp_path):
    result = run_semi_automated_scoping(tmp_path, {"inScope": []})
    text = json.dumps(result.to_dict(), indent=2)
    parsed = json.loads(text)
    assert "outOfScopeReferenced" in parsed
    assert "dependencyReconciliation" in parsed
    assert "boundarySuggestions" in parsed
