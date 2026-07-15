"""Tests for Phase 0B — Semi-Automated Scoping (#541)."""

from __future__ import annotations

import json

from audit_core.models import ScopeConflicts
from audit_core.phases.p0_scoping.semi_automated_scoping import (
    _extract_imports,
    _within_repo,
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


def _write(tmp_path, rel, text):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


# ── 🟠 Medium — _is_dependency_path: bare Foundry remappings ────────────────


def test_bare_remapping_not_flagged_as_conflict(tmp_path):
    """M1-A: a bare Foundry remapping (`solmate/…`) that isn't a repo file must
    not be surfaced as an out-of-scope conflict."""
    _write(
        tmp_path, "src/Vault.sol",
        'import "solmate/tokens/ERC20.sol";\ncontract Vault {}\n',
    )
    out_of_scope, _ = detect_scope_conflicts(tmp_path, ["src/Vault.sol"])
    assert out_of_scope == []


def test_bare_remapping_dep_recommendation_not_inverted(tmp_path):
    """M1-B: a declared dep imported via a bare remapping is `review`, not the
    inverted `exclude`."""
    _write(
        tmp_path, "src/Vault.sol",
        'import "solmate/tokens/ERC20.sol";\ncontract Vault {}\n',
    )
    scope = {"dependencies": [{"name": "solmate", "type": "git-submodule"}]}
    recon = reconcile_dependencies(tmp_path, scope, ["src/Vault.sol"])
    assert recon[0].recommendation == "review"
    assert recon[0].reason != "not imported by any in-scope file"


def test_local_out_of_scope_lib_is_flagged(tmp_path):
    """M2: an in-scope file importing a *local* out-of-scope `src/lib/Math.sol`
    (non-relative, exists on disk) is a conflict — not silently dropped as a dep."""
    _write(
        tmp_path, "src/App.sol",
        'import "src/lib/Math.sol";\ncontract App {}\n',
    )
    _write(tmp_path, "src/lib/Math.sol", "library Math {}\n")
    out_of_scope, boundary = detect_scope_conflicts(tmp_path, ["src/App.sol"])
    targets = {c.referencedFile for c in out_of_scope}
    assert "src/lib/Math.sol" in targets
    assert any(c.referencedFile == "src/lib/Math.sol" for c in boundary)


# ── 🟠 Medium — malformed scope.json robustness ────────────────────────────


def test_reconcile_null_dep_name_no_crash(tmp_path):
    scope = {"dependencies": [{"name": None}, {"name": 123}, {"type": "npm"}]}
    recon = reconcile_dependencies(tmp_path, scope, [])
    # All entries survive without a TypeError; names coerce to "".
    assert all(r.recommendation == "exclude" for r in recon)


def test_non_dict_scope_no_crash(tmp_path):
    # A top-level list scope must degrade, not raise AttributeError.
    result = run_semi_automated_scoping(tmp_path, [])
    assert isinstance(result, ScopeConflicts)
    assert reconcile_dependencies(tmp_path, [], []) == []


def test_non_list_inscope_and_deps_no_crash(tmp_path):
    result = run_semi_automated_scoping(
        tmp_path, {"inScope": "src/Vault.sol", "dependencies": {"x": 1}},
    )
    assert isinstance(result, ScopeConflicts)
    assert result.outOfScopeReferenced == []


# ── 🟡 Low — path normalization ────────────────────────────────────────────


def test_noncanonical_in_scope_entry_no_false_conflict(tmp_path):
    """L1: a `./`-prefixed / doubled-slash in-scope entry must still match the
    normalized import target rather than being reported out-of-scope."""
    _write(
        tmp_path, "src/Vault.sol",
        'import "./Lib.sol";\ncontract Vault {}\n',
    )
    _write(tmp_path, "src/Lib.sol", "library Lib {}\n")
    out_of_scope, _ = detect_scope_conflicts(
        tmp_path, ["src/Vault.sol", "./src/Lib.sol"],
    )
    assert out_of_scope == []
    out_of_scope2, _ = detect_scope_conflicts(
        tmp_path, ["src/Vault.sol", "src//Lib.sol"],
    )
    assert out_of_scope2 == []


# ── 🟡 Low — currentScope / recommendation reachability ────────────────────


def test_referenced_dep_out_of_scope_recommends_include(tmp_path):
    """L2: a dep imported by in-scope code but listed out-of-scope → currentScope
    'out-of-scope' and recommendation 'include' (both previously unreachable)."""
    _write(
        tmp_path, "src/Vault.sol",
        'import "lib/solmate/src/ERC20.sol";\ncontract Vault {}\n',
    )
    scope = {
        "dependencies": [{"name": "solmate", "type": "git-submodule"}],
        "outOfScope": ["lib/solmate"],
    }
    recon = reconcile_dependencies(tmp_path, scope, ["src/Vault.sol"])
    assert recon[0].currentScope == "out-of-scope"
    assert recon[0].recommendation == "include"


def test_dep_files_in_scope_marked_in_scope(tmp_path):
    """L2: a dep whose files appear in the in-scope list → currentScope 'in-scope'."""
    _write(tmp_path, "lib/solmate/src/ERC20.sol", "contract ERC20 {}\n")
    scope = {"dependencies": [{"name": "solmate", "type": "git-submodule"}]}
    recon = reconcile_dependencies(
        tmp_path, scope, ["lib/solmate/src/ERC20.sol"],
    )
    assert recon[0].currentScope == "in-scope"


def test_dep_path_guessed_and_honored(tmp_path):
    """L2: npm path is guessed under node_modules/, and an explicit path wins."""
    scope = {"dependencies": [
        {"name": "foo", "type": "npm"},
        {"name": "bar", "type": "git-submodule", "path": "vendor/bar"},
    ]}
    recon = reconcile_dependencies(tmp_path, scope, [])
    by_name = {r.name: r for r in recon}
    assert by_name["foo"].path == "node_modules/foo"
    assert by_name["bar"].path == "vendor/bar"


# ── 🟡 Low — import extraction (comments, star-as) ─────────────────────────


def test_star_as_import_extracted():
    imports = _extract_imports('import * as ERC20 from "solmate/tokens/ERC20.sol";')
    assert imports == ["solmate/tokens/ERC20.sol"]


def test_imports_inside_comments_ignored(tmp_path):
    _write(
        tmp_path, "src/Vault.sol",
        '// import "./Evil.sol";\n'
        '/* import "./Evil2.sol"; */\n'
        'import "./Real.sol";\n'
        'contract Vault {}\n',
    )
    out_of_scope, _ = detect_scope_conflicts(tmp_path, ["src/Vault.sol"])
    targets = {c.referencedFile for c in out_of_scope}
    assert "src/Real.sol" in targets
    assert "src/Evil.sol" not in targets
    assert "src/Evil2.sol" not in targets


def test_import_path_with_double_slash_preserved():
    # The comment stripper must not treat `//` inside a string literal as a comment.
    imports = _extract_imports('import "src//Lib.sol";')
    assert imports == ["src//Lib.sol"]


# ── 🟡 Low — containment guard ─────────────────────────────────────────────


def test_within_repo_rejects_escaping_paths(tmp_path):
    assert _within_repo(tmp_path, "../secret") is None
    assert _within_repo(tmp_path, "/etc/passwd") is None
    assert _within_repo(tmp_path, "a/../../secret") is None
    assert _within_repo(tmp_path, "src/Lib.sol") is not None


def test_escaping_in_scope_entry_does_not_crash(tmp_path):
    out_of_scope, boundary = detect_scope_conflicts(tmp_path, ["../outside.sol"])
    assert out_of_scope == [] and boundary == []


# ── 🟡 Low — redundant summary write / skip_tools no-op ────────────────────


def test_raw_summary_is_digest_not_json(tmp_path):
    scope = {"inScope": ["src/Vault.sol"]}
    _write(tmp_path, "src/Vault.sol", 'import "./Lib.sol";\ncontract Vault {}\n')
    run_semi_automated_scoping(tmp_path, scope, output_dir=tmp_path)
    summary = (tmp_path / "raw" / "scope-conflicts-summary.txt").read_text()
    # It is a human-readable digest, not a re-write of the JSON artefact.
    assert summary.startswith("Phase 0B")
    assert not summary.lstrip().startswith("{")


def test_skip_tools_is_noop(tmp_path):
    scope = {"inScope": ["src/Vault.sol"]}
    _write(tmp_path, "src/Vault.sol", 'import "./Lib.sol";\ncontract Vault {}\n')
    with_skip = run_semi_automated_scoping(tmp_path, scope, skip_tools=True)
    without = run_semi_automated_scoping(tmp_path, scope, skip_tools=False)
    assert with_skip.to_dict() == without.to_dict()
    assert with_skip.outOfScopeReferenced
