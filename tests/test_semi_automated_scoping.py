"""Tests for Phase 0B — Semi-Automated Scoping (#541)."""

from __future__ import annotations

import json

from audit_core.models import ScopeConflicts
from audit_core.phases.p0_scoping import semi_automated_scoping as scoping
from audit_core.phases.p0_scoping.semi_automated_scoping import (
    _extract_imports,
    _within_repo,
    detect_scope_conflicts,
    reconcile_dependencies,
    render_scope_conflicts,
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


# ── remapped imports to local out-of-scope files (#2619) ───────────────────


def test_remapped_import_to_local_out_of_scope_file_is_flagged(tmp_path):
    # An in-scope file importing an excluded local file through a Foundry
    # remapping (`@core/=src/core/`, `core/=src/core/`) was classified as an
    # external dependency and silently dropped, so 0B reported zero conflicts
    # for exactly the case it exists to catch — in-scope code importing excluded
    # files. (#2619)
    _write(tmp_path, "remappings.txt", "@core/=src/core/\ncore/=src/core/\n")
    _write(
        tmp_path, "src/Vault.sol",
        'import "@core/Registry.sol";\n'
        'import "core/Config.sol";\n'
        "contract Vault {}\n",
    )
    _write(tmp_path, "src/core/Registry.sol", "contract Registry {}\n")
    _write(tmp_path, "src/core/Config.sol", "contract Config {}\n")
    out_of_scope, boundary = detect_scope_conflicts(tmp_path, ["src/Vault.sol"])
    targets = {c.referencedFile for c in out_of_scope}
    assert targets == {"src/core/Registry.sol", "src/core/Config.sol"}
    assert {b.referencedFile for b in boundary} == targets


def test_remapping_to_dependency_tree_stays_a_dependency(tmp_path):
    # The remapping fix must not turn every remapped import into a conflict: a
    # prefix that lands under lib/ is still an external dependency, reconciled
    # by 0B.2 and never surfaced as "add to in-scope". (#2619)
    _write(tmp_path, "remappings.txt", "solmate/=lib/solmate/src/\n")
    _write(tmp_path, "lib/solmate/src/tokens/ERC20.sol", "contract ERC20 {}\n")
    _write(
        tmp_path, "src/Vault.sol",
        'import "solmate/tokens/ERC20.sol";\ncontract Vault {}\n',
    )
    out_of_scope, _ = detect_scope_conflicts(tmp_path, ["src/Vault.sol"])
    assert out_of_scope == []
    scope = {"dependencies": [{"name": "solmate", "type": "git-submodule"}]}
    recon = reconcile_dependencies(tmp_path, scope, ["src/Vault.sol"])
    assert recon[0].recommendation == "review"


def test_malformed_remappings_degrade_not_raise(tmp_path):
    # A remappings.txt with junk lines must degrade to "no remapping", not raise
    # out of the scoping run. (#2619)
    _write(tmp_path, "remappings.txt", "not-a-remapping\n\n# comment\n")
    _write(
        tmp_path, "src/Vault.sol",
        'import "./Lib.sol";\ncontract Vault {}\n',
    )
    _write(tmp_path, "src/Lib.sol", "library Lib {}\n")
    out_of_scope, _ = detect_scope_conflicts(tmp_path, ["src/Vault.sol"])
    assert {c.referencedFile for c in out_of_scope} == {"src/Lib.sol"}


# ── directory entries in inScope (#2622) ──────────────────────────────────


def test_directory_in_scope_entry_is_scanned(tmp_path):
    # `inScope: ["src/"]` was dropped wholesale by the is_file() gate, so the
    # whole phase was a silent no-op: nothing was scanned and a real conflict
    # (src/ imports the excluded periphery/Helper.sol) reported as zero. (#2622)
    _write(
        tmp_path, "src/Vault.sol",
        'import "./Lib.sol";\n'
        'import "../periphery/Helper.sol";\n'
        "contract Vault {}\n",
    )
    _write(tmp_path, "src/Lib.sol", "library Lib {}\n")
    _write(tmp_path, "periphery/Helper.sol", "library Helper {}\n")
    out_of_scope, _ = detect_scope_conflicts(tmp_path, ["src/"])
    targets = {c.referencedFile for c in out_of_scope}
    assert "periphery/Helper.sol" in targets
    # src/Lib.sol sits *under* the in-scope directory — not a conflict.
    assert "src/Lib.sol" not in targets


def test_directory_in_scope_entry_covers_files_beneath_it(tmp_path):
    # Scope membership was an exact-equality test, so listing the parent
    # directory `src` alongside `src/Vault.sol` still reported `src/Lib.sol` as
    # an out-of-scope conflict the auditor had to dismiss by hand. (#2622)
    _write(
        tmp_path, "src/Vault.sol",
        'import "./Lib.sol";\ncontract Vault {}\n',
    )
    _write(tmp_path, "src/Lib.sol", "library Lib {}\n")
    out_of_scope, boundary = detect_scope_conflicts(
        tmp_path, ["src/Vault.sol", "src"],
    )
    assert out_of_scope == [] and boundary == []


def test_directory_in_scope_entry_feeds_dependency_reconciliation(tmp_path):
    # The same dropped-directory gate blanked 0B.2: a dep imported only from a
    # file reached via a directory scope entry was recommended for exclusion as
    # "not imported by any in-scope file". (#2622)
    _write(
        tmp_path, "src/Vault.sol",
        'import "lib/solmate/src/ERC20.sol";\ncontract Vault {}\n',
    )
    scope = {"dependencies": [{"name": "solmate", "type": "git-submodule"}]}
    recon = reconcile_dependencies(tmp_path, scope, ["src"])
    assert recon[0].recommendation == "review"
    assert recon[0].reason != "not imported by any in-scope file"


# ── relative import into a dependency tree (#2835) ────────────────────────


def test_relative_import_into_lib_is_a_dependency_not_a_conflict(tmp_path):
    # A relative import into lib/ made the two halves of the artefact
    # contradict each other: solmate was reported as an out-of-scope conflict to
    # "add to in-scope" while the dependency reconciliation simultaneously said
    # it was "not imported by any in-scope file" and recommended excluding
    # it. (#2835)
    _write(tmp_path, "lib/solmate/src/ERC20.sol", "contract ERC20 {}\n")
    _write(
        tmp_path, "src/Vault.sol",
        'import "../lib/solmate/src/ERC20.sol";\ncontract Vault {}\n',
    )
    scope = {
        "inScope": ["src/Vault.sol"],
        "dependencies": [{"name": "solmate", "type": "git-submodule"}],
    }
    result = run_semi_automated_scoping(tmp_path, scope)
    assert result.outOfScopeReferenced == []
    assert result.boundarySuggestions == []
    assert result.dependencyReconciliation[0].recommendation == "review"
    assert result.dependencyReconciliation[0].reason != (
        "not imported by any in-scope file"
    )


# ── containment guard vs symlinks (#2848) ────────────────────────────────


def test_within_repo_rejects_symlinked_file_escape(tmp_path):
    # _within_repo blocked `..` and absolute paths textually but never resolved
    # symlinks, so an in-scope entry pointing at a symlink to an out-of-tree
    # file was stat'd and read, leaking its contents into the artefact. (#2848)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.sol").write_text('import "./LEAKED_SECRET.sol";\n')
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "link.sol").symlink_to(outside / "secret.sol")

    assert _within_repo(repo, "src/link.sol") is None
    out_of_scope, boundary = detect_scope_conflicts(repo, ["src/link.sol"])
    assert out_of_scope == [] and boundary == []


def test_within_repo_rejects_symlinked_dir_escape(tmp_path):
    # Same escape through a symlinked *directory* (`src/ext -> /outside`): the
    # in-scope entry `src/ext/secret.sol` resolved out of the repo tree. (#2848)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.sol").write_text('import "./LEAKED_SECRET.sol";\n')
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "ext").symlink_to(outside, target_is_directory=True)

    assert _within_repo(repo, "src/ext/secret.sol") is None
    out_of_scope, _ = detect_scope_conflicts(repo, ["src/ext/secret.sol"])
    assert out_of_scope == []


def test_in_repo_symlink_still_readable(tmp_path):
    # The guard must reject only *escapes*: a symlink that stays inside the repo
    # is legitimate and must still be scanned. (#2848)
    _write(tmp_path, "src/Real.sol", 'import "./Lib.sol";\ncontract Real {}\n')
    _write(tmp_path, "src/Lib.sol", "library Lib {}\n")
    (tmp_path / "src" / "Alias.sol").symlink_to(tmp_path / "src" / "Real.sol")
    assert _within_repo(tmp_path, "src/Alias.sol") is not None
    out_of_scope, _ = detect_scope_conflicts(tmp_path, ["src/Alias.sol"])
    assert {c.referencedFile for c in out_of_scope} == {"src/Lib.sol"}


# ── transitive out-of-scope imports (#2967) ──────────────────────────────


def test_transitive_out_of_scope_imports_are_reported(tmp_path):
    # Conflict detection only walked the imports of in-scope files, so the tail
    # of an out-of-scope subgraph stayed invisible: the auditor pulled Lib.sol
    # into scope, 0C froze a sign-off that still trusted un-reviewed Math.sol,
    # and only a manual re-run of 0B revealed the next level. (#2967)
    _write(tmp_path, "src/Vault.sol", 'import "./Lib.sol";\ncontract Vault {}\n')
    _write(tmp_path, "src/Lib.sol", 'import "./Math.sol";\nlibrary Lib {}\n')
    _write(tmp_path, "src/Math.sol", "library Math {}\n")
    out_of_scope, boundary = detect_scope_conflicts(tmp_path, ["src/Vault.sol"])
    by_target = {c.referencedFile: c for c in out_of_scope}
    assert set(by_target) == {"src/Lib.sol", "src/Math.sol"}
    # A directly-referenced conflict stays distinguishable from a transitive one.
    assert by_target["src/Lib.sol"].note == ""
    assert "transitive (depth 2)" in by_target["src/Math.sol"].note
    assert by_target["src/Math.sol"].referencedBy == ["src/Lib.sol"]
    assert {b.referencedFile for b in boundary} == {"src/Lib.sol", "src/Math.sol"}


def test_transitive_walk_terminates_on_import_cycle(tmp_path):
    # The worklist must be guarded by a visited set — a mutual import between
    # two out-of-scope files must not loop forever. (#2967)
    _write(tmp_path, "src/Vault.sol", 'import "./A.sol";\ncontract Vault {}\n')
    _write(tmp_path, "src/A.sol", 'import "./B.sol";\nlibrary A {}\n')
    _write(tmp_path, "src/B.sol", 'import "./A.sol";\nlibrary B {}\n')
    out_of_scope, _ = detect_scope_conflicts(tmp_path, ["src/Vault.sol"])
    assert {c.referencedFile for c in out_of_scope} == {"src/A.sol", "src/B.sol"}


def test_transitive_walk_stops_at_dependency_boundary(tmp_path):
    # Following the out-of-scope subgraph must not start walking lib/: a
    # dependency imported by an out-of-scope local file is 0B.2's business, not
    # a conflict. (#2967, #2835)
    _write(tmp_path, "src/Vault.sol", 'import "./Lib.sol";\ncontract Vault {}\n')
    _write(
        tmp_path, "src/Lib.sol",
        'import "lib/solmate/src/ERC20.sol";\nlibrary Lib {}\n',
    )
    _write(tmp_path, "lib/solmate/src/ERC20.sol", 'import "./Foo.sol";\n')
    out_of_scope, _ = detect_scope_conflicts(tmp_path, ["src/Vault.sol"])
    assert {c.referencedFile for c in out_of_scope} == {"src/Lib.sol"}


# ── scope-conflicts.json markdown renderer (#3078) ─────────────────────────


def test_scope_conflicts_artefact_renders_markdown(tmp_path):
    # scope-conflicts.json was one of only two p0 artefacts with no renderer, so
    # `render()` returned "" and both the CLI `_emit` and the MCP writer skipped
    # the .md sibling docs/artifacts.md promises — the auditor's scope-boundary
    # evidence shipped JSON-only. (#3078)
    _write(tmp_path, "src/Vault.sol", 'import "./Lib.sol";\ncontract Vault {}\n')
    _write(tmp_path, "src/Lib.sol", "library Lib {}\n")
    result = run_semi_automated_scoping(
        tmp_path,
        {
            "inScope": ["src/Vault.sol"],
            "dependencies": [{"name": "solmate", "type": "git-submodule"}],
        },
    )
    md = render_scope_conflicts(result.to_dict())
    assert md.startswith("# Scope Conflicts")
    assert "## Out-of-Scope References" in md
    assert "## Dependency Reconciliation" in md
    assert "## Boundary Suggestions" in md
    # the actual finding, not just the headings
    assert "`src/Lib.sol`" in md
    assert "solmate" in md


def test_scope_conflicts_render_of_empty_artefact_is_not_blank(tmp_path):
    # A zero-conflict reconciliation must still render: an empty .md reads the
    # same as "0B never ran", and empty is not clean. (#3078)
    md = render_scope_conflicts(ScopeConflicts().to_dict())
    assert "**Out-of-scope references:** 0" in md
    assert "_None._" in md


def test_scope_conflicts_render_tolerates_null_and_malformed_fields():
    # The artefact reaches the renderer straight from json.loads and may be
    # hand-edited: an explicit `null` list or a non-object element must degrade
    # to an empty table rather than raise out of the render. (#3078)
    md = render_scope_conflicts({
        "outOfScopeReferenced": None,
        "dependencyReconciliation": ["not-an-object"],
        "boundarySuggestions": {"not": "a list"},
        "notes": None,
    })
    assert "**Out-of-scope references:** 0" in md
    assert "**Boundary suggestions:** 0" in md
    assert "Notes" not in md


def test_scope_conflicts_render_escapes_pipes_in_cells():
    # A suggestion or note carrying `|` or a newline would end the cell early
    # and shatter the GFM row, silently dropping columns from the rendered
    # conflict table. (#3078)
    md = render_scope_conflicts({
        "outOfScopeReferenced": [{
            "referencedFile": "src/A.sol",
            "referencedBy": ["src/Vault.sol"],
            "suggestion": "add to in-scope | or justify",
            "note": "line one\nline two",
        }],
    })
    row = [ln for ln in md.splitlines() if "src/A.sol" in ln][0]
    assert row.count("|") - row.count("\\|") == 5  # 4 cells → 5 delimiters
    assert "line one line two" in row


# ── bounded, single-pass source reads (#3084) ──────────────────────────────


def test_source_read_is_capped(tmp_path, monkeypatch):
    # Every in-scope file was read whole with no size cap, then walked one
    # character at a time by `_strip_comments`: an `inScope` entry that
    # accidentally names a huge generated/flattened .sol (a bounty supplies
    # scope.json) stalled the phase on a multi-GB intermediate. The read is now
    # bounded the way the sibling target_profile bounds the same input. (#3084)
    monkeypatch.setattr(scoping, "_MAX_READ_BYTES", 64)
    _write(
        tmp_path, "src/Vault.sol",
        'import "./Near.sol";\n'
        + "// padding\n" * 200
        + 'import "./Far.sol";\ncontract Vault {}\n',
    )
    _write(tmp_path, "src/Near.sol", "library Near {}\n")
    _write(tmp_path, "src/Far.sol", "library Far {}\n")
    out_of_scope, _ = detect_scope_conflicts(tmp_path, ["src/Vault.sol"])
    # the header import is still seen; nothing past the cap was ever read
    assert {c.referencedFile for c in out_of_scope} == {"src/Near.sol"}


def test_each_source_file_is_read_once_per_run(tmp_path):
    # 0B.1 and 0B.2 each read + comment-stripped the whole in-scope set
    # independently, paying the per-character strip twice for identical results.
    # One shared import pass now serves both halves of the artefact. (#3084)
    reads = []
    real_read = scoping._read_source

    def _counting_read(repo, rel):
        reads.append(rel)
        return real_read(repo, rel)

    _write(
        tmp_path, "src/Vault.sol",
        'import "./Lib.sol";\n'
        'import "lib/solmate/src/ERC20.sol";\ncontract Vault {}\n',
    )
    _write(tmp_path, "src/Lib.sol", "library Lib {}\n")
    _write(tmp_path, "lib/solmate/src/ERC20.sol", "contract ERC20 {}\n")
    scoping._read_source = _counting_read
    try:
        result = run_semi_automated_scoping(
            tmp_path,
            {
                "inScope": ["src/Vault.sol"],
                "dependencies": [{"name": "solmate", "type": "git-submodule"}],
            },
        )
    finally:
        scoping._read_source = real_read
    assert len(reads) == len(set(reads))
    assert reads.count("src/Vault.sol") == 1
    # the shared pass must not cost the artefact any signal
    assert {c.referencedFile for c in result.outOfScopeReferenced} == {"src/Lib.sol"}
    assert result.dependencyReconciliation[0].recommendation == "review"


# ── notes: "empty ≠ clean" for 0B itself (#3699) ─────────────────────────


def test_notes_explains_a_vendored_dependency_only_result(tmp_path):
    """Three empty lists used to ship with an empty ``notes``.

    In-scope code that imports only vendored dependencies produces no 0B.1
    conflict by design, and no 0B.2 row either when ``scope.dependencies`` is
    empty. The artefact was then byte-identical to a genuinely clean
    reconciliation, so an auditor read "0 conflicts" where the honest answer was
    "these dependencies were reconciled by neither half". (#3699)
    """
    _write(
        tmp_path, "src/Vault.sol",
        'import "@openzeppelin/contracts/access/Ownable.sol";\n'
        'import "./Lib.sol";\ncontract Vault {}\n',
    )
    _write(tmp_path, "src/Lib.sol", "library Lib {}\n")
    scope = {
        "inScope": ["src/Vault.sol", "src/Lib.sol"],
        "outOfScope": ["vendor/openzeppelin/contracts/access/Ownable.sol"],
        "dependencies": [],
    }
    result = run_semi_automated_scoping(tmp_path, scope)

    # the classification itself is unchanged: a dependency import is not a conflict
    assert result.outOfScopeReferenced == []
    assert result.dependencyReconciliation == []
    assert result.boundarySuggestions == []

    assert "@openzeppelin/contracts" in result.notes
    assert "scope.dependencies is empty" in result.notes
    assert "2 in-scope source files" in result.notes


def test_notes_reports_a_scope_that_resolved_to_no_file(tmp_path):
    """``inScope`` naming paths that do not exist read as a clean scope. (#3699)"""
    result = run_semi_automated_scoping(
        tmp_path, {"inScope": ["contracts/Vault.sol", "contracts/Lib.sol"]},
    )
    assert result.outOfScopeReferenced == []
    assert "Scanned 0 in-scope source files" in result.notes
    assert "listed 2 entries" in result.notes


def test_notes_do_not_claim_a_dependency_gap_when_deps_are_reconciled(tmp_path):
    """The dependency-gap sentence is conditional on 0B.2 having no input. (#3699)"""
    _write(tmp_path, "lib/solmate/src/ERC20.sol", "contract ERC20 {}\n")
    _write(
        tmp_path, "src/Vault.sol",
        'import "lib/solmate/src/ERC20.sol";\ncontract Vault {}\n',
    )
    result = run_semi_automated_scoping(
        tmp_path,
        {
            "inScope": ["src/Vault.sol"],
            "dependencies": [{"name": "solmate", "type": "git-submodule"}],
        },
    )
    assert result.dependencyReconciliation
    assert "scope.dependencies is empty" not in result.notes
    assert "lib" in result.notes
