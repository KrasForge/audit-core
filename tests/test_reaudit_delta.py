"""Tests for diff-aware / incremental re-audit mode (#1300)."""

from __future__ import annotations

from audit_core.reaudit_delta import (
    diff_findings,
    import_edges,
    reverse_dependency_closure,
    run_reaudit_delta,
)

# ── reverse-dependency closure ──────────────────────────────────────────────

class TestImportEdges:
    def test_resolves_relative_imports(self):
        sources = {
            "src/A.sol": 'import "./B.sol";\ncontract A {}',
            "src/B.sol": 'import "../lib/C.sol";\ncontract B {}',
            "lib/C.sol": "contract C {}",
        }
        edges = import_edges(sources)
        assert edges["src/A.sol"] == {"src/B.sol"}
        assert edges["src/B.sol"] == {"lib/C.sol"}
        assert edges["lib/C.sol"] == set()

    def test_named_and_star_imports(self):
        sources = {
            "src/A.sol": 'import {X} from "./B.sol";\nimport * as Y from "./D.sol";',
            "src/B.sol": "contract B {}",
            "src/D.sol": "contract D {}",
        }
        assert import_edges(sources)["src/A.sol"] == {"src/B.sol", "src/D.sol"}

    def test_external_imports_ignored(self):
        sources = {"src/A.sol": 'import "@openzeppelin/token/ERC20.sol";'}
        assert import_edges(sources)["src/A.sol"] == set()

    def test_legacy_aliased_import(self):
        # `import "./B.sol" as ERC20;` puts the alias AFTER the path; it must
        # still register A as an importer of B, or a PR touching B silently skips
        # re-scanning its caller A.
        sources = {
            "src/A.sol": 'import "./B.sol" as ERC20;',
            "src/B.sol": "contract B {}",
        }
        assert import_edges(sources)["src/A.sol"] == {"src/B.sol"}
        assert set(reverse_dependency_closure(["src/B.sol"], sources)) == {
            "src/A.sol", "src/B.sol"}


class TestReverseDependencyClosure:
    def test_widens_to_transitive_callers(self):
        # C <- B <- A  (A imports B imports C); a change to C pulls in B and A.
        sources = {
            "src/A.sol": 'import "./B.sol";',
            "src/B.sol": 'import "./C.sol";',
            "src/C.sol": "contract C {}",
            "src/D.sol": "contract D {}",  # unrelated
        }
        closure = reverse_dependency_closure(["src/C.sol"], sources)
        assert closure == ["src/A.sol", "src/B.sol", "src/C.sol"]

    def test_leaf_change_only_itself(self):
        sources = {
            "src/A.sol": 'import "./B.sol";',
            "src/B.sol": "contract B {}",
        }
        # A imports B; changing A (a leaf, nobody imports it) stays just A.
        assert reverse_dependency_closure(["src/A.sol"], sources) == ["src/A.sol"]

    def test_changed_non_source_carried_through(self):
        assert reverse_dependency_closure(["src/X.sol"], {}) == ["src/X.sol"]

    def test_no_cycle_infinite_loop(self):
        sources = {
            "src/A.sol": 'import "./B.sol";',
            "src/B.sol": 'import "./A.sol";',
        }
        assert reverse_dependency_closure(["src/A.sol"], sources) == [
            "src/A.sol", "src/B.sol",
        ]


# ── findings delta ──────────────────────────────────────────────────────────

class TestDiffFindings:
    def test_new_finding(self):
        d = diff_findings([], [{"id": "H-01", "status": "open", "severity": "high"}])
        assert d["new"] == ["H-01"]
        assert d["counts"]["new"] == 1

    def test_still_open_unchanged(self):
        f = [{"id": "H-01", "status": "open", "severity": "high"}]
        d = diff_findings(f, f)
        assert d["stillOpen"] == ["H-01"]
        assert d["new"] == []
        assert d["changed"] == []

    def test_newly_fixed_by_status(self):
        base = [{"id": "H-01", "status": "open", "severity": "high"}]
        cur = [{"id": "H-01", "status": "fixed", "severity": "high"}]
        d = diff_findings(base, cur)
        assert d["newlyFixed"] == ["H-01"]
        assert d["changed"] == []

    def test_newly_fixed_when_absent(self):
        base = [{"id": "H-01", "status": "open", "severity": "high"}]
        d = diff_findings(base, [])
        assert d["newlyFixed"] == ["H-01"]

    def test_changed_severity(self):
        base = [{"id": "H-01", "status": "open", "severity": "medium"}]
        cur = [{"id": "H-01", "status": "open", "severity": "high"}]
        d = diff_findings(base, cur)
        assert d["changed"] == [{
            "id": "H-01",
            "from": {"status": "open", "severity": "medium"},
            "to": {"status": "open", "severity": "high"},
        }]

    def test_reopened_is_changed(self):
        base = [{"id": "H-01", "status": "fixed", "severity": "high"}]
        cur = [{"id": "H-01", "status": "open", "severity": "high"}]
        d = diff_findings(base, cur)
        assert d["changed"][0]["id"] == "H-01"
        assert d["stillOpen"] == []
        assert d["newlyFixed"] == []

    def test_closed_unchanged_carried_forward(self):
        f = [{"id": "H-01", "status": "fixed", "severity": "high"}]
        d = diff_findings(f, f)
        assert d["carriedForward"] == ["H-01"]
        assert d["stillOpen"] == []

    def test_findingid_key_tolerated(self):
        base = [{"findingId": "H-01", "status": "open"}]
        cur = [{"findingId": "H-01", "status": "fixed"}]
        assert diff_findings(base, cur)["newlyFixed"] == ["H-01"]

    def test_unknown_status_treated_open(self):
        base = [{"id": "H-01", "status": "confirmed", "severity": "high"}]
        cur = [{"id": "H-01", "status": "confirmed", "severity": "high"}]
        assert diff_findings(base, cur)["stillOpen"] == ["H-01"]

    def test_candidate_only_finding_is_counted(self):
        # A candidate-only finding (candidateId, no id/findingId) must still get
        # an identity — previously it resolved to "" and was dropped from every
        # bucket, silently under-counting the re-audit.
        cur = [{"candidateId": "C-7", "status": "open", "severity": "critical"}]
        d = diff_findings([], cur)
        assert d["new"] == ["C-7"]
        assert d["counts"]["new"] == 1

    def test_candidate_only_matches_across_runs(self):
        # Same candidate id in both runs joins, rather than looking like a
        # newly-fixed baseline finding plus an unrelated new one.
        f = [{"candidateId": "C-7", "status": "open", "severity": "high"}]
        d = diff_findings(f, f)
        assert d["stillOpen"] == ["C-7"]
        assert d["new"] == [] and d["newlyFixed"] == []

    def test_id_precedence_matches_pipeline(self):
        # findingId wins over id (canonical_finding_id precedence), so the delta
        # joins on the same identity the rest of the pipeline uses.
        base = [{"findingId": "F-1", "id": "X", "status": "open"}]
        cur = [{"findingId": "F-1", "id": "Y", "status": "fixed"}]
        assert diff_findings(base, cur)["newlyFixed"] == ["F-1"]


# ── orchestrator ────────────────────────────────────────────────────────────

class TestRunReauditDelta:
    def test_assembles_scope_and_delta(self):
        sources = {
            "src/A.sol": 'import "./B.sol";',
            "src/B.sol": "contract B {}",
        }
        art = run_reaudit_delta(
            [{"id": "H-01", "status": "open", "severity": "high"}],
            [
                {"id": "H-01", "status": "fixed", "severity": "high"},
                {"id": "H-02", "status": "open", "severity": "low"},
            ],
            baseline_ref="v1.0.0",
            changed_files=["src/B.sol"],
            sources=sources,
        )
        assert art["scope"]["baselineRef"] == "v1.0.0"
        assert art["scope"]["changedFiles"] == ["src/B.sol"]
        # A imports B, so the closure widens to A.
        assert art["scope"]["reAuditScope"] == ["src/A.sol", "src/B.sol"]
        assert art["scope"]["dependents"] == ["src/A.sol"]
        assert art["newlyFixed"] == ["H-01"]
        assert art["new"] == ["H-02"]

    def test_no_since_scope_is_changed_only(self):
        art = run_reaudit_delta([], [], changed_files=[], sources=None)
        assert art["scope"]["reAuditScope"] == []
        assert art["scope"]["dependents"] == []
        assert art["counts"]["new"] == 0
        assert art["changeDecisions"] == []


# ── per-change decision (#3909) ─────────────────────────────────────────────

class TestChangeDecisions:
    """The p10 docs described a per-change no-op / diff-audit / re-scope
    classifier that did not exist; every default trigger was `re-scope`."""

    def test_out_of_scope_change_and_upgrade(self):
        art = run_reaudit_delta(
            [], [],
            changes=[
                {"change": "Oracle param", "kind": "param-change",
                 "contract": "lib/Unrelated.sol"},
                {"change": "Vault upgrade", "kind": "upgrade",
                 "contract": "src/Vault.sol"},
            ],
            in_scope=["src/"],
        )
        got = [(d["change"], d["action"], d["reAuditPhase"])
               for d in art["changeDecisions"]]
        assert got == [
            ("Oracle param", "no-op", ""),
            ("Vault upgrade", "re-scope", "1"),
        ]
        assert all(d["reason"] for d in art["changeDecisions"])

    def test_in_scope_code_change_is_diff_aware(self):
        sources = {
            "src/A.sol": "contract A {}",
            "src/B.sol": "contract B {}",
        }
        art = run_reaudit_delta(
            [], [], changed_files=["src/B.sol"], sources=sources,
            in_scope=["src/"],
        )
        [d] = art["changeDecisions"]
        assert (d["kind"], d["action"], d["reAuditPhase"]) == (
            "code-change", "diff-aware-audit", "3")

    def test_code_change_reaching_every_in_scope_file_is_full_reaudit(self):
        sources = {
            "src/A.sol": 'import "./B.sol";\ncontract A {}',
            "src/C.sol": 'import "./B.sol";\ncontract C {}',
            "src/B.sol": "contract B {}",
        }
        art = run_reaudit_delta(
            [], [], changed_files=["src/B.sol"], sources=sources,
            in_scope=["src/"],
        )
        assert art["changeDecisions"][0]["action"] == "full-reaudit"

    def test_unknown_scope_never_reads_as_no_op(self):
        from audit_core.reaudit_delta import classify_change
        d = classify_change(
            {"kind": "param-change", "contract": "lib/Unrelated.sol"},
            in_scope=None,
        )
        assert d.action == "re-scope"

    def test_unrecognised_class_is_conservative(self):
        from audit_core.reaudit_delta import classify_change
        d = classify_change({"kind": "mystery", "contract": "src/V.sol"},
                            in_scope=["src/"])
        assert (d.action, d.reAuditPhase) == ("re-scope", "0")

    def test_default_triggers_share_the_classifier_table(self):
        from audit_core.phases.p10_monitoring.automated_monitoring import (
            _default_diff_triggers,
        )
        from audit_core.reaudit_delta import CHANGE_CLASS_ACTIONS
        rows = {t.trigger: (t.action, t.reAuditPhase)
                for t in _default_diff_triggers()}
        assert rows == CHANGE_CLASS_ACTIONS
        assert {a for a, _ in rows.values()} != {"re-scope"}
