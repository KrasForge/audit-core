"""An explicit `scope.inScope` entry outranks the directory-name guess. (#3514)

On a project whose canonical contracts live under `gost/test/` — the path the
sponsor's contest README links — Phase 3 produced 864 findings, 863 of them
anchored to the `make`-generated `build/` duplicate that the same scope.json
lists as `outOfScope`, and **zero** from any of the 64 `*_scan` detectors.
`triage_workflow` then dismissed 1732 of 1732 as "Finding in test/mock file".

Staged to a directory with no `test` segment, the identical detectors yielded
1874 findings and 1019 confirmed leads, including the target's Critical.

`analyzer_exclude_dirs()` took no arguments, so it could not consult the scope
even in principle.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.sol_scope import (
    analyzer_exclude_dirs,
    claimed_segments,
    out_of_scope_finding,
    select_sol_sources,
)

SCOPE = {
    "inScope": ["gost/test/swivel/Swivel.sol", "gost/test/tokens/ZcToken.sol"],
    "outOfScope": ["gost/build/"],
}


class TestClaimedSegments:
    def test_a_traversed_segment_is_claimed(self):
        assert "test" in claimed_segments(SCOPE)

    def test_only_excludable_segments_are_claimed(self):
        # `gost` and `swivel` are not exclusions, so they are not "claims".
        assert claimed_segments(SCOPE) == frozenset({"test"})

    def test_a_bare_directory_entry_claims_itself(self):
        assert "test" in claimed_segments({"inScope": ["gost/test/"]})

    def test_no_scope_claims_nothing(self):
        assert claimed_segments(None) == frozenset()
        assert claimed_segments({}) == frozenset()
        assert claimed_segments({"inScope": []}) == frozenset()

    def test_a_generated_tree_can_never_be_claimed(self):
        # #3306: an inScope entry must not resurrect audit-core's own output,
        # which matches an inScope prefix by substring.
        claimed = claimed_segments({"inScope": ["audit-output/x/A.sol"]})
        assert "audit-output" not in claimed


class TestAnalyzerFlags:
    def test_the_claimed_segment_leaves_the_exclusion_list(self):
        assert "test" in analyzer_exclude_dirs()
        assert "test" not in analyzer_exclude_dirs(SCOPE)

    def test_the_unclaimed_exclusions_stay(self):
        flags = analyzer_exclude_dirs(SCOPE)
        for name in ("node_modules", "mocks", "scripts", "cache"):
            assert name in flags, name

    def test_the_generated_trees_stay_unconditionally(self):
        flags = analyzer_exclude_dirs({"inScope": ["audit-output/a.sol", "test/b.sol"]})
        assert "audit-output" in flags
        assert "scribble" in flags
        assert "test" not in flags

    def test_slither_filter_paths_no_longer_excludes_the_target(self):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _build_filter_paths,
        )
        filters = _build_filter_paths(SCOPE)
        assert "test/" not in filters
        assert "node_modules/" in filters
        # The engagement's own outOfScope entry still applies.
        assert "gost/build/" in filters


class TestTheFindingFilter:
    def test_an_in_scope_finding_survives(self):
        assert out_of_scope_finding("gost/test/swivel/Swivel.sol", SCOPE) == ""

    def test_it_is_still_dropped_without_the_scope(self):
        assert out_of_scope_finding("gost/test/swivel/Swivel.sol") == "test"

    def test_an_unclaimed_segment_is_still_dropped(self):
        assert out_of_scope_finding("gost/mocks/M.sol", SCOPE) == "mocks"

    def test_the_pipeline_output_is_dropped_even_when_named(self):
        scope = {"inScope": ["audit-output/p1_fingerprinting/flat/A.sol"]}
        assert out_of_scope_finding(
            "audit-output/p1_fingerprinting/flat/A.sol", scope) == "audit-output"


class TestTheReportedLayoutEndToEnd:
    """The stated regression test: a real contract under `pkg/test/` listed in
    inScope, plus its generated duplicate under `pkg/build/` listed in
    outOfScope."""

    def _repo(self, tmp_path: Path) -> Path:
        for sub in ("test", "build"):
            d = tmp_path / "pkg" / sub / "foo"
            d.mkdir(parents=True)
            (d / "A.sol").write_text(
                "pragma solidity 0.8.4;\ncontract A { function f() external {} }\n")
        return tmp_path

    def _scope(self):
        return {"inScope": ["pkg/test/foo/A.sol"], "outOfScope": ["pkg/build/"]}

    def test_the_in_scope_file_is_selected(self, tmp_path: Path):
        repo = self._repo(tmp_path)
        sel = select_sol_sources(repo, self._scope())
        assert sel.files == ["pkg/test/foo/A.sol"]

    def test_a_finding_at_the_test_path_is_kept(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage._sa_merge import (
            drop_out_of_scope_findings,
        )
        data = {"runs": [{"tool": "slither", "findings": [
            {"file": "pkg/test/foo/A.sol", "detector": "x"},
            {"file": "pkg/build/foo/A.sol", "detector": "x"},
        ]}]}
        out = drop_out_of_scope_findings(data, self._scope())
        kept = [f["file"] for f in out["runs"][0]["findings"]]
        assert kept == ["pkg/test/foo/A.sol"]

    def test_triage_no_longer_dismisses_it_as_a_test(self):
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            _is_test_file,
        )
        assert _is_test_file("pkg/test/foo/A.sol") is True
        assert _is_test_file("pkg/test/foo/A.sol", self._scope()) is False

    def test_an_out_of_scope_path_is_still_a_test(self):
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            _is_test_file,
        )
        assert _is_test_file("pkg/build/foo/A.sol", self._scope()) is False
        # An unlisted test file keeps the heuristic.
        assert _is_test_file("pkg/test/foo/B.t.sol", self._scope()) is True


class TestScopeBeside:
    def test_it_reads_the_scope_from_the_output_root(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage._sa_merge import scope_beside

        (tmp_path / "p0_scoping").mkdir()
        (tmp_path / "p0_scoping" / "scope.json").write_text('{"inScope": ["a"]}')
        artifact = tmp_path / "p3_automated_triage" / "static-analysis.json"
        assert scope_beside(artifact) == {"inScope": ["a"]}

    def test_a_missing_scope_degrades_to_the_heuristic(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage._sa_merge import scope_beside

        assert scope_beside(tmp_path / "p3" / "static-analysis.json") == {}

    def test_a_malformed_scope_never_raises(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage._sa_merge import scope_beside

        (tmp_path / "p0_scoping").mkdir()
        (tmp_path / "p0_scoping" / "scope.json").write_text("{not json")
        assert scope_beside(tmp_path / "p3" / "x.json") == {}


class TestSlitherAnalysingNothingIsNotClean:
    """"Analysed nothing" and "found nothing" have to be distinguishable, or
    every downstream consumer reads a broken run as a clean target. (#3514)"""

    def _row(self, stdout: str, findings=()):
        from audit_core.models import StaticAnalysisRun
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _mark_if_nothing_compiled,
        )

        class _Result:
            def __init__(self, out):
                self.stdout = out
                self.stderr = ""

        row = StaticAnalysisRun(tool="slither", status="ok",
                                findings=list(findings))
        _mark_if_nothing_compiled(row, _Result(stdout), ["test/"])
        return row

    def test_zero_contracts_is_recorded_as_errored(self):
        row = self._row("No contract was analyzed, 0 result(s) found")
        assert row.status == "error"
        assert row.error == "slither compiled 0 contracts"
        assert row.analysedTargets == 0

    def test_the_limitation_names_the_filters(self):
        row = self._row("No contract was analyzed")
        assert "UNDECIDED, not clean" in row.coverageLimitation
        assert "test/" in row.coverageLimitation

    def test_a_real_clean_run_is_untouched(self):
        row = self._row("Analyzed 15 contracts, 0 result(s) found")
        assert row.status == "ok"
        assert row.coverageLimitation == ""

    def test_a_run_with_findings_is_untouched(self):
        row = self._row("No contract was analyzed", findings=[object()])
        assert row.status == "ok"
