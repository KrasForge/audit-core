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
        # Names the mechanism rather than the symptom: "slither compiled 0
        # contracts" reads as true of a detector crash too, and did. (#3701)
        assert row.error == "crytic-compile produced an empty compilation unit"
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


class TestAnnotatedScopeEntries3723:
    """An engagement writes its scope for a human, and every matcher tested the
    WHOLE entry as a substring of the path.

    On the reported run all 8 `outOfScope` entries carried a ` -- rationale`
    suffix, 5 of them naming a real file, so the post-filter matched none of
    them: `outOfScopeFindingsDropped` read 0 while 67 of 174 findings (38%)
    were about `contracts/flux.sol`, `dam.sol`, `market.sol` and
    `marketV2.sol`. (#3723)
    """

    SCOPE = {
        "inScope": [
            "contracts/fluxL2.sol",
            "contracts/arbiFlux.sol",
            "contracts/lockquidity.sol",
        ],
        "outOfScope": [
            "contracts/flux.sol -- FluxToken, Ethereum L1 counterpart; not one "
            "of the 3 in-scope Arbitrum addresses",
            "contracts/market.sol (DatamineTimRewards) -- pragma ^0.8.0. "
            "DECISIVE: the in-scope addresses are verified as solc 0.6.9",
            "inlined OpenZeppelin / ERC-777 / SafeMath / Address library code "
            "-- program excludes vulnerabilities in imported contracts",
        ],
    }

    def test_the_annotated_entry_reduces_to_its_path(self):
        from audit_core.sol_scope import scope_path_needles

        assert scope_path_needles(self.SCOPE["outOfScope"])[:2] == [
            "contracts/flux.sol", "contracts/market.sol",
        ]

    def test_an_annotated_exclusion_now_drops_the_finding(self):
        assert "outOfScope" in out_of_scope_finding(
            "contracts/flux.sol", self.SCOPE)
        assert "outOfScope" in out_of_scope_finding(
            "contracts/market.sol", self.SCOPE)

    def test_the_in_scope_findings_survive(self):
        for name in ("fluxL2", "arbiFlux", "lockquidity"):
            assert out_of_scope_finding(f"contracts/{name}.sol", self.SCOPE) == ""

    def test_a_sibling_named_in_neither_list_is_dropped(self):
        # `contracts/dam.sol` sits beside the audited contracts, is absent from
        # inScope, and no directory-name guess can see it. This is the rule
        # `select_sol_sources` always had and this filter never did.
        assert out_of_scope_finding("contracts/dam.sol", self.SCOPE) == (
            "not listed in scope.inScope")

    def test_prose_is_not_read_as_a_path(self):
        from audit_core.sol_scope import names_a_path, scope_path_needles

        # "inlined OpenZeppelin / ERC-777 …" must not become a matcher.
        assert "inlined" in scope_path_needles(self.SCOPE["outOfScope"])
        assert names_a_path("inlined") is False

    def test_a_prose_in_scope_list_never_drops_everything(self):
        # Rather than trade the leak for a blackout.
        assert out_of_scope_finding(
            "contracts/A.sol", {"inScope": ["all contracts in the repo"]}) == ""

    def test_the_match_is_anchored_to_path_segments(self):
        # The #2318 over-match must not come back through the needle.
        assert out_of_scope_finding(
            "contracts/latest.sol", {"outOfScope": ["test -- the suite"]}) == ""

    def test_the_selector_and_the_filter_agree(self, tmp_path: Path):
        (tmp_path / "contracts").mkdir()
        for name in ("fluxL2", "arbiFlux", "lockquidity", "flux", "dam"):
            (tmp_path / "contracts" / f"{name}.sol").write_text(
                "pragma solidity 0.6.9;\ncontract C {}\n")
        selected = set(select_sol_sources(tmp_path, self.SCOPE).files)
        kept = {
            f"contracts/{n}.sol" for n in
            ("fluxL2", "arbiFlux", "lockquidity", "flux", "dam")
            if not out_of_scope_finding(f"contracts/{n}.sol", self.SCOPE)
        }
        assert selected == kept
        assert selected == {
            "contracts/fluxL2.sol", "contracts/arbiFlux.sol",
            "contracts/lockquidity.sol",
        }

    def test_the_write_time_guard_sees_the_annotated_entry_too(self):
        # Second copy of the same backwards substring test. (#3723)
        from audit_core.scope_guard import out_of_scope_references

        hits = out_of_scope_references(
            {"loci": ["contracts/flux.sol"]}, self.SCOPE)
        assert [h["path"] for h in hits] == ["contracts/flux.sol"]


class TestExceptClauseOnAnExclusion3839:
    """#3723 made an annotated exclusion enforceable by reducing the entry to
    its leading path token -- and threw away the half of the annotation that
    NARROWS the exclusion.

    The engagement wrote ``"system-contracts/lib/bitcoin-spv/ (except
    ValidateSPV.sol and BTCUtils.sol, which are linked into the deployed
    Bridge)"`` and listed those same two files individually in ``inScope``.
    Both are the Bitcoin SPV proof parsers linked into the deployed Bridge.
    The needle ``system-contracts/lib/bitcoin-spv`` matched them anyway, so
    they were invisible to `select_sol_sources` (no scanner read them), any
    finding about them was dropped by `out_of_scope_finding`, and
    `scope_guard` reported the engagement's own inScope entries as scope
    VIOLATIONS. (#3839)
    """

    SCOPE = {
        "inScope": [
            "system-contracts/src/Bridge.sol",
            "system-contracts/lib/bitcoin-spv/solidity/contracts/BTCUtils.sol",
            "system-contracts/lib/bitcoin-spv/solidity/contracts/ValidateSPV.sol",
        ],
        "outOfScope": [
            "system-contracts/lib/bitcoin-spv/ (except ValidateSPV.sol and "
            "BTCUtils.sol, which are linked into the deployed Bridge)",
        ],
    }
    EXCEPTED = (
        "system-contracts/lib/bitcoin-spv/solidity/contracts/BTCUtils.sol")
    STILL_EXCLUDED = (
        "system-contracts/lib/bitcoin-spv/solidity/contracts/CheckBitcoinSigs.sol")

    def test_the_excepted_file_is_not_out_of_scope(self):
        assert out_of_scope_finding(self.EXCEPTED, self.SCOPE) == ""

    def test_the_rest_of_the_excluded_tree_stays_excluded(self):
        assert "outOfScope" in out_of_scope_finding(
            self.STILL_EXCLUDED, self.SCOPE)

    def test_the_selector_reads_the_excepted_file(self, tmp_path: Path):
        d = tmp_path / "system-contracts/lib/bitcoin-spv/solidity/contracts"
        d.mkdir(parents=True)
        for name in ("BTCUtils", "ValidateSPV", "CheckBitcoinSigs"):
            (d / f"{name}.sol").write_text("pragma solidity 0.8.0;\ncontract C {}\n")
        src = tmp_path / "system-contracts/src"
        src.mkdir(parents=True)
        (src / "Bridge.sol").write_text("pragma solidity 0.8.0;\ncontract B {}\n")
        assert set(select_sol_sources(tmp_path, self.SCOPE).files) == {
            "system-contracts/src/Bridge.sol",
            "system-contracts/lib/bitcoin-spv/solidity/contracts/BTCUtils.sol",
            "system-contracts/lib/bitcoin-spv/solidity/contracts/ValidateSPV.sol",
        }

    def test_the_write_time_guard_does_not_flag_the_excepted_file(self):
        from audit_core.scope_guard import out_of_scope_references

        hits = out_of_scope_references(
            {"scope": {"contracts": [self.EXCEPTED, self.STILL_EXCLUDED]}},
            self.SCOPE)
        assert [h["path"] for h in hits] == [self.STILL_EXCLUDED]

    def test_a_locator_form_is_excepted_too(self):
        from audit_core.scope_guard import out_of_scope_references

        assert out_of_scope_references(
            {"loci": [f"{self.EXCEPTED}:120-140"]}, self.SCOPE) == []

    def test_prose_in_the_clause_re_includes_nothing(self):
        from audit_core.sol_scope import scope_excepts_path

        # "which are linked into the deployed Bridge" names no file, so no word
        # of it may become a matcher.
        assert scope_excepts_path(
            self.SCOPE["outOfScope"],
            "system-contracts/lib/bitcoin-spv/solidity/Bridge.sol") is False

    def test_only_a_literal_except_parenthetical_is_read(self):
        # #3723's own case: "(DatamineTimRewards)" is annotation, not scope, and
        # must keep being ignored rather than re-including anything.
        scope = {"outOfScope": [
            "contracts/market.sol (DatamineTimRewards) -- pragma ^0.8.0"]}
        assert "outOfScope" in out_of_scope_finding("contracts/market.sol", scope)

    def test_an_exception_belongs_to_its_own_entry(self):
        # `(except Token.sol)` on one vendored tree must not resurrect a
        # same-named file under a different exclusion.
        scope = {"outOfScope": [
            "vendor/a/ (except Token.sol, which is deployed)",
            "vendor/b/",
        ]}
        assert out_of_scope_finding("vendor/a/Token.sol", scope) == ""
        assert "outOfScope" in out_of_scope_finding("vendor/b/Token.sol", scope)


class TestScanAllHonoursTheScope3723:
    """`scan_all.scan_repo` never loaded the scope, so all 64 native detectors
    scanned the whole `contracts/` tree. The docstrings in `sol_scope` and
    `_sa_merge` asserted the opposite -- "route through select_sol_sources and
    were exactly clean" -- which is why the leak was never looked for. (#3723)
    """

    SOURCE = (
        "pragma solidity ^0.8.0;\n"
        "contract C {\n"
        "    address public owner;\n"
        "    function setOwner(address a) external { owner = a; }\n"
        "}\n"
    )

    def _repo(self, tmp_path: Path) -> Path:
        (tmp_path / "contracts").mkdir()
        for name in ("InScopeA", "OutSibling"):
            (tmp_path / "contracts" / f"{name}.sol").write_text(self.SOURCE)
        return tmp_path

    def _scope(self) -> dict:
        return {
            "inScope": ["contracts/InScopeA.sol"],
            "outOfScope": ["contracts/OutSibling.sol -- the L1 counterpart"],
        }

    def test_the_out_of_scope_sibling_is_never_scanned(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.scan_all import scan_repo

        files = {
            f.file
            for _tool, findings in scan_repo(self._repo(tmp_path), self._scope())
            for f in findings
        }
        # `==`, not `<=`: the sibling's findings are gone AND the in-scope
        # file still produces some, so the test cannot pass vacuously.
        assert files == {"contracts/InScopeA.sol"}

    def test_without_a_scope_the_corpus_is_unchanged(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.scan_all import scan_repo

        files = {
            f.file
            for _tool, findings in scan_repo(self._repo(tmp_path))
            for f in findings
        }
        assert files == {"contracts/InScopeA.sol", "contracts/OutSibling.sol"}

    def test_the_docstrings_no_longer_claim_the_detectors_were_clean(self):
        # The false claim is what hid the leak; it is corrected in place, so
        # the correction must stay attached to the issue.
        from audit_core import sol_scope
        from audit_core.phases.p3_automated_triage import _sa_merge

        for doc in (sol_scope.out_of_scope_finding.__doc__,
                    _sa_merge.drop_out_of_scope_findings.__doc__):
            assert "#3723" in doc
            assert "used to claim" in doc or "used to say" in doc


class TestNestedLibPackageNamedInScope:
    """An `inScope` entry through a nested `lib/<pkg>/` wins over the guess.

    The two `lib`/`libs` rules in `_is_excluded_dir` were the only exclusions
    in the module no engagement could answer: the override was expressed as a
    segment NAME (`claimed_segments`), which intersects `_EXCLUDED_SEGMENTS`
    only, and `lib` lives in `_ROOT_ONLY_EXCLUDED`. On a target whose
    verified-source unpack preserved a remapping layout,
    `contracts/*/lib/nft-staking-module/` is first-party code that scope.json
    listed in `inScope`, and `out_of_scope_finding` dropped all 5 files -- the
    NFT-custody base contract of a deployed staking contract among them --
    while `select_sol_sources`, which had the per-path override from the
    start, kept them. (#3306, #3514, #3723)
    """

    #: One tree, both directions: the engagement named the first package and
    #: said nothing about the second.
    OURS = "contracts/X/lib/nft-staking-module/contracts/StakingModuleInternal.sol"
    VENDORED = "contracts/X/lib/openzeppelin-contracts/contracts/utils/Address.sol"
    SCOPE = {"inScope": ["contracts/X/src/VenoStorm.sol", OURS], "outOfScope": []}

    def test_the_named_package_is_kept(self):
        assert out_of_scope_finding(self.OURS, self.SCOPE) == ""

    def test_the_unnamed_package_beside_it_is_still_dropped(self):
        # The claim is as narrow as the evidence. Blanket-un-excluding `lib`
        # would pull every vendored dependency back in, which is #3306 in
        # reverse and strictly worse than the bug it fixes.
        assert out_of_scope_finding(self.VENDORED, self.SCOPE) == (
            "lib/openzeppelin-contracts")

    def test_the_nested_package_heuristic_survives_without_a_scope(self):
        assert out_of_scope_finding(self.OURS) == "lib/nft-staking-module"
        assert out_of_scope_finding(self.VENDORED) == "lib/openzeppelin-contracts"

    def test_a_root_lib_is_still_excluded_unless_named(self):
        assert out_of_scope_finding("lib/forge-std/src/Test.sol", self.SCOPE)

    def test_a_generated_tree_is_not_resurrected_by_naming_it(self):
        # The one exclusion an inScope entry may never override: p1's own
        # flattened copies match an inScope entry by prefix. (#3306)
        gen = "audit-output/p1_fingerprinting/flattened/VenoStorm.sol"
        assert out_of_scope_finding(gen, {"inScope": [gen]}) == "audit-output"

    def test_the_selector_and_the_finding_filter_agree(self, tmp_path: Path):
        """The two rules disagreed on exactly this case while #3723's docstring
        said they "are now one rule [...] by construction"."""
        for rel in (self.OURS, self.VENDORED, "contracts/X/src/VenoStorm.sol",
                    "contracts/X/lib/LibAsset.sol"):
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("contract C {}\n")
        kept = set(select_sol_sources(tmp_path, self.SCOPE).files)
        filtered = {
            rel for rel in (self.OURS, self.VENDORED,
                            "contracts/X/src/VenoStorm.sol",
                            "contracts/X/lib/LibAsset.sol")
            if not out_of_scope_finding(rel, self.SCOPE)
        }
        assert {Path(k).as_posix() for k in kept} == filtered
        assert Path(self.OURS).as_posix() in filtered
        assert Path(self.VENDORED).as_posix() not in filtered
