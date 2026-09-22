"""Regression tests for ``static-analysis.json`` run-merge semantics. (#3290)

Two coverage-losing bugs motivated the shared helper:

* ``standard_static_analyzers`` wrote a fresh doc containing only its own runs, so
  running it after ``scan_all`` silently discarded all 65 source-level detector
  rows — no error, no ``skippedReason``, and the artefact then read as though only
  the wrapped analyzers had ever run.
* both fold helpers appended unconditionally, so a re-run stacked a duplicate row
  for the same tool instead of refreshing it, double-counting its findings.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage._sa_merge import merge_into, merge_runs


class TestMergeRuns:
    def test_replaces_same_tool_in_place_rather_than_appending(self):
        existing = [{"tool": "slither", "findings": [1]}, {"tool": "aderyn", "findings": [2]}]
        merged = merge_runs(existing, [{"tool": "slither", "findings": [9, 9]}])
        assert len(merged) == 2, "a re-run must refresh, not duplicate"
        assert merged[0]["tool"] == "slither", "position is preserved"
        assert merged[0]["findings"] == [9, 9]
        assert merged[1] == {"tool": "aderyn", "findings": [2]}

    def test_preserves_rows_the_incoming_producer_does_not_own(self):
        detectors = [{"tool": f"scan-{i}", "findings": []} for i in range(65)]
        merged = merge_runs(detectors, [{"tool": "slither", "findings": [1]}])
        assert len(merged) == 66, "the 65 detector rows must survive"
        assert {r["tool"] for r in merged} >= {f"scan-{i}" for i in range(65)}

    def test_appends_unknown_tools_in_incoming_order(self):
        merged = merge_runs([], [{"tool": "b"}, {"tool": "a"}])
        assert [r["tool"] for r in merged] == ["b", "a"]

    def test_unkeyed_row_is_appended_not_dropped(self):
        merged = merge_runs([{"tool": "slither"}], [{"tool": "", "findings": [1]}])
        assert len(merged) == 2, "losing a finding is worse than an unkeyed duplicate"

    def test_repeated_merge_is_idempotent(self):
        incoming = [{"tool": "rounding-scan", "findings": [1]}]
        once = merge_runs([{"tool": "slither"}], incoming)
        twice = merge_runs(once, incoming)
        assert once == twice, "folding the same result twice must not grow the array"

    def test_none_inputs_are_tolerated(self):
        assert merge_runs(None, None) == []
        assert merge_runs(None, [{"tool": "a"}]) == [{"tool": "a"}]

    def test_does_not_mutate_the_caller_s_list(self):
        existing = [{"tool": "slither", "findings": [1]}]
        merge_runs(existing, [{"tool": "slither", "findings": [2]}])
        assert existing == [{"tool": "slither", "findings": [1]}]


class TestMergeInto:
    def test_analyzer_write_does_not_erase_detector_coverage(self):
        """The exact regression: analyzers running after scan_all."""
        after_scan_all = {
            "runs": [{"tool": "stuck-value-scan", "findings": [{"x": 1}]}],
            "notes": "detector notes",
            "degraded": False,
        }
        analyzers = {
            "runs": [{"tool": "slither", "findings": [{"y": 2}]}],
            "notes": "",
            "degraded": False,
        }
        merged = merge_into(after_scan_all, analyzers)
        tools = {r["tool"] for r in merged["runs"]}
        assert tools == {"stuck-value-scan", "slither"}
        assert merged["notes"] == "detector notes", "an empty field must not blank a full one"

    def test_populated_incoming_field_wins(self):
        merged = merge_into({"runs": [], "notes": ""}, {"runs": [], "notes": "fresh"})
        assert merged["notes"] == "fresh"

    def test_degraded_is_or_ed_across_producers(self):
        merged = merge_into({"runs": [], "degraded": True}, {"runs": [], "degraded": False})
        assert merged["degraded"] is True, (
            "a later clean producer does not restore coverage an earlier failed one lost"
        )

    def test_no_existing_doc_returns_incoming(self):
        incoming = {"runs": [{"tool": "a"}], "degraded": False}
        # Plus the derived summary, which every merge now recomputes from the
        # final runs rather than trusting whichever producer wrote it. (#3480)
        assert merge_into(None, incoming) == {
            **incoming, "degradedTools": [], "coverageUnknownTools": 0,
            "outOfScopeFindingsDropped": 0, "outOfScopeDropReasons": {}}

    def test_does_not_mutate_existing(self):
        existing = {"runs": [{"tool": "a"}], "notes": "keep"}
        merge_into(existing, {"runs": [{"tool": "b"}], "notes": ""})
        assert existing == {"runs": [{"tool": "a"}], "notes": "keep"}


class TestPreExistingDuplicatesAreCollapsed:
    """An artefact written before this helper can already carry several rows for
    one tool, because the old fold appended unconditionally. Keying only the first
    occurrence would leave the stale copies to be double-counted forever."""

    def test_duplicates_in_existing_are_collapsed(self):
        existing = [
            {"tool": "stuck-value-scan", "findings": [1]},
            {"tool": "codeql", "findings": [2]},
            {"tool": "stuck-value-scan", "findings": [1, 1]},
        ]
        merged = merge_runs(existing, [])
        tools = [r["tool"] for r in merged]
        assert tools == ["stuck-value-scan", "codeql"], tools
        assert merged[0]["findings"] == [1, 1], "the most recent run wins"

    def test_collapsing_preserves_first_position(self):
        existing = [{"tool": "a"}, {"tool": "b"}, {"tool": "a", "findings": [1]}]
        assert [r["tool"] for r in merge_runs(existing, [])] == ["a", "b"]

    def test_findings_are_not_double_counted_after_collapse(self):
        existing = [{"tool": "s", "findings": [1, 2]}, {"tool": "s", "findings": [1, 2]}]
        merged = merge_runs(existing, [])
        assert sum(len(r["findings"]) for r in merged) == 2


# ── #3313: the #3290 fix landed on the CLI only ──────────────────────────────


class TestMcpEntrypointMergesToo:
    """The MCP path is the one CLAUDE.md drives an audit with, and it clobbered.

    ``_cmd_standard_static_analyzers`` merged (#3290); the ``standard_static_analyzers``
    MCP tool kept writing ``result.to_dict()`` wholesale. Run ``scan_all`` or
    ``smtcheck`` first and every one of their rows was written out of existence,
    leaving an artefact shaped exactly like a clean analyzer sweep.
    """

    def test_a_foreign_row_survives_the_analyzer_sweep(self, tmp_path):
        import asyncio
        import json

        from audit_core.mcp_server import standard_static_analyzers

        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "A.sol").write_text(
            "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
            "contract A { uint256 public x; }\n"
        )
        out = tmp_path / "out"
        sa_path = out / "p3_automated_triage" / "static-analysis.json"
        sa_path.parent.mkdir(parents=True)
        sa_path.write_text(json.dumps({
            "runs": [{"tool": "smtchecker", "command": "solc", "pathFilters": [],
                      "findings": [{"detector": "overflow", "severity": "high",
                                    "file": "contracts/A.sol", "line": 3,
                                    "description": "overflow"}],
                      "status": "ok", "error": ""}],
        }))

        asyncio.run(standard_static_analyzers(str(repo), str(out), skip_tools=True))

        after = json.loads(sa_path.read_text())
        rows = {r["tool"]: r for r in after["runs"]}
        assert "smtchecker" in rows, "the analyzer sweep erased a foreign row"
        assert len(rows["smtchecker"]["findings"]) == 1


class TestDegradedToolsIsDerivedFromTheFinalRuns:
    """#3480 — `degradedTools` was written once by `standard_static_analyzers`
    over its own runs. `mythril_analysis`, `smtcheck` and 64 `*_scan` producers
    merge rows in afterwards, so the field named 1 of the 3 tools that errored,
    and a reader who trusted it treated two crashed analyzers' zeros as
    coverage."""

    def _run(self, tool, status, reason="", findings=0):
        return {"tool": tool, "status": status, "returnCode": 1 if status == "error" else 0,
                "findings": [{"detector": "x"}] * findings,
                "skippedReason": reason if status == "skipped" else "",
                "error": reason if status == "error" else ""}

    def test_a_later_producers_error_reaches_the_summary(self):
        # The exact shape: one producer writes the field, two more merge in.
        first = {
            "runs": [self._run("slither", "error", "traceback")],
            "degradedTools": [{"tool": "slither", "status": "error"}],
        }
        merged = merge_into(first, {"runs": [self._run("mythril", "error", "boom")]})
        merged = merge_into(merged, {"runs": [self._run("smtchecker", "error", "no solc")]})
        assert [d["tool"] for d in merged["degradedTools"]] == [
            "slither", "mythril", "smtchecker"]

    def test_it_carries_the_reason_from_either_field(self):
        merged = merge_into(None, {"runs": [
            self._run("mythril", "error", "UNKNOWN, not clean"),
            self._run("codeql", "skipped", "no Solidity extractor"),
        ]})
        by_tool = {d["tool"]: d for d in merged["degradedTools"]}
        assert by_tool["mythril"]["reason"] == "UNKNOWN, not clean"
        assert by_tool["codeql"]["reason"] == "no Solidity extractor"

    def test_skipped_and_error_stay_distinguishable(self):
        # An absent binary is not a crash, and only the crash makes coverage
        # unknown -- so a correctly-skipped tool is visible but not counted.
        merged = merge_into(None, {"runs": [
            self._run("mythril", "error", "boom"),
            self._run("codeql", "skipped", "no extractor"),
            self._run("slither", "ok", findings=3),
        ]})
        assert {d["status"] for d in merged["degradedTools"]} == {"error", "skipped"}
        assert merged["coverageUnknownTools"] == 1

    def test_a_stale_summary_is_replaced_not_merged(self):
        # A producer's own written value must not survive a merge that
        # contradicts it, or the field goes back to being whoever wrote last.
        merged = merge_into(
            {"runs": [self._run("slither", "ok", findings=2)],
             "degradedTools": [{"tool": "ghost", "status": "error"}]},
            {"runs": [self._run("aderyn", "ok", findings=1)]})
        assert merged["degradedTools"] == []
        assert merged["coverageUnknownTools"] == 0

    def test_a_clean_run_reports_an_empty_summary(self):
        merged = merge_into(None, {"runs": [self._run("slither", "ok", findings=5)]})
        assert merged["degradedTools"] == []
        assert merged["coverageUnknownTools"] == 0


class TestOutOfScopeFindingsAreDropped:
    """#3478/#3479 — the 64 native `*_scan` detectors route through `sol_scope`
    and were exactly clean. The wrapped externals each carry their own filtering
    (or none) with different holes: slither filtered mocks but not
    `node_modules` (185), aderyn filtered nothing (60), semgrep filtered nothing
    (70 in `lib/forge-std`), and `custom_pattern_matching` re-scanned p1's own
    flattened copies under `audit-output/` (708). 34% of one run's raw findings
    were about code not under audit."""

    def _run(self, tool, *files):
        return {"tool": tool, "status": "ok", "findings": [
            {"detector": "d", "file": f, "line": 1} for f in files]}

    def test_the_reported_buckets_are_all_dropped(self):
        merged = merge_into(None, {"runs": [
            self._run("slither", "node_modules/@balancer-labs/v2-vault/Vault.sol"),
            self._run("aderyn", "contracts/mocks/MockToken.sol"),
            self._run("semgrep", "lib/forge-std/src/Test.sol"),
            self._run("semgrep-custom",
                      "audit-output/p1_fingerprinting/visualizations/"
                      "flattened/contracts_TempusPool.flat.sol"),
        ]})
        assert merged["outOfScopeFindingsDropped"] == 4
        assert all(not r["findings"] for r in merged["runs"])

    def test_target_source_survives(self):
        merged = merge_into(None, {"runs": [
            self._run("slither", "contracts/TempusPool.sol",
                      "contracts/amm/TempusAMM.sol")]})
        assert merged["outOfScopeFindingsDropped"] == 0
        assert len(merged["runs"][0]["findings"]) == 2

    def test_a_targets_own_nested_lib_is_not_a_vendored_one(self):
        # `contracts/lib/LibAsset.sol` is the target's own library folder;
        # `lib/openzeppelin/contracts/X.sol` is a dependency root. #3306's
        # discrimination has to survive the post-filter too.
        merged = merge_into(None, {"runs": [self._run(
            "slither", "contracts/lib/LibAsset.sol",
            "lib/openzeppelin-contracts/contracts/token/ERC20.sol")]})
        assert [f["file"] for f in merged["runs"][0]["findings"]] == [
            "contracts/lib/LibAsset.sol"]

    def test_the_reasons_are_tallied(self):
        merged = merge_into(None, {"runs": [self._run(
            "slither", "node_modules/a.sol", "node_modules/b.sol",
            "contracts/mocks/c.sol")]})
        assert merged["outOfScopeDropReasons"] == {
            "mocks": 1, "node_modules": 2}

    def test_engagement_level_provenance_is_not_contamination(self):
        # `process_defect_scan` anchors its readiness rows at the artefact that
        # evidences them (#3290) so every row carries a non-empty `file`. Those
        # live under `audit-output/` by construction and are real findings --
        # dropping them would delete signal to fix a reporting problem.
        merged = merge_into(None, {"runs": [self._run(
            "process-defect-scan", "audit-output/p0_scoping/intake.json")]})
        assert merged["outOfScopeFindingsDropped"] == 0
        assert len(merged["runs"][0]["findings"]) == 1

    def test_an_absolute_path_is_still_matched(self):
        merged = merge_into(None, {"runs": [self._run(
            "wake", "/home/u/target/node_modules/dep/A.sol")]})
        assert merged["outOfScopeFindingsDropped"] == 1

    def test_a_malformed_finding_does_not_crash(self):
        merged = merge_into(None, {"runs": [
            {"tool": "x", "status": "ok", "findings": [None, 3, {"file": None}]},
            {"tool": "y", "status": "ok", "findings": "nope"},
            "not-a-run",
        ]})
        assert merged["outOfScopeFindingsDropped"] == 0


class TestTheDropCountSurvivesAReMerge:
    """`drop_out_of_scope_findings` is documented Idempotent, and it is — for
    the findings. For the counters it was destructive: the second application
    saw an already-cleaned artefact, dropped 0, and wrote 0 over the real
    count. Every detector that folds into static-analysis.json re-enters
    `merge_static_analysis`, so on a 103-run phase the recorded number was
    whatever the LAST fold happened to drop. It was 0 by construction on
    essentially every real run, while 128 findings had in fact been dropped.
    (#3652)"""

    @staticmethod
    def _artifact():
        return {"runs": [{"tool": "pyrometer", "findings": [
            {"file": "node_modules/@openzeppelin/x.sol", "line": 1},
            {"file": "contracts/T.sol", "line": 2},
        ]}]}

    def test_the_count_accumulates_across_applications(self):
        from audit_core.phases.p3_automated_triage._sa_merge import (
            drop_out_of_scope_findings,
        )

        first = drop_out_of_scope_findings(self._artifact(), None)
        assert first["outOfScopeFindingsDropped"] == 1
        second = drop_out_of_scope_findings(first, None)
        assert second["outOfScopeFindingsDropped"] == 1, (
            "a re-merge that drops nothing must not erase the real count")

    def test_the_reason_histogram_merges(self):
        from audit_core.phases.p3_automated_triage._sa_merge import (
            drop_out_of_scope_findings,
        )

        data = drop_out_of_scope_findings(self._artifact(), None)
        reasons = dict(data["outOfScopeDropReasons"])
        assert sum(reasons.values()) == 1
        # A second artefact folding in adds to the same histogram.
        data["runs"].append({"tool": "aderyn", "findings": [
            {"file": "node_modules/@openzeppelin/y.sol", "line": 3}]})
        data = drop_out_of_scope_findings(data, None)
        assert data["outOfScopeFindingsDropped"] == 2
        assert sum(data["outOfScopeDropReasons"].values()) == 2

    def test_a_malformed_prior_count_does_not_crash(self):
        from audit_core.phases.p3_automated_triage._sa_merge import (
            drop_out_of_scope_findings,
        )

        for junk in (None, "seven", -3, {}, [1]):
            data = self._artifact()
            data["outOfScopeFindingsDropped"] = junk
            data["outOfScopeDropReasons"] = junk
            assert drop_out_of_scope_findings(
                data, None)["outOfScopeFindingsDropped"] == 1


class TestTheProvenanceAnchorResolves:
    """#3586 added `provenance_path` so a readiness row points at the run's
    REAL output dir, and NEITHER caller passed one — so the
    `audit-output/p0_scoping/intake.json` fallback was the only branch any run
    took. With the sibling output default (#3509) that path resolves to nothing
    from either the repo root or the output root, which is exactly the "answers
    'where did this come from?' with a WRONG answer" the code comments warn
    against. (#3652)"""

    def test_the_row_is_anchored_at_the_supplied_output_dir(self, tmp_path):
        from audit_core.phases.p3_automated_triage.process_defect_scan import (
            scan_repo,
        )

        out = tmp_path / "target-audit-output"
        (tmp_path / "repo").mkdir()
        findings = scan_repo(
            tmp_path / "repo",
            readiness={"items": [{"item": "spec/whitepaper", "passed": False}]},
            output_dir=out,
        )
        anchored = [f for f in findings if f.file]
        assert anchored, "expected at least one readiness provenance row"
        for f in anchored:
            assert not f.file.startswith("audit-output/"), f.file

    def test_both_entrypoints_pass_it(self):
        """The fallback stays for a caller that has no output dir; what must
        not recur is a caller that HAS one and drops it."""
        import inspect

        from audit_core import cli, mcp_server

        for mod in (cli, mcp_server):
            src = inspect.getsource(mod)
            idx = src.find("scan_repo(r, readiness=readiness")
            if idx < 0:
                idx = src.find("scan_repo(repo, readiness=readiness")
            assert idx >= 0, f"{mod.__name__}: call site moved"
            assert "output_dir" in src[idx:idx + 260], (
                f"{mod.__name__} calls process_defect_scan.scan_repo without "
                f"output_dir, so its provenance rows point at a path that does "
                f"not exist")


# ── #3733: the uniform `*-scan` fold appended, so a re-run duplicated its row ──


class TestARerunOfADetectorReplacesItsRow:
    """A detector re-run left BOTH its rows in the artefact.

    Found re-running `conservation-scan` after a mid-run fix: the artefact came
    back with two `conservation-scan` rows, the pre-fix one (0 findings, and a
    `coverageLimitation` asserting why the detector had been silent) sitting
    beside the post-fix one. Every consumer that sums a tool's findings counts
    both, and a reader looking for why the pass was quiet finds the stale
    explanation first. `merge_runs` has replaced by tool since #3290 (CLI) and
    #3313 (MCP), but only on the analyzer sweep -- the ~70 uniform `*-scan`
    detectors fold through `fold_into_static_analysis`, which appends.
    """

    def _repo(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "A.sol").write_text(
            "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
            "contract A { uint256 public x; }\n")
        return repo

    def test_the_cli_fold_replaces_rather_than_appends(self, tmp_path):
        import argparse
        import json

        from audit_core.cli import _fold_scan_into_static_analysis

        repo = self._repo(tmp_path)
        out = tmp_path / "out"
        args = argparse.Namespace(repo=repo, output_dir=out, markdown=False)
        _fold_scan_into_static_analysis(args, [], "conservation-scan")
        _fold_scan_into_static_analysis(
            args, [], "conservation-scan", limitation="second run")

        sa = json.loads(
            (out / "p3_automated_triage" / "static-analysis.json").read_text())
        rows = [r for r in sa["runs"] if r["tool"] == "conservation-scan"]
        assert len(rows) == 1, [r.get("coverageLimitation") for r in rows]
        assert rows[0]["coverageLimitation"] == "second run", rows[0]

    def test_another_producers_row_still_survives(self, tmp_path):
        import argparse
        import json

        from audit_core.cli import _fold_scan_into_static_analysis

        repo = self._repo(tmp_path)
        out = tmp_path / "out"
        sa_path = out / "p3_automated_triage" / "static-analysis.json"
        sa_path.parent.mkdir(parents=True)
        sa_path.write_text(json.dumps({"runs": [
            {"tool": "smtchecker", "command": "solc", "pathFilters": [],
             "findings": [], "status": "ok", "error": ""}]}))
        args = argparse.Namespace(repo=repo, output_dir=out, markdown=False)
        _fold_scan_into_static_analysis(args, [], "conservation-scan")

        tools = [r["tool"] for r in json.loads(sa_path.read_text())["runs"]]
        assert tools == ["smtchecker", "conservation-scan"], tools

    def test_the_mcp_entrypoint_replaces_too(self, tmp_path):
        import asyncio
        import json

        from audit_core.mcp_server import conservation_scan

        repo = self._repo(tmp_path)
        out = tmp_path / "out"
        asyncio.run(conservation_scan(str(repo), str(out)))
        asyncio.run(conservation_scan(str(repo), str(out)))

        sa = json.loads(
            (out / "p3_automated_triage" / "static-analysis.json").read_text())
        rows = [r for r in sa["runs"] if r["tool"] == "conservation-scan"]
        assert len(rows) == 1, sa["runs"]


# ── #3742: a survivor row read as a freshly produced one ─────────────────────


class TestAPartialPassIsNotIndistinguishableFromACompleteOne:
    """The 23:12 pass, reconstructed.

    ``standard_static_analyzers`` was launched under a ``systemd-run --user``
    PATH that omits ``~/.local/bin``, ``~/.cargo/bin`` and ``~/go/bin``, so 8 of
    its 10 analyzers were not on PATH and never ran. It exited 0, its own
    summary said "Tools run: 2", and the merged ``static-analysis.json`` carried
    ``degraded: false`` with full slither (194), aderyn (197) and wake (50) rows
    — every one of them a survivor from a pass 70-90 minutes earlier, and every
    one byte-identical to a row the current pass could have produced. Two humans
    and three agents read that artefact as a complete run; the stale rows were
    caught only because two totals were numerically identical to a previous
    artefact.

    The preservation rule itself is right and is unchanged (#3290): the fix is
    that a preserved row now says what it is. All three assertions below are the
    point together — any one alone still lets an incomplete pass read as
    complete.
    """

    ROSTER = ("slither", "aderyn", "wake", "solhint", "4naly3er",
              "c4udit", "pyrometer", "slitherin", "olympix", "semgrep")

    def _complete_artefact(self) -> dict:
        """What 21:59 left on disk: ten analyzers, all with findings."""
        return {
            "runs": [
                {"tool": tool, "command": tool, "pathFilters": [], "status": "ok",
                 "error": "", "skippedReason": "", "returnCode": 0,
                 "producedBy": "standard_static_analyzers",
                 "producedAt": "2026-08-26T21:59:00+00:00",
                 "findings": [{"detector": "d", "severity": "Low",
                               "file": "src/A.sol", "line": 1, "description": "x"}]}
                for tool in self.ROSTER
            ],
            "degraded": False, "notes": "", "customRuleSets": [],
        }

    def _partial_pass(self) -> dict:
        """What 23:12 produced: solhint ran, the other nine were off PATH.

        Literal rather than produced by the fixed code, so the merge-half tests
        below fail on the ASSERTION under the pre-fix merge rather than on an
        import of a symbol the fix introduces.
        """
        return {
            "runs": [
                {"tool": "solhint", "command": "solhint", "pathFilters": [],
                 "status": "ok", "error": "", "skippedReason": "",
                 "returnCode": 0, "findings": []},
                {"tool": "aderyn", "command": "", "pathFilters": [],
                 "status": "skipped", "error": "", "returnCode": None,
                 "skippedReason": "'aderyn' was not found on PATH, so aderyn "
                                  "did not run. This is UNKNOWN, not clean.",
                 "findings": []},
            ],
            "degraded": True, "notes": "", "customRuleSets": [],
        }

    def _pass_verdict(self) -> tuple[str, bool]:
        """The producer's own verdict on that pass, from the production code."""
        from audit_core.models import StaticAnalysisRun
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _EXPECTED_SOLIDITY_ANALYZERS,
            _coverage_verdict,
        )

        ran = [StaticAnalysisRun(tool="solhint", command="solhint", status="ok")]
        return _coverage_verdict(ran, "", _EXPECTED_SOLIDITY_ANALYZERS)

    def test_a_surviving_row_is_marked_carried_forward(self):
        # No `producer=`: the marking is a property of the merge itself, so
        # this fails on the assertion under the pre-fix rule rather than on an
        # unexpected keyword.
        merged = merge_into(self._complete_artefact(), self._partial_pass())
        rows = {r["tool"]: r for r in merged["runs"]}

        for tool in ("slither", "aderyn", "wake"):
            assert rows[tool]["carriedForward"] is True, (
                f"{tool}'s row survived a pass that never ran it and still "
                f"reads as a fresh result"
            )
            assert rows[tool]["producedAt"] == "2026-08-26T21:59:00+00:00", (
                "a survivor must keep the timestamp of the pass that made it"
            )
            assert "CARRIED FORWARD" in rows[tool]["coverageLimitation"]
        assert rows["solhint"]["carriedForward"] is False, (
            "the one analyzer that did run must NOT read as carried forward"
        )
        # And the survivors keep their findings: marking staleness must not
        # become the coverage loss #3290 was raised about.
        assert len(rows["slither"]["findings"]) == 1

    def test_the_pass_does_not_claim_degraded_false_when_it_ran_1_of_10(self):
        notes, degraded = self._pass_verdict()
        assert degraded is True, (
            "a pass that produced a result from 1 of 10 expected analyzers "
            "reported degraded: false"
        )
        assert "PARTIAL ANALYZER COVERAGE" in notes
        assert "1 of 10 expected analyzers" in notes, notes
        # And the verdict survives into the merged artefact rather than being
        # OR-ed away by the next producer.
        merged = merge_into(
            self._complete_artefact(),
            {**self._partial_pass(), "notes": notes, "degraded": degraded},
            producer="standard_static_analyzers")
        assert merged["degraded"] is True
        assert "PARTIAL ANALYZER COVERAGE" in merged["notes"]

    def test_an_analyzer_absent_from_path_is_recorded_skipped_by_binary_name(self):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _missing_analyzer_runs,
        )

        rows = _missing_analyzer_runs((("aderyn", "aderyn-not-installed"),), [])
        assert [r.tool for r in rows] == ["aderyn"], (
            "an analyzer that is not on PATH left no row at all, which is "
            "indistinguishable from a clean result"
        )
        assert rows[0].status == "skipped"
        assert "aderyn-not-installed" in rows[0].skippedReason, (
            "the reason must name the binary that was looked for"
        )

    def test_the_skip_row_does_not_delete_the_earlier_pass_s_findings(self):
        """`skipped` means "did not run", so it must not overwrite an `ok` row."""
        merged = merge_into(self._complete_artefact(), self._partial_pass())
        rows = {r["tool"]: r for r in merged["runs"]}
        assert rows["aderyn"]["status"] == "ok"
        assert len(rows["aderyn"]["findings"]) == 1, (
            "a pass that could not find the binary erased what an earlier pass "
            "really produced"
        )
        assert "not found on PATH" in rows["aderyn"]["coverageLimitation"], (
            "…and the reason the current pass did not re-derive it is recorded "
            "on the row that survived"
        )

    def test_marking_is_idempotent_across_repeated_merges(self):
        once = merge_into(self._complete_artefact(), self._partial_pass(),
                          producer="standard_static_analyzers")
        twice = merge_into(once, self._partial_pass(),
                           producer="standard_static_analyzers")
        assert twice["runs"] == once["runs"], (
            "re-merging must not stack a second carried-forward note"
        )
