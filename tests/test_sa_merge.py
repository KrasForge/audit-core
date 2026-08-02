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
        assert merge_into(None, incoming) == incoming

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
