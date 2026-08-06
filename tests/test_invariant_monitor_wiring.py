"""Phase 10.6 — the p2 invariant to runtime-monitor lowering, wired (#3367, #2115).

``invariant_monitor`` was written, unit-tested and imported by nothing, so no p2
invariant ever became a production monitor. These tests cover the orchestrator
that gives it a surface, and the two failure modes that matter: an invariant
that cannot be watched must be REPORTED, and an absent upstream must never read
as "this protocol needs no monitors".
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.invariant_monitor import _predicate_of
from audit_core.phases.p10_monitoring.monitor_lowering import (
    ORIGIN_EXPLOIT,
    ORIGIN_INVARIANT,
    build_invariant_monitors,
    run_invariant_monitors,
)


def _invariants(*entries: dict) -> dict:
    return {"accounting": list(entries), "authorization": [], "lifecycle": [],
            "economic": [], "coverageLimitation": ""}


# ── the bug that made the module unreachable in practice ───────────────────


def test_predicate_of_reads_the_p2_expression_field() -> None:
    # The module's docstring says it lowers a p2 `derive_invariants` invariant,
    # but `_predicate_of` looked for `invariant` / `predicate` / `formula` — none
    # of which a p2 InvariantEntry has. Every real p2 invariant read as the empty
    # string and lowered to nothing. (#3367)
    assert _predicate_of({"expression": "a >= b"}) == "a >= b"


def test_prose_description_is_not_treated_as_a_predicate() -> None:
    # A sentence is not a checkable comparison. Reading `description` would
    # fabricate a per-block check the audit never made.
    assert _predicate_of({"description": "the vault stays solvent"}) == ""


# ── lowering ───────────────────────────────────────────────────────────────


def test_expression_lowers_to_a_monitor_on_its_violation() -> None:
    result = build_invariant_monitors(_invariants({
        "id": "INV-1", "description": "assets cover debt",
        "expression": "target.totalAssets() >= target.totalDebt()",
        "category": "accounting",
    }))
    assert result.status == "run"
    assert len(result.patterns) == 1
    pattern = result.patterns[0]
    # The monitor fires on the NEGATION: `>=` becomes `<`.
    assert pattern.body["constraints"][0]["op"] == "<"
    assert pattern.body["event"] == "Block"
    assert pattern.origin == ORIGIN_INVARIANT
    assert pattern.sourceId == "INV-1"
    # Provenance ties the live check back to the audited property.
    assert pattern.provenance["invariant"] == (
        "target.totalAssets() >= target.totalDebt()"
    )
    assert pattern.provenance["kind"] == "accounting"


def test_conjunction_lowers_to_one_monitor_per_conjunct() -> None:
    # A violation of `A and B` is a violation of A OR of B, and the IR has no
    # disjunction, so the disjunction lives in "any of these monitors fires".
    result = build_invariant_monitors(_invariants({
        "id": "INV-2", "expression": "a >= b && c <= d",
    }))
    assert len(result.patterns) == 2
    assert {p.sourceId for p in result.patterns} == {"INV-2"}
    assert [p.id for p in result.patterns] == ["MON-INV-001", "MON-INV-002"]


def test_prose_only_invariant_is_reported_not_dropped() -> None:
    result = build_invariant_monitors(_invariants(
        {"id": "INV-1", "expression": "a >= b"},
        {"id": "INV-2", "description": "governance behaves honestly"},
    ))
    assert len(result.patterns) == 1
    assert [s.sourceId for s in result.skipped] == ["INV-2"]
    assert "no machine-checkable expression" in result.skipped[0].reason
    # The per-origin roll-up has to account for BOTH, or an unwatchable
    # property is indistinguishable from a watched one.
    source = next(s for s in result.sources if s.origin == ORIGIN_INVARIANT)
    assert (source.read, source.lowered, source.unlowered) == (2, 1, 1)


def test_expression_with_no_comparison_is_reported_with_its_own_reason() -> None:
    result = build_invariant_monitors(_invariants(
        {"id": "INV-9", "expression": "forall x. holds(x)"},
    ))
    assert not result.patterns
    assert "no comparison to check per block" in result.skipped[0].reason


def test_colliding_names_are_made_unique() -> None:
    # The pattern name becomes the Forta alertId downstream; two bots sharing
    # one alert id read on the dashboard as one flapping monitor.
    result = build_invariant_monitors(_invariants(
        {"id": "INV-1", "expression": "a >= b"},
        {"id": "INV-2", "expression": "a >= b"},
    ))
    names = [p.name for p in result.patterns]
    assert len(set(names)) == 2


# ── degradation ────────────────────────────────────────────────────────────


def test_absent_invariants_are_skipped_with_a_reason() -> None:
    result = build_invariant_monitors(None)
    assert result.status == "skipped"
    assert not result.patterns
    assert "spec-reconstruction" in result.skippedReason
    source = next(s for s in result.sources if s.origin == ORIGIN_INVARIANT)
    assert source.status == "skipped"


def test_empty_invariants_never_read_as_a_clean_monitored_protocol() -> None:
    result = build_invariant_monitors(_invariants())
    assert result.status == "skipped"
    assert result.skippedReason


# ── the shared artifact ────────────────────────────────────────────────────


def test_rerunning_preserves_the_exploit_origin_patterns() -> None:
    # Both lowerings write monitor-patterns.json. A re-run of one must not be a
    # silent delete of the other's monitors.
    existing = {
        "status": "run",
        "sources": [{"origin": ORIGIN_EXPLOIT, "status": "run", "read": 1,
                     "lowered": 1, "unlowered": 0, "skippedReason": ""}],
        "patterns": [{"id": "MON-EXP-001", "name": "drain",
                      "origin": ORIGIN_EXPLOIT, "sourceId": "CH-1",
                      "severity": "critical", "description": "", "dsl": "A -> B",
                      "events": ["A", "B"], "body": {}, "provenance": {}}],
        "skipped": [{"origin": ORIGIN_EXPLOIT, "sourceId": "CH-2",
                     "source": "", "reason": "no steps"}],
    }
    result = build_invariant_monitors(
        _invariants({"id": "INV-1", "expression": "a >= b"}), existing=existing,
    )
    origins = {p.origin for p in result.patterns}
    assert origins == {ORIGIN_INVARIANT, ORIGIN_EXPLOIT}
    assert {s.origin for s in result.sources} == {ORIGIN_INVARIANT, ORIGIN_EXPLOIT}
    assert any(s.sourceId == "CH-2" for s in result.skipped)


def test_a_skipped_invariant_run_does_not_bury_a_successful_exploit_run() -> None:
    existing = {
        "sources": [{"origin": ORIGIN_EXPLOIT, "status": "run", "read": 1,
                     "lowered": 1, "unlowered": 0, "skippedReason": ""}],
        "patterns": [{"id": "MON-EXP-001", "origin": ORIGIN_EXPLOIT,
                      "name": "drain", "sourceId": "CH-1", "severity": "high",
                      "description": "", "dsl": "", "events": [], "body": {},
                      "provenance": {}}],
    }
    result = build_invariant_monitors(None, existing=existing)
    # The artifact as a whole still ran: one origin produced monitors.
    assert result.status == "run"
    invariant_source = next(
        s for s in result.sources if s.origin == ORIGIN_INVARIANT
    )
    assert invariant_source.status == "skipped"


# ── the shell ──────────────────────────────────────────────────────────────


def test_run_writes_the_artifact(tmp_path: Path) -> None:
    out = tmp_path / "p10_monitoring"
    run_invariant_monitors(
        _invariants({"id": "INV-1", "expression": "a >= b"}), output_dir=out,
    )
    data = json.loads((out / "monitor-patterns.json").read_text())
    assert data["patterns"][0]["id"] == "MON-INV-001"


def test_severity_is_stamped_on_the_emitted_monitors() -> None:
    result = build_invariant_monitors(
        _invariants({"id": "INV-1", "expression": "a >= b"}), severity="medium",
    )
    assert result.patterns[0].severity == "medium"


def test_mcp_tool_and_cli_subcommand_registered() -> None:
    from audit_core.cli import _subparser_action, build_parser
    from audit_core.mcp_server import mcp

    assert "invariant_monitor" in mcp._tool_manager._tools
    sub = _subparser_action(build_parser(include_packs=False))
    assert "invariant-monitor" in sub.choices


def test_renderer_returns_markdown() -> None:
    from audit_core.render import render

    result = build_invariant_monitors(_invariants(
        {"id": "INV-1", "expression": "a >= b"},
        {"id": "INV-2", "description": "prose"},
    ))
    md = render("monitor-patterns.json", result.to_dict())
    assert "Runtime Monitor Patterns" in md
    # The reader must see the gap, not only the coverage.
    assert "Not lowered to a monitor" in md
