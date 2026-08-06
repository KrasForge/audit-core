"""Phase 10.8 — the pattern to backend-config lowering, wired (#3367, #2114).

``monitor_compile`` was written, unit-tested and imported by nothing. It could
not have been called from the pipeline even in principle: it takes an
``EventPattern``, and the moment a pattern was written to an artifact it came
back as an inert dict, because ``monitor_dsl.to_dict`` had no inverse. These
tests cover the round trip, the config generation, and the ADR-001 boundary:
generating never needs credentials, deploying does.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.monitor_dsl import (
    Correlation,
    EventMatch,
    EventPattern,
    Sequence,
    Window,
    agg,
    c,
    event_pattern_from_dict,
    pattern_from_dict,
    seq,
)
from audit_core.phases.p10_monitoring.monitor_lowering import (
    build_compiled_monitors,
    parse_backends,
    run_monitor_compile,
    scaffold_files,
)

_SCOPE = {"chains": [{"name": "mainnet", "chainId": 1,
                      "addresses": {"vault": "0xVAULT"}}]}


def _patterns(*rows: dict) -> dict:
    return {"status": "run", "patterns": list(rows), "skipped": [],
            "sources": [], "skippedReason": "", "notes": ""}


def _block_pattern() -> dict:
    return {
        "id": "MON-INV-001", "name": "solvency", "origin": "invariant",
        "sourceId": "INV-1", "severity": "high", "description": "solvency",
        "dsl": "Block(assets < debt)", "events": ["Block"],
        "body": {"kind": "event", "event": "Block", "constraints": [
            {"field": "assets", "op": "<", "value": "debt"}]},
        "provenance": {"invariant": "assets >= debt", "type": "invariant"},
    }


def _sequence_pattern() -> dict:
    body = Correlation(
        Sequence((EventMatch("Borrow"), EventMatch("Liquidate")),
                 Window(1, "blocks")),
        ("victim",),
    )
    return {
        "id": "MON-EXP-001", "name": "drain", "origin": "exploit-scenario",
        "sourceId": "CH-1", "severity": "critical", "description": "drain",
        "dsl": "Borrow -> Liquidate WITHIN 1 blocks WHERE victim",
        "events": ["Borrow", "Liquidate"], "body": body.to_dict(),
        "provenance": {"type": "exploit-scenario", "scenario": "drain"},
    }


# ── the missing inverse that made the chain possible ───────────────────────


@pytest.mark.parametrize("node", [
    EventMatch("Transfer", (c("amount", ">", 10),)),
    seq(EventMatch("A"), EventMatch("B"), within=(5, "seconds")),
    agg("Transfer", "sum", ">", 1000, field_="amount", within=50),
    Correlation(seq(EventMatch("A"), EventMatch("B")), ("victim", "token")),
])
def test_every_ir_node_survives_the_artifact_boundary(node) -> None:
    # `to_dict` shipped without an inverse, so a pattern written to an artifact
    # arrived at the compiler as a dict, and the compiler takes an EventPattern.
    # That is why these two modules could never compose. (#3367)
    assert pattern_from_dict(node.to_dict()) == node


def test_event_pattern_round_trip_keeps_the_provenance() -> None:
    ep = EventPattern("drain", EventMatch("Borrow"), "critical", "why",
                      {"finding": "F-001"})
    rebuilt = event_pattern_from_dict(ep.to_dict())
    assert rebuilt == ep
    assert rebuilt.provenance["finding"] == "F-001"


def test_unknown_node_kind_raises_rather_than_returning_something_wrong() -> None:
    with pytest.raises(ValueError, match="unknown pattern node kind"):
        pattern_from_dict({"kind": "quantifier"})


# ── compiling ──────────────────────────────────────────────────────────────


def test_each_pattern_compiles_to_each_selected_backend() -> None:
    result = build_compiled_monitors(
        _patterns(_block_pattern()), backends="forta,defender,tenderly",
        scope=_SCOPE,
    )
    assert result.status == "run"
    assert [m.backend for m in result.monitors] == [
        "forta", "defender", "tenderly",
    ]
    assert {m.patternId for m in result.monitors} == {"MON-INV-001"}


def test_scope_supplies_the_chain_ids_and_the_watched_addresses() -> None:
    # `compile_all` takes no options, so using it would ship a Sentinel with an
    # empty `addresses` list — a config naming no contract is not a deployable
    # watcher, which is the whole point of #2114.
    result = build_compiled_monitors(
        _patterns(_block_pattern()), backends="forta,defender", scope=_SCOPE,
    )
    forta, defender = result.monitors
    assert forta.config["chainIds"] == [1]
    assert defender.config["addresses"] == ["0xVAULT"]
    assert defender.config["network"] == "mainnet"


def test_report_deployment_addresses_also_reach_the_sentinel() -> None:
    report = {"deployment": {"addresses": {"proxy": "0xPROXY"}}}
    result = build_compiled_monitors(
        _patterns(_block_pattern()), backends="defender", scope=_SCOPE,
        report=report,
    )
    assert result.monitors[0].config["addresses"] == ["0xVAULT", "0xPROXY"]


def test_cross_event_pattern_also_gets_a_stateful_handler() -> None:
    # A sequence is not expressible in any of the three declarative triggers, so
    # the trigger config alone deploys a watcher that fires on each constituent
    # event and never on the pattern.
    result = build_compiled_monitors(
        _patterns(_sequence_pattern()), backends="forta", scope=_SCOPE,
    )
    monitor = result.monitors[0]
    assert monitor.handler
    assert result.statefulHandlers == 1
    assert monitor.notes


def test_single_event_pattern_needs_no_handler() -> None:
    result = build_compiled_monitors(
        _patterns(_block_pattern()), backends="forta", scope=_SCOPE,
    )
    assert result.monitors[0].handler == ""
    assert result.statefulHandlers == 0


def test_provenance_survives_into_the_backend_config() -> None:
    result = build_compiled_monitors(
        _patterns(_block_pattern()), backends="forta", scope=_SCOPE,
    )
    assert result.monitors[0].config["finding"]["metadata"]["invariant"] == (
        "assets >= debt"
    )


# ── degradation ────────────────────────────────────────────────────────────


def test_generating_never_needs_credentials_but_deploying_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("FORTA_KEY_ID", raising=False)
    result = build_compiled_monitors(
        _patterns(_block_pattern()), backends="forta", scope=_SCOPE,
    )
    # The config is still written; only the deploy step no-ops.
    assert result.status == "run"
    assert result.monitors[0].config
    assert result.monitors[0].deployable is False
    entry = result.deployability[0]
    assert entry.credentialEnv == "FORTA_KEY_ID"
    assert entry.configured is False
    # The reason has to name the variable, or `deployable: false` says nothing
    # actionable.
    assert "FORTA_KEY_ID" in entry.skippedReason


def test_present_credentials_flip_deployable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FORTA_KEY_ID", "abc")
    result = build_compiled_monitors(
        _patterns(_block_pattern()), backends="forta", scope=_SCOPE,
    )
    assert result.monitors[0].deployable is True
    assert result.deployability[0].configured is True
    assert result.deployability[0].skippedReason == ""


def test_absent_patterns_are_skipped_with_a_reason() -> None:
    result = build_compiled_monitors(None, backends="forta")
    assert result.status == "skipped"
    assert "invariant-monitor" in result.skippedReason


def test_a_lowering_that_produced_nothing_is_distinguishable_from_no_lowering() -> None:
    result = build_compiled_monitors(_patterns(), backends="forta")
    assert result.status == "skipped"
    assert "monitor-patterns.json" in result.skippedReason


def test_unknown_backend_is_reported_not_raised() -> None:
    # One typo must not fail the whole phase.
    result = build_compiled_monitors(
        _patterns(_block_pattern()), backends="forta,bogus", scope=_SCOPE,
    )
    assert result.status == "run"
    assert result.backends == ["forta"]
    assert [u.sourceId for u in result.unlowered] == ["bogus"]


def test_unrebuildable_pattern_is_reported_never_dropped() -> None:
    # A monitor that vanishes between the lowering and the compiler is one
    # nobody knows is missing.
    broken = {**_block_pattern(), "body": {"kind": "sorcery"}}
    result = build_compiled_monitors(
        _patterns(broken, _sequence_pattern()), backends="forta", scope=_SCOPE,
    )
    assert [m.patternId for m in result.monitors] == ["MON-EXP-001"]
    assert result.unlowered[0].sourceId == "MON-INV-001"
    assert "could not be rebuilt" in result.unlowered[0].reason


@pytest.mark.parametrize("raw,expected", [
    (None, ["forta", "defender", "tenderly"]),
    ("", ["forta", "defender", "tenderly"]),
    (" FORTA , forta ", ["forta"]),
])
def test_parse_backends(raw, expected) -> None:
    assert parse_backends(raw)[0] == expected


# ── the 10B consumer ───────────────────────────────────────────────────────


def test_compiled_configs_become_scaffold_files() -> None:
    result = build_compiled_monitors(
        _patterns(_sequence_pattern()), backends="forta", scope=_SCOPE,
    )
    files = scaffold_files(result.to_dict())
    paths = [rel for _sid, _backend, rel, _content, _cid in files]
    assert paths == ["forta/derived_drain.json", "forta/derived_drain.js"]
    # Every emitted file names the compiled config it came from, which is what
    # ties a deployed watcher back through the pattern to the audited property.
    assert {cid for *_rest, cid in files} == {"CMON-001"}
    assert json.loads(files[0][3])["name"] == "drain"


def test_a_skipped_compile_emits_no_scaffold_files() -> None:
    result = build_compiled_monitors(None, backends="forta")
    assert scaffold_files(result.to_dict()) == []


def test_scaffolder_writes_the_derived_configs(tmp_path: Path) -> None:
    from audit_core.phases.p10_monitoring.semi_automated_monitoring import (
        run_semi_automated_monitoring,
    )

    compiled = build_compiled_monitors(
        _patterns(_sequence_pattern()), backends="forta", scope=_SCOPE,
    )
    scaffolds, _workflow = run_semi_automated_monitoring(
        tmp_path, {}, compiled_monitors=compiled.to_dict(), output_dir=tmp_path,
    )
    derived = [s for s in scaffolds if s.type == "forta-derived"]
    assert len(derived) == 2
    assert {s.sourceMonitorId for s in derived} == {"CMON-001"}
    assert (tmp_path / "scaffolds" / "forta" / "derived_drain.json").is_file()


# ── the shell ──────────────────────────────────────────────────────────────


def test_run_writes_the_artifact(tmp_path: Path) -> None:
    out = tmp_path / "p10_monitoring"
    run_monitor_compile(
        _patterns(_block_pattern()), backends="forta", scope=_SCOPE,
        output_dir=out,
    )
    data = json.loads((out / "compiled-monitors.json").read_text())
    assert data["monitors"][0]["patternId"] == "MON-INV-001"


def test_mcp_tool_and_cli_subcommand_registered() -> None:
    from audit_core.cli import _subparser_action, build_parser
    from audit_core.mcp_server import mcp

    assert "monitor_compile" in mcp._tool_manager._tools
    sub = _subparser_action(build_parser(include_packs=False))
    assert "monitor-compile" in sub.choices


def test_renderer_returns_markdown() -> None:
    from audit_core.render import render

    result = build_compiled_monitors(
        _patterns(_block_pattern()), backends="forta", scope=_SCOPE,
    )
    md = render("compiled-monitors.json", result.to_dict())
    assert "Compiled Runtime Monitors" in md
    assert "Deployability" in md
