"""Tests for the shared CoinFabrik Scout wrapper + ink/soroban wiring (#1696)."""

from __future__ import annotations

import json

from audit_core.ink import toolspec as ink_toolspec
from audit_core.ink.integrations import scout as ink_scout
from audit_core.scout_common import parse_findings, run_scout
from audit_core.soroban import toolspec as sor_toolspec
from audit_core.soroban.integrations import scout as sor_scout

# A representative `cargo scout-audit --output-format json` report.
SCOUT_JSON = json.dumps({
    "findings": [
        {
            "category": "unsafe-unwrap",
            "message": "unwrap() on a Result that can be Err",
            "severity": "medium",
            "file": "src/lib.rs",
            "line": 42,
        },
        {
            "detector": "integer-overflow",
            "message": "arithmetic operation can overflow",
            "severity": "high",
            "span": {"file": "src/token.rs", "line": 10},
        },
    ]
})


class TestParseFindings:
    def test_parses_both_shapes(self):
        found = parse_findings(SCOUT_JSON, ink_scout.Finding, "ink.scout")
        assert len(found) == 2
        assert found[0]["severity"] == "medium"
        assert found[0]["file"] == "src/lib.rs" and found[0]["line"] == 42
        assert found[1]["severity"] == "high"
        assert found[1]["file"] == "src/token.rs" and found[1]["line"] == 10

    def test_invalid_json_degrades(self):
        assert parse_findings("not json", ink_scout.Finding, "ink.scout") == []

    def test_top_level_list(self):
        raw = json.dumps([{"message": "x", "severity": "low"}])
        assert len(parse_findings(raw, sor_scout.Finding, "soroban.scout")) == 1


class TestRunScout:
    def test_toolspecs_registered(self):
        assert any(t.name == "scout" for t in ink_toolspec.all_tools())
        assert any(t.name == "scout" for t in sor_toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = ink_scout.run_scout_audit(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = sor_scout.run_scout_audit(tmp_path)
        assert res["ran"] is False and "not found" in res["skippedReason"]

    def test_seeded_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = SCOUT_JSON
            stderr = ""

        monkeypatch.setattr("audit_core.runner.which", lambda name: True)
        monkeypatch.setattr("audit_core.scout_common.run", lambda *a, **k: _Proc())
        res = run_scout(tmp_path, sor_scout.Finding, "soroban.scout")
        assert res["ran"] is True and res["ok"] is False
        assert res["findings"] and res["findings"][0]["detector"] == "soroban.scout"


def test_ink_scout_cli(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    c = tmp_path / "c"
    c.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "ink-scout", str(c), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "ink" / "scout.json").is_file()


def test_soroban_scout_cli(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    c = tmp_path / "c"
    c.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "soroban-scout", str(c), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "soroban" / "scout.json").is_file()
