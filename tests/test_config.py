"""Tests for .audit-core.toml project configuration."""

from __future__ import annotations

import sys

from audit_core.config import (
    coverage_threshold,
    find_config,
    load_config,
    output_dir,
    resolve,
    tool_allow,
    tool_deny,
    tool_enabled,
)

SAMPLE = """
output-dir = "my-audit-out"

[coverage]
low-branch = 42.5

[tools]
allow = ["slither", "aderyn"]
deny = ["mythril"]
"""


def _write(tmp_path, text: str, name: str = ".audit-core.toml"):
    p = tmp_path / name
    p.write_text(text)
    return p


class TestLoad:
    def test_missing_returns_empty(self, tmp_path):
        assert load_config(tmp_path) == {}

    def test_valid(self, tmp_path):
        _write(tmp_path, SAMPLE)
        cfg = load_config(tmp_path)
        assert cfg["output-dir"] == "my-audit-out"

    def test_malformed_returns_empty(self, tmp_path):
        _write(tmp_path, "this is = = not toml [[[")
        assert load_config(tmp_path) == {}

    def test_explicit_path(self, tmp_path):
        p = _write(tmp_path, SAMPLE, name="custom.toml")
        cfg = load_config(tmp_path, p)
        assert cfg["output-dir"] == "my-audit-out"

    def test_explicit_missing(self, tmp_path):
        assert load_config(tmp_path, tmp_path / "nope.toml") == {}

    def test_find_prefers_explicit(self, tmp_path):
        _write(tmp_path, SAMPLE)
        p = _write(tmp_path, SAMPLE, name="other.toml")
        assert find_config(tmp_path, p) == p


class TestResolve:
    def test_cli_wins(self):
        assert resolve("cli", "cfg", "def") == "cli"

    def test_config_when_no_cli(self):
        assert resolve(None, "cfg", "def") == "cfg"

    def test_default_when_neither(self):
        assert resolve(None, None, "def") == "def"


class TestAccessors:
    def test_output_dir(self, tmp_path):
        cfg = load_config(_write(tmp_path, SAMPLE).parent)
        assert output_dir(cfg) == "my-audit-out"

    def test_output_dir_absent(self):
        assert output_dir({}) is None

    def test_coverage_threshold(self, tmp_path):
        cfg = load_config(_write(tmp_path, SAMPLE).parent)
        assert coverage_threshold(cfg) == 42.5

    def test_coverage_threshold_absent(self):
        assert coverage_threshold({}) is None

    def test_tool_lists(self, tmp_path):
        cfg = load_config(_write(tmp_path, SAMPLE).parent)
        assert tool_allow(cfg) == ["slither", "aderyn"]
        assert tool_deny(cfg) == ["mythril"]

    def test_tool_enabled(self, tmp_path):
        cfg = load_config(_write(tmp_path, SAMPLE).parent)
        assert tool_enabled(cfg, "slither") is True   # on allow-list
        assert tool_enabled(cfg, "aderyn") is True
        assert tool_enabled(cfg, "wake") is False     # allow-list excludes
        assert tool_enabled(cfg, "mythril") is False  # denied

    def test_tool_enabled_no_lists(self):
        assert tool_enabled({}, "anything") is True   # unrestricted by default


class TestCliIntegration:
    """The config's output-dir becomes the default; an explicit CLI value wins."""

    def _run(self, argv, monkeypatch, cwd):
        from audit_core.cli import main

        monkeypatch.chdir(cwd)
        monkeypatch.setattr(sys, "argv", argv)
        main()

    def test_config_output_dir_applied(self, tmp_path, monkeypatch, capsys):
        _write(tmp_path, 'output-dir = "cfg-out"\n')
        self._run(["audit-core", "init"], monkeypatch, tmp_path)
        capsys.readouterr()
        assert (tmp_path / "cfg-out").is_dir()
        assert not (tmp_path / "audit-output").exists()

    def test_cli_overrides_config(self, tmp_path, monkeypatch, capsys):
        _write(tmp_path, 'output-dir = "cfg-out"\n')
        self._run(["audit-core", "init", "cli-out"], monkeypatch, tmp_path)
        capsys.readouterr()
        assert (tmp_path / "cli-out").is_dir()
        assert not (tmp_path / "cfg-out").exists()

    def test_no_config_uses_default(self, tmp_path, monkeypatch, capsys):
        self._run(["audit-core", "init"], monkeypatch, tmp_path)
        capsys.readouterr()
        assert (tmp_path / "audit-output").is_dir()

    def test_config_subcommand_prints(self, tmp_path, monkeypatch, capsys):
        _write(tmp_path, SAMPLE)
        self._run(["audit-core", "config"], monkeypatch, tmp_path)
        out = capsys.readouterr().out
        assert "my-audit-out" in out
