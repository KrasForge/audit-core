"""Tests for the shared cargo clippy wrapper + rust_wasm/stylus wiring."""

from __future__ import annotations

import json

from audit_core.clippy_common import parse_diagnostics, run_clippy
from audit_core.rust_wasm import toolspec as rw_toolspec
from audit_core.rust_wasm.integrations import clippy as rw_clippy
from audit_core.stylus import toolspec as st_toolspec
from audit_core.stylus.integrations import clippy as st_clippy


def _msg(lint, level, text, file="src/lib.rs", line=10):
    return json.dumps({
        "reason": "compiler-message",
        "message": {
            "level": level,
            "message": text,
            "code": {"code": lint} if lint else None,
            "spans": [{"is_primary": True, "file_name": file, "line_start": line}],
        },
    })


CLIPPY_NDJSON = "\n".join([
    _msg("clippy::needless_return", "warning", "unneeded return statement"),
    _msg("clippy::unwrap_used", "error", "used unwrap() on a Result"),
    _msg("unused_variables", "warning", "unused variable: x"),   # plain rustc → ignored
    '{"reason":"build-finished","success":true}',                 # non-diagnostic → ignored
])


class TestParseDiagnostics:
    def test_only_clippy_lints(self):
        found = parse_diagnostics(CLIPPY_NDJSON, rw_clippy.Finding, "rust_wasm.clippy")
        assert len(found) == 2  # the rustc unused_variables is excluded
        cats = {f["category"] for f in found}
        assert cats == {"clippy::needless_return", "clippy::unwrap_used"}

    def test_severity_from_level(self):
        found = parse_diagnostics(CLIPPY_NDJSON, st_clippy.Finding, "stylus.clippy")
        by_cat = {f["category"]: f for f in found}
        assert by_cat["clippy::unwrap_used"]["severity"] == "high"
        assert by_cat["clippy::needless_return"]["severity"] == "low"
        assert by_cat["clippy::unwrap_used"]["file"] == "src/lib.rs"
        assert by_cat["clippy::unwrap_used"]["line"] == 10

    def test_malformed_lines_skipped(self):
        assert parse_diagnostics("garbage\n{}\n", rw_clippy.Finding, "x") == []


class TestRunClippy:
    def test_toolspecs_registered(self):
        assert any(t.name == "cargo-clippy" for t in rw_toolspec.all_tools())
        assert any(t.name == "cargo-clippy" for t in st_toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = rw_clippy.run_clippy_audit(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = st_clippy.run_clippy_audit(tmp_path)
        assert res["ran"] is False and "not found" in res["skippedReason"]

    def test_seeded_lint(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = CLIPPY_NDJSON
            stderr = ""

        monkeypatch.setattr("audit_core.runner.which", lambda name: True)
        monkeypatch.setattr("audit_core.clippy_common.run", lambda *a, **k: _Proc())
        res = run_clippy(tmp_path, rw_clippy.Finding, "rust_wasm.clippy")
        assert res["ran"] is True and res["ok"] is False
        assert res["findings"] and res["findings"][0]["detector"] == "rust_wasm.clippy"


def test_clippy_cli(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    for cmd, pack in [("rust-wasm-clippy", "rust_wasm"), ("stylus-clippy", "stylus")]:
        c = tmp_path / pack
        c.mkdir()
        out = tmp_path / f"out-{pack}"
        monkeypatch.setattr(
            sys, "argv", ["audit-core", cmd, str(c), "--skip-tools", "--output-dir", str(out)])
        main()
        assert (out / pack / "clippy.json").is_file()
