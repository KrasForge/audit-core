"""Tests for rust_wasm dynamic run/ingest (cargo test) (#1691)."""

from __future__ import annotations

from audit_core.rust_wasm import toolspec
from audit_core.rust_wasm.dynamic import run as dyn

# Captured `cargo test` output with a seeded assertion failure + panic.
CARGO_OUTPUT = """
running 3 tests
test tests::deposits_ok ... ok
test tests::conserves_supply ... FAILED

failures:

---- tests::conserves_supply stdout ----
thread 'tests::conserves_supply' panicked at 'Invariant failed: total supply not conserved after withdraw', src/lib.rs:42:9
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

failures:
    tests::conserves_supply

test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out
"""

OVERFLOW_OUTPUT = """
running 1 test
test tests::mint ... FAILED
thread 'tests::mint' panicked at 'attempt to add with overflow', src/token.rs:88:5
"""


class TestParseViolations:
    def test_parses_invariant_panic(self):
        v = dyn.parse_violations(CARGO_OUTPUT)
        assert any(x["kind"] == "invariant" for x in v)
        assert any("supply not conserved" in x["message"] for x in v)

    def test_parses_failed_test_name(self):
        v = dyn.parse_violations(CARGO_OUTPUT)
        assert any(x["kind"] == "test-failure" and "conserves_supply" in x["message"] for x in v)

    def test_parses_overflow(self):
        v = dyn.parse_violations(OVERFLOW_OUTPUT)
        assert any(x["kind"] == "overflow" for x in v)
        assert any("overflow" in x["message"] for x in v)

    def test_deduplicates(self):
        text = "panicked at 'boom'\npanicked at 'boom'"
        assert len(dyn.parse_violations(text)) == 1

    def test_clean_output_no_violations(self):
        assert dyn.parse_violations("test result: ok. 3 passed; 0 failed") == []


class TestRunDynamic:
    def test_toolspec_registered(self):
        import audit_core.rust_wasm.dynamic.run  # noqa: F401

        assert any(t.name == "cargo-test" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = dyn.run_dynamic(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = dyn.run_dynamic(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_seeded_violation_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 101
            stdout = CARGO_OUTPUT
            stderr = ""

        monkeypatch.setattr("audit_core.runner.which", lambda name: True)
        monkeypatch.setattr(dyn, "run", lambda *a, **k: _Proc())
        res = dyn.run_dynamic(tmp_path)
        assert res["ran"] is True
        assert res["ok"] is False
        assert res["findings"]
        assert res["findings"][0]["detector"] == "rust_wasm.dynamic"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "rust-wasm-dynamic", str(prog), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "rust_wasm" / "dynamic.json").is_file()
