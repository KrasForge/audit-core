"""Tests for Cairo dynamic run (snforge + Caracal fold) (#91)."""

from __future__ import annotations

from audit_core.cairo import toolspec
from audit_core.cairo.dynamic import run as dyn

SNFORGE_FAIL = """
Collected 2 test(s)
[PASS] tests::test_deposit (gas: ~120)
[FAIL] tests::invariant_supply
Failure data: 'supply not conserved'
"""

SNFORGE_PASS = """
[PASS] tests::test_deposit
Tests: 1 passed, 0 failed
"""


class TestParse:
    def test_parses_failure(self):
        fails = dyn.parse_failures(SNFORGE_FAIL)
        assert any("invariant_supply" in f["message"] for f in fails)
        assert any(f["kind"] == "panic" for f in fails)

    def test_clean(self):
        assert dyn.parse_failures(SNFORGE_PASS) == []


class TestRunSnforge:
    def test_toolspec_registered(self):
        import audit_core.cairo.integrations  # noqa: F401

        assert any(t.name == "snforge" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = dyn.run_snforge(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dyn, "which", lambda name: False)
        res = dyn.run_snforge(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_seeded_violation_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = SNFORGE_FAIL
            stderr = ""

        monkeypatch.setattr(dyn, "which", lambda name: True)
        monkeypatch.setattr(dyn, "run", lambda *a, **k: _Proc())
        res = dyn.run_snforge(tmp_path)
        assert res["ran"] is True
        assert res["findings"][0]["detector"] == "cairo.snforge"


class TestRunDynamic:
    def test_folds_snforge_and_caracal(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            dyn, "run_snforge",
            lambda d, skip_tools=False: {"tool": "snforge test", "ran": True, "ok": False,
                                         "skippedReason": "",
                                         "findings": [{"detector": "cairo.snforge"}]},
        )
        monkeypatch.setattr(
            dyn, "run_caracal",
            lambda d, skip_tools=False: {"tool": "caracal", "ran": True, "ok": True,
                                         "skippedReason": "",
                                         "findings": [{"detector": "cairo.caracal"}]},
        )
        res = dyn.run_dynamic(tmp_path)
        dets = {f["detector"] for f in res["findings"]}
        assert dets == {"cairo.snforge", "cairo.caracal"}
        assert "findings" not in res["snforge"]


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cairo-dynamic", str(pkg), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "cairo" / "dynamic.json").is_file()
