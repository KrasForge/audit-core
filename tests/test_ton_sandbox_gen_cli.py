"""Tests for the standalone ton-sandbox-gen CLI command (#1695).

The generator functions (``generate_harness`` / ``write_harness``) live in
``ton/dynamic/sandbox.py`` and are covered by ``test_ton_dynamic.py``; this
guards the CLI wiring that was missing (issue #1685 closed the generator
functions but never exposed a standalone command).
"""

from __future__ import annotations

import sys

import audit_core.ton.fingerprint as fp_mod
import audit_core.ton.threat_model as tm_mod
from audit_core.cli import main

_INVARIANTS = [
    {
        "id": "inv-value-conservation",
        "statement": "Total TON value accounted equals credited positions.",
        "category": "native-value-accounting",
        "severity": "high",
    },
]


def test_sandbox_gen_writes_specs(tmp_path, monkeypatch):
    monkeypatch.setattr(tm_mod, "run_threat_model", lambda p: {"invariants": _INVARIANTS})
    monkeypatch.setattr(
        fp_mod, "run_fingerprint", lambda p: {"entryPoints": [{"name": "recv_internal"}]}
    )
    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "gen-tests"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "ton-sandbox-gen", str(prog), "--output-dir", str(out)],
    )
    main()
    specs = list(out.glob("*.spec.ts"))
    assert specs, "expected at least one .spec.ts scaffold"
    assert "@ton/sandbox" in specs[0].read_text()


def test_sandbox_gen_no_invariants_is_graceful(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(tm_mod, "run_threat_model", lambda p: {"invariants": []})
    monkeypatch.setattr(fp_mod, "run_fingerprint", lambda p: {"entryPoints": []})
    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "gen-tests"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "ton-sandbox-gen", str(prog), "--output-dir", str(out)],
    )
    main()
    assert "nothing to generate" in capsys.readouterr().out
