"""Tests for the rust_wasm one-command pipeline runner (issue #700).

Exercises ``rust-wasm-run`` end-to-end through ``audit_core.cli.main`` and
asserts the pipeline writes each pack artefact plus a run summary. The kani step
is tolerant of a missing ``cargo-kani`` binary (monkeypatched ``shutil.which``)
and ``--skip-tools``, so the test never depends on the prover being installed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from audit_core.rust_wasm import kani

# A small contract with an unguarded state-mutating export, enough for the
# detector source scan and the threat model to have something to chew on.
_CONTRACT = """
pub struct State { pub balance: u128 }

pub fn withdraw(state: &mut State, amount: u128) {
    state.balance = state.balance - amount;
}

pub fn deposit(state: &mut State, amount: u128) {
    state.balance = state.balance + amount;
}
"""


def _make_program(tmp_path: Path) -> Path:
    program = tmp_path / "prog"
    (program / "src").mkdir(parents=True)
    (program / "src" / "lib.rs").write_text(_CONTRACT)
    return program


def test_rust_wasm_run_writes_all_artefacts(tmp_path, monkeypatch, capsys):
    from audit_core.cli import main

    # No cargo-kani binary available: the run must degrade gracefully.
    monkeypatch.setattr(kani.shutil, "which", lambda name: None)

    program = _make_program(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys,
        "argv",
        ["audit-core", "rust-wasm-run", str(program),
         "--output-dir", str(out), "--skip-tools"],
    )
    main()

    pack_out = out / "rust_wasm"
    for name in ("threat-model.json", "findings.json", "exploit-prep.json"):
        assert (pack_out / name).is_file(), f"missing {name}"

    # Summary artefact and stdout summary are both present and consistent.
    summary_path = pack_out / "run-summary.json"
    assert summary_path.is_file()
    summary = json.loads(summary_path.read_text())
    assert summary["pack"] == "rust_wasm"
    assert summary["errors"] == []
    assert "findingCounts" in summary
    assert summary["toolsAvailable"]["kani"] is False
    for name in ("threat-model.json", "findings.json", "exploit-prep.json"):
        assert name in summary["artefacts"]

    printed = json.loads(capsys.readouterr().out)
    assert printed["outputDir"] == str(pack_out.resolve())


def test_rust_wasm_run_bridges_findings(tmp_path, monkeypatch):
    from audit_core.cli import main

    monkeypatch.setattr(kani.shutil, "which", lambda name: None)

    program = _make_program(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys,
        "argv",
        ["audit-core", "rust-wasm-run", str(program), "--output-dir", str(out)],
    )
    main()

    bridged_path = out / "rust_wasm" / "validated-findings.json"
    assert bridged_path.is_file()
    bridged = json.loads(bridged_path.read_text())
    assert bridged["pack"] == "rust_wasm"
    assert "findings" in bridged
