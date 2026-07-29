"""p5 must RUN the Foundry baseline, not just read what happens to be on disk.

The phase is documented as the step that "runs that suite under Foundry's
built-in invariant fuzzer as the baseline property-fuzzing campaign", but it only
ever parsed pre-existing JSON. On a target whose invariant suite genuinely fails,
it reported 0 violations while `forge test` on the same tree showed 3.
"""

from __future__ import annotations

import json

from audit_core.phases.p5_dynamic_analysis import manual_dynamic_analysis as mda

_FORGE_JSON = json.dumps({
    "test/Invariants.t.sol:Invariants": {
        "test_results": {
            "invariant_shareConservation()": {
                "status": "Success", "reason": None, "counterexample": None,
                "decoded_logs": [], "duration": {"secs": 1, "nanos": 0},
            },
            "invariant_priceEpochMatches()": {
                "status": "Failure",
                "reason": "observation window rotated without writing the price",
                "counterexample": None, "decoded_logs": [],
                "duration": {"secs": 2, "nanos": 0},
            },
        },
    },
})


class _Proc:
    def __init__(self, stdout: str, code: int = 0) -> None:
        self.stdout, self.stderr, self.returncode = stdout, "", code


def _foundry_repo(tmp_path):
    (tmp_path / "foundry.toml").write_text("[profile.default]\nsrc='src'\n")
    return tmp_path


def test_baseline_is_captured_where_the_json_scanner_finds_it(tmp_path, monkeypatch):
    """`save_raw` would name it .txt; the collector globs *.json."""
    monkeypatch.setattr(mda, "which", lambda _: "/usr/bin/forge")
    monkeypatch.setattr("audit_core.runner.run",
                        lambda *a, **k: _Proc(_FORGE_JSON))
    out = tmp_path / "out"
    assert mda._run_forge_baseline(_foundry_repo(tmp_path), out) is True
    written = out / "raw" / "forge-baseline.json"
    assert written.is_file()
    assert json.loads(written.read_text())


def test_a_failing_suite_is_kept_not_discarded(tmp_path, monkeypatch):
    """forge exits non-zero exactly when an invariant broke — the signal this
    phase exists to capture. Treating non-zero as failure would drop it."""
    monkeypatch.setattr(mda, "which", lambda _: "/usr/bin/forge")
    monkeypatch.setattr("audit_core.runner.run",
                        lambda *a, **k: _Proc(_FORGE_JSON, code=1))
    out = tmp_path / "out"
    assert mda._run_forge_baseline(_foundry_repo(tmp_path), out) is True
    parsed = json.loads((out / "raw" / "forge-baseline.json").read_text())
    results = parsed["test/Invariants.t.sol:Invariants"]["test_results"]
    assert results["invariant_priceEpochMatches()"]["status"] == "Failure"


def test_no_forge_binary_degrades_quietly(tmp_path, monkeypatch):
    monkeypatch.setattr(mda, "which", lambda _: None)
    assert mda._run_forge_baseline(_foundry_repo(tmp_path), tmp_path / "out") is False


def test_non_foundry_target_is_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(mda, "which", lambda _: "/usr/bin/forge")
    assert mda._run_forge_baseline(tmp_path, tmp_path / "out") is False


def test_unparseable_output_is_not_written(tmp_path, monkeypatch):
    """A build failure puts diagnostics on stdout; only keep what parses."""
    monkeypatch.setattr(mda, "which", lambda _: "/usr/bin/forge")
    monkeypatch.setattr("audit_core.runner.run",
                        lambda *a, **k: _Proc("Error: compiler run failed"))
    out = tmp_path / "out"
    assert mda._run_forge_baseline(_foundry_repo(tmp_path), out) is False
    assert not (out / "raw" / "forge-baseline.json").exists()
