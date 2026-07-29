"""A capped or undecidable analyser must say so in the artefact (#3280).

`static-analysis.json` recording "mythril → 0 findings" for a pass that saw a
third of the target is indistinguishable from a clean run over all of it, and
the reader has no way to tell.
"""

from __future__ import annotations

import json

from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    prioritise_targets,
)
from audit_core.phases.p3_automated_triage.taint_datalog import run_taint_scan


# -- capped-target ordering --------------------------------------------------

_FILES = [
    "contracts/AAA.sol", "contracts/BBB.sol",
    "contracts/UniswapOracle/UniswapAnchoredView.sol", "contracts/ZZZ.sol",
]


def _write_fork_delta(tmp_path, review_order):
    d = tmp_path / "p1_fingerprinting"
    d.mkdir(parents=True, exist_ok=True)
    (d / "fork-delta.json").write_text(json.dumps({"reviewOrder": review_order}))


def test_fork_delta_review_order_decides_what_a_capped_pass_sees(tmp_path):
    """Listing order made coverage an accident of alphabetical position.

    On a real engagement mythril analysed the first 10 of 31 files and the whole
    oracle package — where every High lived — was never reached.
    """
    _write_fork_delta(tmp_path, [
        "contracts/UniswapOracle/UniswapAnchoredView.sol:102-113",
        "contracts/ZZZ.sol:5-9",
    ])
    ordered = prioritise_targets(_FILES, output_dir=tmp_path)
    assert ordered[0] == "contracts/UniswapOracle/UniswapAnchoredView.sol"
    assert ordered[1] == "contracts/ZZZ.sol"


def test_unranked_files_keep_their_order_behind_ranked_ones():
    """Ranking only reorders — nothing is dropped here."""
    ordered = prioritise_targets(_FILES, output_dir=None)
    assert ordered == _FILES


def test_missing_or_unreadable_artefact_leaves_input_untouched(tmp_path):
    assert prioritise_targets(_FILES, output_dir=tmp_path) == _FILES
    d = tmp_path / "p1_fingerprinting"
    d.mkdir(parents=True, exist_ok=True)
    (d / "fork-delta.json").write_text("{not json")
    assert prioritise_targets(_FILES, output_dir=tmp_path) == _FILES


def test_threat_model_review_queue_is_the_fallback(tmp_path):
    d = tmp_path / "p2_threat_modeling"
    d.mkdir(parents=True, exist_ok=True)
    (d / "threat-model.json").write_text(json.dumps({
        "reviewQueue": [{"file": "contracts/ZZZ.sol"}],
    }))
    assert prioritise_targets(_FILES, output_dir=tmp_path)[0] == "contracts/ZZZ.sol"


def test_ranking_never_loses_a_file(tmp_path):
    _write_fork_delta(tmp_path, ["contracts/ZZZ.sol:1-2"])
    assert sorted(prioritise_targets(_FILES, output_dir=tmp_path)) == sorted(_FILES)


# -- taint: undecided is not clean -------------------------------------------

def test_taint_without_sources_reports_skipped_not_run(monkeypatch):
    """`status: run` + `flowCount: 0` read as "analysed, nothing found"."""
    import audit_core.phases.p3_automated_triage.taint_datalog as td

    monkeypatch.setattr(td, "run_taint_analysis",
                        lambda *a, **k: {"ran": True, "tool": "slither", "flows": []})
    out = run_taint_scan(None)   # repo is unused by the stub
    assert out.status == "skipped"
    assert out.skippedReason, "an undecided pass must carry a reason"
    assert "UNDECIDED, not clean" in out.skippedReason


def test_taint_with_sources_and_a_flow_is_a_real_run(monkeypatch):
    import audit_core.phases.p3_automated_triage.taint_datalog as td

    monkeypatch.setattr(td, "run_taint_analysis", lambda *a, **k: {
        "ran": True, "tool": "slither",
        "flows": [{"variable": "amount", "sink": "transfer", "path": ["a", "b"]}],
    })
    out = run_taint_scan(None, sources=[("amount",)], sinks=[("transfer",)])
    assert out.status == "run"
    assert out.flowCount == 1
    assert out.skippedReason == ""


def test_taint_still_skips_when_slither_is_absent(monkeypatch):
    import audit_core.phases.p3_automated_triage.taint_datalog as td

    monkeypatch.setattr(td, "run_taint_analysis", lambda *a, **k: {
        "ran": False, "tool": "slither", "flows": [],
        "skippedReason": "slither not found on PATH",
    })
    out = run_taint_scan(None)
    assert out.status == "skipped"
    assert "slither not found" in out.skippedReason
