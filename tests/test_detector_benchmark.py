"""Tests for the detector precision / recall benchmark (Phase 3.4)."""

from __future__ import annotations

import asyncio
import json
import sys

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.detector_benchmark import (
    BenchmarkCase,
    format_report,
    run_benchmark,
)

# The one documented false positive on the seed corpus: the token pass flags an
# ERC721 transferFrom (which returns void) as an unchecked transfer. Any NEW
# unexpected detection is a regression.
KNOWN_FALSE_POSITIVES = {("account_erc721", "unchecked-transfer")}


def test_metric_math_on_synthetic_corpus():
    # A detector that fires only on a bare transfer.
    cases = [
        BenchmarkCase("pos", "contract C { function f() external { t.transfer(a, b); } }",
                      frozenset({"unchecked-erc20-transfer"})),
        BenchmarkCase("neg", "contract C { function f() external {} }", frozenset()),
    ]
    r = run_benchmark(cases)
    m = {s.shape: s for s in r.shapes}
    assert m["unchecked-erc20-transfer"].tp == 1
    assert m["unchecked-erc20-transfer"].fp == 0
    assert m["unchecked-erc20-transfer"].fn == 0
    assert m["unchecked-erc20-transfer"].precision == 1.0
    assert m["unchecked-erc20-transfer"].recall == 1.0


def test_missing_label_counts_as_false_negative():
    # Label a shape the source does not trigger: it must show as a miss.
    cases = [BenchmarkCase(
        "x", "contract C { function f() external {} }",
        frozenset({"weak-randomness"}))]
    r = run_benchmark(cases)
    assert ("x", "weak-randomness") in r.missed
    assert next(s for s in r.shapes if s.shape == "weak-randomness").recall == 0.0


def test_macro_precision_excludes_no_prediction_shapes():
    # #1061: a labeled shape that never fires (tp+fp==0) carries a placeholder
    # precision of 1.0. Averaging it in makes macro precision read perfect while
    # the detector is dead, so it must be excluded from the macro average.
    cases = [
        # A real detection that is NOT expected → a false positive (precision 0).
        BenchmarkCase("fp",
                      "contract C { function f() external { t.transfer(a, b); } }",
                      frozenset()),
        # A labeled shape the source never triggers → pure miss, no prediction.
        BenchmarkCase("dead", "contract C { function f() external {} }",
                      frozenset({"weak-randomness"})),
    ]
    r = run_benchmark(cases)
    # There is genuinely a no-prediction shape in the corpus...
    assert any((s.tp + s.fp) == 0 for s in r.shapes)
    # ...and macro precision averages only the shapes that predicted, so the
    # dead shape's placeholder 1.0 does not inflate it.
    predicting = [s for s in r.shapes if (s.tp + s.fp) > 0]
    expected = sum(s.precision for s in predicting) / len(predicting)
    assert abs(r.macro_precision - expected) < 1e-9
    # The dead shape's 1.0 would have raised the average had it been included.
    assert r.macro_precision < 1.0


def test_seed_corpus_full_recall():
    # Every labeled positive is still detected: a detector regression fails here.
    r = run_benchmark()
    assert r.missed == []
    assert r.micro_recall == 1.0


def test_seed_corpus_no_new_false_positives():
    r = run_benchmark()
    assert set(r.unexpected) <= KNOWN_FALSE_POSITIVES


def test_report_renders():
    text = format_report(run_benchmark())
    assert "Detector benchmark over" in text
    assert "precision" in text


def test_cli_runs_and_writes_json(tmp_path, monkeypatch, capsys):
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "detector-benchmark", "--output-dir", str(out)])
    main()
    captured = capsys.readouterr()
    assert "Detector benchmark over" in captured.out
    data = json.loads((out / "detector-benchmark.json").read_text())
    assert data["micro"]["recall"] == 1.0
    assert "shapes" in data


def test_mcp_tool_returns_metrics():
    from audit_core.mcp_server import detector_benchmark

    result = asyncio.run(detector_benchmark())
    assert result["micro"]["recall"] == 1.0
    assert isinstance(result["shapes"], list)
