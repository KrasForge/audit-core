"""Tests for the detector precision / recall benchmark (Phase 3.4)."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys

import pytest

from audit_core.cli import main
from audit_core.phases.p3_automated_triage import detector_benchmark as db
from audit_core.phases.p3_automated_triage.detector_benchmark import (
    BenchmarkCase,
    format_report,
    run_benchmark,
)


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


def test_micro_precision_zero_on_no_predictions(monkeypatch):
    # A total detector / import outage: nothing fires anywhere in the corpus,
    # yet cases carry positive labels. Precision is undefined (tot_tp+tot_fp==0)
    # and must read 0.0 -- a vacuous 1.0 would hide the outage behind a perfect
    # score. Recall still drops to 0.0, so the regression stays visible.
    monkeypatch.setattr(db, "detected_shapes", lambda source, name="Case.sol": set())
    cases = [
        BenchmarkCase("a", "contract C {}", frozenset({"weak-randomness"})),
        BenchmarkCase("b", "contract D {}", frozenset({"reentrancy"})),
    ]
    r = run_benchmark(cases)
    assert r.micro_precision == 0.0
    assert r.micro_recall == 0.0
    assert r.micro_f1 == 0.0
    # The rendered report must not advertise a perfect micro precision either.
    assert "micro  precision=0.000" in format_report(r)


def test_duplicate_case_names_rejected():
    # ``detected`` is keyed by case name; two cases sharing a name would silently
    # collide (the second overwrites the first and both are scored against the
    # survivor). run_benchmark must reject the collision loudly.
    cases = [
        BenchmarkCase("dup", "contract A { function f() external { t.transfer(a, b); } }",
                      frozenset({"unchecked-erc20-transfer"})),
        BenchmarkCase("dup", "contract B { function f() external {} }", frozenset()),
        BenchmarkCase("unique", "contract E {}", frozenset()),
    ]
    with pytest.raises(ValueError, match="duplicate benchmark case names: dup"):
        run_benchmark(cases)


def test_unique_case_names_accepted():
    # The duplicate guard must not reject a well-formed (unique-name) corpus.
    cases = [
        BenchmarkCase("one", "contract A {}", frozenset()),
        BenchmarkCase("two", "contract B {}", frozenset()),
    ]
    r = run_benchmark(cases)
    assert r.cases == 2


def test_seed_corpus_full_recall():
    # Every labeled positive is still detected: a detector regression fails here.
    r = run_benchmark()
    assert r.missed == []
    assert r.micro_recall == 1.0


def test_seed_corpus_no_false_positives():
    # The seed corpus is false-positive-clean: any unexpected detection (a
    # detector firing on a shape it is not labeled for) is a precision
    # regression. (Previously this allowed a documented ERC721 unchecked-transfer
    # FP; that was fixed, leaving the allowlist empty and the assertion vacuous —
    # so a returning FP would have passed silently.)
    r = run_benchmark()
    assert r.unexpected == []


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


def test_corpus_module_importable_first():
    # #2777: the harness imported the corpus at module scope while the corpus
    # imports ``BenchmarkCase`` back from the harness, so importing
    # ``_benchmark_corpus`` first re-entered a half-built module and raised
    # ImportError instead of loading the corpus. Import it in a fresh
    # interpreter, corpus first, and require the labeled cases to load.
    code = (
        "import audit_core.phases.p3_automated_triage._benchmark_corpus as m;"
        "print(len(m.CORPUS))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert int(proc.stdout.strip()) > 0


def test_corpus_still_exported_from_harness():
    # #2777: breaking the cycle must not drop ``CORPUS`` from the harness's
    # public surface -- it is in ``__all__`` and callers import it from here.
    from audit_core.phases.p3_automated_triage.detector_benchmark import CORPUS

    assert "CORPUS" in db.__all__
    assert CORPUS is db.CORPUS
    assert len(CORPUS) > 0
    with pytest.raises(AttributeError):
        _ = db.definitely_not_an_attribute
