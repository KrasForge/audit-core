"""Phase 3 - Detector precision / recall benchmark.

A labeled corpus of small Solidity cases, each annotated with the detector shapes
that genuinely apply to it, run through every source-level pass in ``scan_all``.
For each shape the harness counts true positives, false positives and false
negatives across the corpus and reports precision, recall and F1, plus micro and
macro aggregates, the individual unexpected detections (candidate false
positives), and the misses (labeled shapes a pass failed to fire).

This measures which detectors earn their keep rather than merely whether each one
fires on its own fixture. The seed corpus is curated and doubles as a regression
guard; the harness accepts any larger or real corpus through ``run_benchmark``.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class BenchmarkCase:
    """A labeled corpus entry."""

    name: str
    source: str
    # Shapes that genuinely apply to this contract (empty for a clean case).
    expected: frozenset[str]


@dataclass(frozen=True, slots=True)
class ShapeMetric:
    """Per-shape scores over the corpus."""

    shape: str
    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float

    def to_dict(self) -> dict:
        return {
            "shape": self.shape, "tp": self.tp, "fp": self.fp, "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
        }


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    """The full benchmark outcome."""

    cases: int
    shapes: list[ShapeMetric]
    micro_precision: float
    micro_recall: float
    micro_f1: float
    macro_precision: float
    macro_recall: float
    # (case name, shape) detected but not labeled: candidate false positives.
    unexpected: list[tuple[str, str]] = field(default_factory=list)
    # (case name, shape) labeled but not detected: misses.
    missed: list[tuple[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "cases": self.cases,
            "micro": {
                "precision": round(self.micro_precision, 4),
                "recall": round(self.micro_recall, 4),
                "f1": round(self.micro_f1, 4),
            },
            "macro": {
                "precision": round(self.macro_precision, 4),
                "recall": round(self.macro_recall, 4),
            },
            "shapes": [m.to_dict() for m in self.shapes],
            "unexpected": [list(u) for u in self.unexpected],
            "missed": [list(m) for m in self.missed],
        }


def detected_shapes(source: str, name: str = "Case.sol") -> set[str]:
    """The detector shapes every ``scan_all`` pass fires on one source."""
    from audit_core.phases.p3_automated_triage.scan_all import run_findings

    out: set[str] = set()
    for _tool, findings in run_findings([(name, source)], include_demoted=True):
        for f in findings:
            out.add(f.detector)
    return out


def _f1(precision: float, recall: float) -> float:
    return 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0


def run_benchmark(cases: list[BenchmarkCase] | None = None) -> BenchmarkResult:
    """Score every detector shape over the corpus."""
    corpus = cases if cases is not None else _load_corpus()
    # ``detected`` is keyed by case name; duplicate names would silently collide
    # (a later case would overwrite an earlier one's detections and both would
    # then be scored against the survivor). Reject them loudly instead.
    names = [c.name for c in corpus]
    if len(names) != len(set(names)):
        dupes = sorted({n for n in names if names.count(n) > 1})
        raise ValueError(f"duplicate benchmark case names: {', '.join(dupes)}")
    detected = {c.name: detected_shapes(c.source, c.name) for c in corpus}

    shapes: set[str] = set()
    for c in corpus:
        shapes |= c.expected
        shapes |= detected[c.name]

    metrics: list[ShapeMetric] = []
    tot_tp = tot_fp = tot_fn = 0
    for s in sorted(shapes):
        tp = fp = fn = 0
        for c in corpus:
            exp = s in c.expected
            det = s in detected[c.name]
            if exp and det:
                tp += 1
            elif det and not exp:
                fp += 1
            elif exp and not det:
                fn += 1
        precision = tp / (tp + fp) if (tp + fp) else 1.0
        recall = tp / (tp + fn) if (tp + fn) else 1.0
        metrics.append(ShapeMetric(s, tp, fp, fn, precision, recall, _f1(precision, recall)))
        tot_tp += tp
        tot_fp += fp
        tot_fn += fn

    # Zero predictions (a total detector / import outage) leaves precision
    # undefined; report 0.0 rather than a vacuous 1.0 so the outage stays
    # visible instead of printing a perfect score. This mirrors the macro rule
    # below (p_shapes excludes no-prediction shapes). Recall already reads 0.0
    # in an outage because the corpus still carries positive labels; its 1.0
    # fallback only applies to a label-free corpus (symmetric with macro_r).
    micro_p = tot_tp / (tot_tp + tot_fp) if (tot_tp + tot_fp) else 0.0
    micro_r = tot_tp / (tot_tp + tot_fn) if (tot_tp + tot_fn) else 1.0
    # A shape that made no prediction (tp+fp==0) has a placeholder precision of
    # 1.0; averaging that in makes macro precision read perfect while the
    # detector is effectively dead. Average only over shapes that predicted
    # (and, symmetrically, over shapes that had positive labels for recall). (#1061)
    p_shapes = [m for m in metrics if (m.tp + m.fp) > 0]
    r_shapes = [m for m in metrics if (m.tp + m.fn) > 0]
    macro_p = sum(m.precision for m in p_shapes) / len(p_shapes) if p_shapes else 1.0
    macro_r = sum(m.recall for m in r_shapes) / len(r_shapes) if r_shapes else 1.0

    unexpected = sorted(
        (c.name, s) for c in corpus for s in detected[c.name] - c.expected)
    missed = sorted(
        (c.name, s) for c in corpus for s in c.expected - detected[c.name])

    return BenchmarkResult(
        cases=len(corpus), shapes=metrics,
        micro_precision=micro_p, micro_recall=micro_r, micro_f1=_f1(micro_p, micro_r),
        macro_precision=macro_p, macro_recall=macro_r,
        unexpected=unexpected, missed=missed)


def format_report(result: BenchmarkResult) -> str:
    """A human-readable table of the benchmark result."""
    lines = [
        f"Detector benchmark over {result.cases} labeled cases",
        "",
        f"  micro  precision={result.micro_precision:.3f}  "
        f"recall={result.micro_recall:.3f}  f1={result.micro_f1:.3f}",
        f"  macro  precision={result.macro_precision:.3f}  "
        f"recall={result.macro_recall:.3f}",
        "",
        f"  {'shape':<34} {'TP':>3} {'FP':>3} {'FN':>3}  {'prec':>5} {'rec':>5} {'f1':>5}",
        "  " + "-" * 68,
    ]
    for m in result.shapes:
        lines.append(
            f"  {m.shape:<34} {m.tp:>3} {m.fp:>3} {m.fn:>3}  "
            f"{m.precision:>5.2f} {m.recall:>5.2f} {m.f1:>5.2f}")
    if result.missed:
        lines += ["", "  misses (labeled but not detected):"]
        lines += [f"    {name}: {shape}" for name, shape in result.missed]
    if result.unexpected:
        lines += ["", "  unexpected detections (candidate false positives):"]
        lines += [f"    {name}: {shape}" for name, shape in result.unexpected]
    return "\n".join(lines)


# -- corpus ------------------------------------------------------------------
# Each case is minimal so it trips only the shapes genuinely present, which are
# listed in ``expected``. Positive cases guard recall (a detector regression
# turns one into a miss); near-miss negative cases guard precision (an
# over-firing regression turns one into an unexpected detection).
#
# The corpus lives in ``_benchmark_corpus``, which imports ``BenchmarkCase`` from
# here. Importing it back at module scope closed that loop, so whichever module
# was imported *first* decided whether the pair loaded at all: importing
# ``_benchmark_corpus`` directly re-entered this module, hit the bottom import
# against a half-built corpus module and raised ImportError. Resolve the corpus
# lazily instead, so nothing here imports ``_benchmark_corpus`` at import time
# and either module is independently importable. (#2777)


# Annotation only: it declares the type of the lazily served ``CORPUS`` for
# static checkers without binding a module attribute, so ``__getattr__`` below
# still runs on first access.
CORPUS: list[BenchmarkCase]


def _load_corpus() -> list[BenchmarkCase]:
    """The seed corpus, imported on use so the two modules stay acyclic."""
    from audit_core.phases.p3_automated_triage._benchmark_corpus import CORPUS

    return CORPUS


def __getattr__(name: str) -> object:
    # ``CORPUS`` stays a public attribute of this module (it is in ``__all__``
    # and callers import it from here); PEP 562 lets it resolve on first access
    # rather than at import time. (#2777)
    if name == "CORPUS":
        return _load_corpus()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "BenchmarkCase", "BenchmarkResult", "ShapeMetric", "CORPUS",
    "detected_shapes", "run_benchmark", "format_report",
]
