# Detector precision / recall benchmark

Every other pass answers "does this detector fire on its own fixture?". This one
answers a harder question: across a labeled corpus, how often is each detector
right (precision) and how much does it catch (recall)? It runs every source-level
pass in `scan-all` over each labeled case and scores each detector shape.

## What it measures

Each corpus case is a small Solidity contract labeled with the detector shapes
that genuinely apply to it (empty for a clean case). The harness runs all
`scan-all` passes over each case and, per shape, counts:

- **true positive** - the shape is labeled and fired,
- **false positive** - the shape fired but is not labeled (a candidate real FP),
- **false negative** - the shape is labeled but did not fire (a miss).

From those it reports per-shape precision, recall and F1, plus micro (pooled over
all shapes) and macro (averaged over shapes) aggregates, the list of unexpected
detections, and the list of misses.

## Why it earns its keep

The seed corpus is curated and labeled from the detectors' actual output, so it
doubles as a regression guard: if a detector stops firing on a labeled positive,
recall drops and the test fails; if a detector starts firing where it should not,
a new unexpected detection appears and the test fails.

On day one the benchmark surfaced a real false positive: the token pass's
`unchecked-transfer` fires on an ERC721 `transferFrom`, which returns no value, so
there is nothing to check. It is recorded as the single known false positive; the
regression test tolerates it (`unexpected` must stay a subset of the known set)
while catching any new one, so it also serves as the ticket for a future fix.

## Commands

| Command | Purpose |
|---|---|
| `audit-core detector-benchmark` | Print the precision / recall report. |
| `audit-core detector-benchmark --output-dir <dir>` | Also write `detector-benchmark.json`. |
| MCP `detector_benchmark` | Run the benchmark and return the metrics. |

## Output

A table of per-shape TP / FP / FN and precision / recall / F1, the micro and macro
aggregates, and the misses and unexpected detections by case. The JSON form
(`detector-benchmark.json`) carries the same content for tracking scores over
time.

## Extending the corpus

The corpus lives in `_benchmark_corpus.py` as a list of `BenchmarkCase(name,
source, expected)`. Add a case, run `audit-core detector-benchmark` to see what
actually fires, and label `expected` with the shapes that genuinely apply. Larger
or real-world corpora can be passed straight to `run_benchmark(cases)`; the scoring
is corpus-agnostic. Because the labels are curated by hand, precision on this seed
set reflects cross-talk between detectors rather than field precision on
production code, which a larger labeled corpus would measure.

## Cross-pass clean-corpus floor

This benchmark scores individual shapes over a labeled corpus. The companion
[per-pack precision benchmark](pack-precision.md) adds the breadth guard for the
EVM side too: `tests/test_evm_precision.py` runs the full `scan_all` pass set over
a corpus of fully-defensive Solidity contracts (`tests/evm_clean.py`) and asserts
zero findings, so a contract that is safe on *every* axis at once trips nothing.
A pass tightened to clear a false positive there must still keep full recall here
(`test_seed_corpus_full_recall`).

## Testing

Tests cover the metric math on a synthetic corpus, a false-negative case, the seed
corpus keeping full recall, no new false positives beyond the known one, the
report rendering, and the CLI and MCP paths end to end.
