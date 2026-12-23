# Release benchmark

Answers three questions for each release: how many known bugs are found (recall), how much of what is
reported is a known bug (precision), and how many tokens one verified High or Medium costs.

| File | Holds |
|---|---|
| `pins.json` | The corpora, their commits and the 16 targets scored: 8 from [EVMbench](https://github.com/openai/frontier-evals/tree/main/project/evmbench), 8 from [Web3Bugs](https://github.com/ZhangZhuoSJTU/Web3Bugs) |
| `loci.json` | Where the bug is, for the 110 labels whose corpus gives no link: `File.sol:function`, read off the contest reports |
| `corpus.py` | Fetches them and writes the labels as ground truth |
| `scan.py` | Runs the detectors on every target, without a model |
| `history.json` | One entry per release and surface |

## Detectors (`scan`), as in CI

```bash
python benchmarks/corpus.py web3bugs bench && python benchmarks/corpus.py evmbench bench
python benchmarks/scan.py bench
audit-core release-benchmark bench/ground_truth bench/runs --surface scan \
  --release 0.2.0 --history benchmarks/history.json --check
```

A new label or matching rule changes what the numbers mean. Record the last release again from its own runs in
the same change, so that the next comparison is between equals.

When a release is made, run the last command with `--record` instead of `--check` and commit
`history.json`.

## Audits by an agent (`report`)

This costs tokens, so CI does not start it. Audit the targets in `bench/src/` without showing the agent
`bench/ground_truth/`, with one output folder per target below `runs/`. Then:

```bash
audit-core token-usage runs/<target> ~/.claude/projects/<project>/<session>.jsonl
audit-core release-benchmark bench/ground_truth runs --release 0.2.0 --history benchmarks/history.json --check
```

`token-usage` sums what the API reported, subagents included. Use `--since` and `--until` when the
session did other work too, and `--prices` for dollars.

## Reading the numbers

- A match means that a finding points at the lines of a labelled bug. It does not prove that the finding
  describes that bug. On `scan`, recall therefore flatters detectors that flag much; read it together with
  precision.
- A finding that only shares a name with a bug, from another place, counts in the upper bounds
  (`recallUpperPct`, `precisionUpperPct`) until somebody has read it.
- Precision is a floor. The labels are the bugs a contest paid for, and a correct finding nobody was paid
  for counts against it.
- Only Mediums and above with a proof that passes the gate count as verified. Without one, or without a
  usage record, the cost is `null`.
- Two releases are compared on the targets both ran with the same labels. Recall or precision may fall by
  2 points, and the cost may rise by 20%, before `--check` fails.
- These contests are public and older than today's models, so an agent may remember the answers. Compare
  releases with each other; do not quote the recall as what an unknown target would get.
