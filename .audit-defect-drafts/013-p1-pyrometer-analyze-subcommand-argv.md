---
title: "p1: `structural_fingerprint` still calls `pyrometer analyze <file>` — the argv fix landed in p3 only, and p1 discards the result so the failure is unrecorded"
labels: bug
---

## What happened

`pyrometer` is installed and on PATH. Every p1 invocation against
`DelegatedStaking.sol` (Web3Bugs 043 covalent-contest) failed. The whole of
`raw/pyrometer-contracts_DelegatedStaking.txt`:

```
error: unexpected argument 'contracts/DelegatedStaking.sol' found

Usage: pyrometer [OPTIONS] <PATH>

For more information, try '--help'.
```

`fingerprint.json` says nothing about it. No findings field, no `skippedReason`, no error. The tool
reported as available, ran 20 times, contributed nothing, and left no trace in the artefact.

## Root cause

`src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:955`:

```python
result = run(
    ["pyrometer", "analyze", target],
    cwd=repo,
    timeout=120,
)
```

There is no `analyze` subcommand. Verified against the installed binary:

```
$ pyrometer --help
Usage: pyrometer [OPTIONS] <PATH>

Arguments:
  <PATH>
          The path to the solidity file to process
```

`analyze` binds to `<PATH>` and the real file lands as a second positional, which clap rejects. The
docstring at line 949 ("Run ``pyrometer analyze`` against a Solidity file") documents the wrong
contract.

## This is a half-landed fix

The identical bug was already found and fixed in the Phase-3 wrapper. `standard_static_analyzers.py:2755-2759`:

```python
# `pyrometer` takes the source path as its sole positional argument —
# `pyrometer [OPTIONS] <PATH>`. There is no `analyze` subcommand: passing
# one made `analyze` bind to <PATH> and the real file land as an extra
# positional, so every invocation died with "unexpected argument ... found"
# and the tool contributed nothing while still being counted as a run.
```

and lines 2794-2798 build the argv correctly:

```python
cmd = ["pyrometer"]
if remappings is not None:
    cmd += ["-r", str(remappings)]
cmd.append(sol)
```

The p1 call site was not updated. Two wrappers for one binary, one fixed and one not, with no test
tying them together.

## Second defect at the same site: the result is discarded

`_run_pyrometer` returns the combined output, and `structural_fingerprint.py:1160` throws it away:

```python
_run_pyrometer(repo, rel_path, output_dir)
```

Nothing else in the repo reads `raw/pyrometer-*` for p1 — the only parsers,
`parse_pyrometer_box` and `_parse_pyrometer_text`, live in
`standard_static_analyzers.py` and are called only from the p3 path. Meanwhile
`has_pyrometer = not skip_tools and which("pyrometer")` (line 997) is truthy, so the phase counts
pyrometer as a tool it ran.

So even with the argv corrected, p1 would write 20 raw files and read none of them. Either wire the
output into `StructuralFingerprint` or drop the p1 pyrometer pass and let the p3 wrapper own the
tool. Running it 20 times at up to 120 s each and discarding the result is the worst of the three
options.

## Repro

```
structural_fingerprint(repo="<any Solidity target>", output_dir="<out>")
cat <out>/raw/pyrometer-*.txt
```

Every file contains the `unexpected argument` error. `fingerprint.json` contains no mention of
pyrometer.

## Why it matters

Graceful degradation is the framework's contract: a tool that cannot run must say so with a
`skippedReason`. This one reports as installed, exits non-zero on every file, and leaves the
completeness reconciliation with nothing to reconcile — the operator closing p1 has no way to
distinguish "pyrometer ran and found nothing" from "pyrometer never parsed a single file". That is
the exact failure mode `AGENTS.md` and the phase checklists are built to prevent, and it is the
recurring shape from the known-issues note on wrapper CLI drift (stale echidna URL,
ethersolve/ethpector/evmole no-oping silently).

## Existing test coverage

Neither p1 test asserts on argv. `tests/test_structural_fingerprint.py:1607-1640`
(`TestPyrometerRawLabels`) monkeypatches `run` wholesale and checks only the raw output filenames;
`tests/test_structural_fingerprint.py:1714` monkeypatches `_run_pyrometer` itself.

Cheapest regression fixture: capture `cmd` in the existing `run` stub and assert

```python
assert "analyze" not in cmd
assert cmd[-1].endswith(".sol")
```

Add the symmetric assert against the p3 builder in `tests/test_standard_static_analyzers.py` so the
two wrappers cannot drift apart again.
