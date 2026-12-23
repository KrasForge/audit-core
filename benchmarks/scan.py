#!/usr/bin/env python3
"""Run the detector sweep over every fetched target.

    python benchmarks/scan.py WORK [--jobs N]

Writes WORK/runs/<target>/p3_automated_triage/static-analysis.json.
No model, no build of the target and no network: the same input gives the same
output, so a change in the score is a change in the detectors.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LIMIT_SECONDS = 900


def scan(source: Path, out: Path) -> str:
    """``""`` or why this target has no result."""
    # A detector measurement is not an engagement: there is no Phase 0-2 work to
    # have finished first, and nothing here is reported to anyone.
    try:
        done = subprocess.run(
            [sys.executable, "-m", "audit_core.cli", "--allow-open-phases", "scan-all", str(source),
             "--output-dir", str(out)],
            capture_output=True, text=True, timeout=LIMIT_SECONDS)
    except subprocess.TimeoutExpired:
        return f"no result in {LIMIT_SECONDS} s"
    return "" if done.returncode == 0 else done.stderr.strip()[-500:] or "failed"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("work", type=Path)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    root = args.work.resolve()
    targets = sorted(p for p in (root / "src").iterdir() if p.is_dir())
    with ThreadPoolExecutor(args.jobs) as pool:
        errors = list(pool.map(lambda t: scan(t, root / "runs" / t.name), targets))
    failed = [(t.name, e) for t, e in zip(targets, errors, strict=True) if e]
    for name, error in failed:
        print(f"error: {name}: {error}", file=sys.stderr)
    print(f"{len(targets) - len(failed)} of {len(targets)} targets scanned")
    # A missing target would shrink the comparison instead of failing it.
    sys.exit(1 if failed or not targets else 0)


if __name__ == "__main__":
    main()
