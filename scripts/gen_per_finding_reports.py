#!/usr/bin/env python3
"""Write one standalone report per High/Medium finding — for EVERY such finding.

`bug_reports` (audit-core's Immunefi-submission generator) writes a report only
for *submittable* findings — those with a runnable PoC — and deliberately omits
trusted-admin / conformance / unproven findings that have no runnable exploit.
That is correct for bounty submissions, but an audit engagement wants every
High and Medium finding to have its own report regardless.

This reuses the exact per-finding renderer (`immunefi_report`) but bypasses the
submittability gate, so all High/Medium findings get an identically-structured
report. The runnable PoC's source is embedded inline where the finding's `poc`
field names a real file (paths resolve against the target repo root); a
finding with no runnable PoC carries its demonstration text and reads
"no runnable PoC" in the risk breakdown.

Usage:
    python scripts/gen_per_finding_reports.py <target-repo> [--severities high,medium]

Reads  <target-repo>/audit-output/p8_reporting/report.json
Writes <target-repo>/audit-output/p8_reporting/findings/<ID>-<slug>.md  (+ README index)
Run outward-facing output through `audit_core.redact` before sharing.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from audit_core.phases.p8_reporting.immunefi_reports import immunefi_report
from audit_core.phases.p8_reporting.submission_ids import build_alias_map


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")[:60]


def _runnable(finding: dict) -> bool:
    poc = str(finding.get("poc") or "")
    return ".sol" in poc and not re.search(r"\bn/?a\b", poc, re.IGNORECASE)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo", help="target repo root (contains audit-output/)")
    ap.add_argument("--severities", default="high,medium",
                    help="comma-separated severities to emit (default: high,medium)")
    ap.add_argument("--output-dir", default=None,
                    help="override the p8 output dir (default: <repo>/audit-output/p8_reporting)")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    p8 = Path(args.output_dir) if args.output_dir else repo / "audit-output" / "p8_reporting"
    report_path = p8 / "report.json"
    if not report_path.is_file():
        print(f"error: {report_path} not found — run report_write first", file=sys.stderr)
        return 1

    report = json.loads(report_path.read_text())
    meta = report.get("meta", {})
    wanted = {s.strip().lower() for s in args.severities.split(",") if s.strip()}

    def sev(f: dict) -> str:
        return str(f.get("finalSeverity") or f.get("severity") or "").lower()

    findings = [f for f in report.get("findings", []) if sev(f) in wanted]
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    findings.sort(key=lambda f: (rank.get(sev(f), 9), str(f.get("id"))))

    # Over the WHOLE report, not the selected severities: a High may cite a Low
    # that gets no report of its own, and that reference still has to resolve.
    # Omitting this argument is what shipped 78 occurrences of "another finding
    # in this audit" to a client, three of them inside inlined PoC source. The
    # in-module driver has always built it; this script did not. (#3670)
    aliases = build_alias_map(
        list(report.get("findings") or [])
        + list(report.get("informationals") or []))

    outdir = p8 / "findings"
    outdir.mkdir(parents=True, exist_ok=True)

    index = [
        "# Per-finding reports\n",
        "One standalone report per finding at the selected severities "
        f"({', '.join(sorted(wanted))}). Runnable PoC source is embedded inline "
        "where a PoC exists; findings where a runnable exploit is genuinely N/A "
        "(trusted-admin / conformance / unproven) carry a concrete demonstration "
        "and state the reason.\n",
        "| ID | Severity | PoC | Report |",
        "|---|---|---|---|",
    ]
    written = 0
    emitted: set[str] = set()
    for f in findings:
        fid = str(f.get("id") or f.get("findingId") or "FINDING")
        fn = f"{fid}-{_slug(f.get('title'))}.md"
        emitted.add(fn)
        (outdir / fn).write_text(
            immunefi_report(f, meta=meta, repo=repo, aliases=aliases))
        index.append(
            f"| {fid} | {sev(f).title()} | "
            f"{'embedded code' if _runnable(f) else 'demonstration (N/A)'} | "
            f"[{fn}]({fn}) |")
        written += 1

    # A filename embeds the report id and title slug, both of which move when a
    # finding is re-graded or retitled, so a re-run must delete what it no longer
    # emits. Without this the directory accumulated a stale copy of the same
    # finding under its old id and old severity. (#3274)
    stale = sorted(
        q.name for q in outdir.glob("*.md")
        if q.name != "README.md" and q.name not in emitted
    )
    for name in stale:
        (outdir / name).unlink()

    (outdir / "README.md").write_text("\n".join(index) + "\n")
    print(f"wrote {written} per-finding report(s) to {outdir}"
          + (f"; removed {len(stale)} orphaned by a previous run" if stale else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
