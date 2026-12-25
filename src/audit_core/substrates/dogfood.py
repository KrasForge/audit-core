"""Aristoteles self-assurance ``internal_dogfood`` runner (BASANOS-257).

Implements ADR-0015 §7 & Wave H (`BASANOS-257`):
- :func:`run_internal_dogfood_audit`: runs deterministic, offline
  ``internal_dogfood`` ``p0``–``p3`` (`scope-recon`, `target-profile`,
  `basanos.facts-v1` extraction, universal + substrate-scoped standalone
  detectors, `triage.json`, and `phase-ledger.json` closure) with zero external
  paid binaries or network access required.
- :func:`run_dogfood_reaudit_delta`: executes cross-language caller-inclusive
  ``p10`` ``reaudit-delta`` on PR changed files using the repository's
  ``basanos.facts-v1`` call graph while spawning 0 background processes.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core import phase_closure as pc
from audit_core.artifact_io import atomic_write_text
from audit_core.facts.schema import FactBundle
from audit_core.substrates.p3_detectors import run_unattended_p0_to_p3
from audit_core.substrates.p10_reaudit_delta import run_cross_language_reaudit_delta
from audit_core.substrates.protocol import SubstrateRegistry


def _default_registry() -> SubstrateRegistry:
    from audit_core.substrates import default_registry

    return default_registry()


def _count_critical_high(findings: Sequence[Mapping[str, Any]]) -> int:
    count = 0
    for f in findings:
        sev = str(f.get("finalSeverity") or f.get("severity") or "").strip().lower()
        status = str(f.get("status") or "open").strip().lower()
        if sev in ("critical", "high") and status not in (
            "fixed",
            "mitigated",
            "resolved",
            "closed",
            "false-positive",
            "wont-fix",
        ):
            count += 1
    return count


def run_internal_dogfood_audit(
    repo_path: Path | str,
    out_dir: Path | str,
    *,
    engagement_id: str = "",
    advisories: Sequence[Mapping[str, Any]] = (),
    offline: bool = True,
    which_fn: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """Run deterministic ``internal_dogfood`` ``p0``–``p3`` self-assurance audit on *repo_path*.

    Never requires external paid binaries or live network access when
    ``offline=True`` (the default): all substrate extractors, ``basanos.facts-v1``
    tables, universal & substrate-scoped standalone detectors, CVE reachability
    triage, ``triage.json``, and ``phase-ledger.json`` closure execute cleanly
    in pure Python.
    """
    repo = Path(repo_path).resolve()
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    eff_which = (lambda _binary: None) if (offline and which_fn is None) else which_fn

    run_res = run_unattended_p0_to_p3(
        repo,
        out,
        engagement_id=engagement_id or f"dogfood-{repo.name}",
        mode="internal_dogfood",
        advisories=advisories,
        which_fn=eff_which,
    )

    triage_path = out / "p3_automated_triage" / "triage.json"
    triage_doc: dict[str, Any] = (
        json.loads(triage_path.read_text(encoding="utf-8"))
        if triage_path.is_file()
        else {"findings": []}
    )
    findings = [f for f in (triage_doc.get("findings") or []) if isinstance(f, Mapping)]
    crit_high_open = _count_critical_high(findings)

    closures = {c.phase: c for c in pc.closure(out)}
    p0_to_p3_closed = all(closures[p].closed() for p in ("p0", "p1", "p2", "p3"))

    summary: dict[str, Any] = {
        "schema": "basanos.internal-dogfood-audit/v1",
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "mode": "internal_dogfood",
        "offline": offline,
        "repo": str(repo),
        "outputDir": str(out),
        "substrates": run_res["substrates"],
        "airgapKb": run_res["airgapKb"],
        "factSummary": run_res["factSummary"],
        "detectorsRun": run_res["detectors"]["run"],
        "totalFindings": len(findings),
        "criticalHighOpenCount": crit_high_open,
        "zeroCriticalHigh": crit_high_open == 0,
        "p0ToP3Closed": p0_to_p3_closed,
        "phaseClosure": run_res["phaseClosure"],
        "artifacts": {
            "scope": str(out / "p0_scoping" / "scope.json"),
            "targetProfile": str(out / "p0_scoping" / "target-profile.json"),
            "factsDir": str(out / "p1_fingerprinting" / "facts"),
            "triage": str(triage_path),
            "phaseLedger": str(out / "phase-ledger.json"),
        },
        "ok": bool(run_res.get("ok")) and p0_to_p3_closed,
    }
    atomic_write_text(
        out / "dogfood-summary.json",
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
    )
    return summary


def run_dogfood_reaudit_delta(
    repo_path: Path | str,
    changed_files: Sequence[str],
    *,
    out_dir: Path | str | None = None,
    changed_symbols: Sequence[str] = (),
    baseline_findings: Sequence[Mapping[str, Any]] = (),
    current_findings: Sequence[Mapping[str, Any]] = (),
    baseline_ref: str = "",
) -> dict[str, Any]:
    """Run ``p10`` cross-language caller-inclusive ``reaudit-delta`` for dogfood PRs.

    Loads cached ``basanos.facts-v1`` Parquet tables from *out_dir* if present,
    or extracts them directly from *repo_path*, spawning 0 background processes.
    """
    repo = Path(repo_path).resolve()
    out = Path(out_dir).resolve() if out_dir is not None else None
    facts_dir = (out / "p1_fingerprinting" / "facts") if out is not None else None

    if facts_dir is not None and facts_dir.is_dir():
        bundle = FactBundle.load_parquet(facts_dir)
    else:
        bundle = _default_registry().extract_all_facts(repo)

    in_scope: list[str] | None = None
    if out is not None:
        scope_path = out / "p0_scoping" / "scope.json"
        if scope_path.is_file():
            try:
                scope_doc = json.loads(scope_path.read_text(encoding="utf-8"))
                raw_in = scope_doc.get("inScope")
                if isinstance(raw_in, list) and raw_in:
                    in_scope = [str(x) for x in raw_in if isinstance(x, str)]
            except (OSError, ValueError):
                in_scope = None

    return run_cross_language_reaudit_delta(
        bundle,
        changed_files=changed_files,
        changed_symbols=changed_symbols,
        in_scope=in_scope,
        baseline_findings=baseline_findings,
        current_findings=current_findings,
        baseline_ref=baseline_ref,
        repo_label=str(repo),
        output_dir=out,
        record_ledger=out is not None,
    )


__all__ = [
    "run_dogfood_reaudit_delta",
    "run_internal_dogfood_audit",
]
