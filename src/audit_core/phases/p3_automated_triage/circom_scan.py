"""Phase 3 - Circom constraint-shape pass: the toolchain-free circuit detector.

The ZK half of the pipeline used to stop at the verifier contract:
``precompile_crypto_scan`` and ``fiat_shamir_scan`` read the Solidity that
*consumes* a proof, and nothing read the circuit that *produces* one. The p2
attack tree has carried the leaf "Under-constrained circuit (invalid proof
accepted)" with no detector behind it. ``circomspect_analysis`` (#3704) reads
circuits, but only where a Rust toolchain installed it. This pass is the floor
under it: the statically visible constraint hazards, matched from source with no
binary at all, in the same file-scoped "surface present, guard absent" style as
the two verifier-side passes. (#3705)

Five shapes, each firing only when the surface is present and the constraint
absent:

- ``circom-unconstrained-assignment`` — a ``<--`` target no ``===`` / ``<==``
  in its template ever mentions.
- ``circom-assert-not-constraint`` — ``assert()`` over a *signal*, which binds
  the witness generator and not the proof. An assert over a template parameter
  is an instantiation guard and stays quiet.
- ``circom-missing-range-check`` — an entry-template input reaching a
  ``LessThan``-family comparator with no bit-width bound, or a literal
  ``Num2Bits(>=254)`` with no ``AliasCheck``.
- ``circom-unconstrained-division`` — a constrained quotient whose divisor no
  constraint proves non-zero.
- ``circom-public-signal-unconstrained`` — a ``component main {public [...]}``
  signal that no constraint in the entry template mentions.

**The shapes are defined once, in the Circom pack.** This module runs the pack's
checks (:mod:`audit_packs.circom.checks`) and maps their categories onto p3 ids
through :data:`audit_packs.circom.taxonomy.SCAN_SHAPES`. Two copies of a regex
over the same material would drift, and ``circom-detect`` and ``circom-scan``
would then disagree about the same circuit — the failure #3706 names.

**Corpus.** Circuits come from ``fork_delta.gather_circuit_sources`` — the
sibling of the Solidity enumerator, carrying ``zk_provenance``'s
vendored / test / mock filter (#3703) — so a bundled circomlib copy is a
dependency, not a target. ``scan_findings`` reads only the ``.circom`` rows of
whatever it is handed, so the Solidity-only callers of ``scan_all.run_findings``
(``review_diff``, the detector benchmark) run it harmlessly over nothing.

Precision is the contract. Every check is statement-scoped and errs towards
silence, and the circomlib primitives (``Num2Bits``, ``IsZero``, ``IsEqual``,
``LessThan`` and siblings, ``Num2Bits_strict``) produce zero findings — pinned
by the golden tests. Per #3701's anti-goal, a shape that cannot clear that is
not loosened until something appears.
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "zk-circuit"
_SUFFIX = ".circom"


def _confidence(score: float) -> str:
    if score >= 0.8:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low"


def _circuit_rows(sources: object) -> list[tuple[str, str]]:
    """The well-formed ``.circom`` rows of *sources*; everything else dropped."""
    if not isinstance(sources, (list, tuple)):
        return []
    rows: list[tuple[str, str]] = []
    for row in sources:
        if not isinstance(row, (list, tuple)) or len(row) != 2:
            continue
        path, text = row
        if not isinstance(text, str) or not str(path).endswith(_SUFFIX):
            continue
        rows.append((str(path), text))
    return rows


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    """Run the Circom pack's constraint checks over the ``.circom`` rows of *sources*."""
    rows = _circuit_rows(sources)
    if not rows:
        return []
    from audit_core.pack_api import pack_module, pack_skip_reason
    from audit_core.runner import log

    reason = pack_skip_reason("circom")
    if reason:
        log("3", f"circom-scan: {len(rows)} circuit file(s) NOT SCANNED: {reason}")
        return []
    pack_module("circom", "checks").load()
    detectors = pack_module("circom", "detectors")
    shapes = pack_module("circom", "taxonomy").SCAN_SHAPES
    ctx = detectors.DetectorContext.from_sources(Path("."), rows)
    out: list[StaticAnalysisFinding] = []
    for f in detectors.run_all(ctx):
        shape = shapes.get(f.category)
        if shape is None:
            continue  # a pack check with no p3 shape is not surfaced under an invented id
        out.append(StaticAnalysisFinding(
            detector=shape,
            severity=f.severity,
            file=f.file,
            line=f.line,
            description=f"[{_TAG}] {f.message}",
            confidence=_confidence(f.confidence),
        ))
    out.sort(key=lambda x: (x.file, x.line, x.detector))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_circuit_sources

    return scan_findings(gather_circuit_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if isinstance(existing, dict) and existing else (
        StaticAnalysis().to_dict())
    runs = list(data.get("runs") or [])
    runs = [r for r in runs if not (isinstance(r, dict) and r.get("tool") == "circom-scan")]
    # Without the pack this pass read nothing, and an empty run with no reason
    # would be indistinguishable from circuits that are clean.
    from audit_core.pack_api import pack_skip_reason

    reason = "" if findings else pack_skip_reason("circom")
    runs.append(asdict(StaticAnalysisRun(
        tool="circom-scan", command="audit-core circom-scan",
        pathFilters=[], findings=list(findings or []),
        skippedReason=reason, status="skipped" if reason else "ok")))
    data["runs"] = runs
    return data
