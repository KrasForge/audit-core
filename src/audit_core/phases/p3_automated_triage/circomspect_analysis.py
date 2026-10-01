"""
Phase 3.1.74 — circomspect (ZK circuit static analysis)

Runs Trail of Bits' ``circomspect`` over the target's own Circom sources and
folds the run into ``static-analysis.json``.

→ appends to ``static-analysis.json``

**Why this is its own pass and not a ``*_scan``.** (#3704) Every ``*_scan``
detector reaches triage through one uniform contract — ``scan_repo(repo) ->
list[StaticAnalysisFinding]`` — which has no channel for *why a run decided
nothing*. circomspect is an external binary, so on a machine without it that
contract can only fold a run of zero findings with ``status="ok"``: the shape
this repo keeps having to un-learn, where an absent tool is indistinguishable
from a clean circuit. ``mythril_analysis`` is the precedent for the other shape
— a binary-backed p3 pass registered as its own tool, free to record
``status="skipped"`` with a reason. Being outside ``scan_all`` does not make it
optional: it stays a registered p3 tool, so the phase ledger still demands it be
run, skipped or waived before p3 can close.

**Findings versus diagnostics.** circomspect emits both through the same SARIF
``results`` array, and they mean opposite things:

* ``CA01``-``CA03`` / ``CS0001``-``CS0018`` are analysis results — the circuit
  was read and something was found in it.
* ``P1000``-``P1004`` (parse, missing include, no ``main``) and the ``T…``
  type-check codes are *failures to analyse*. ``P1000`` in particular is what an
  unresolved ``include "circomlib/…"`` produces, at SARIF level ``error``.

Folding the second group in as findings would file "Failed to open file" as a
high-severity circuit vulnerability, and — worse — would hide that the included
templates were never analysed at all. They become the run's
``coverageLimitation`` instead, so a partly-analysed corpus can never read as a
clean one.

**Severity reads the secondary labels.** Three passes attach them, and all three
say the same thing: here is where the flagged signal IS constrained. That is the
half of the signal deciding whether the finding is a bug — `c <-- a / b;`
followed by `c * b === a;` is the documented way to divide in Circom and lands
on the same rule id as an output nothing constrains. See
:data:`_MITIGATED_SEVERITY`.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from urllib.parse import unquote, urlparse

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.runner import (
    log,
    result_skip_reason,
    run,
    save_raw,
    tool_skip_reason,
)

PHASE = "3.1.74"

BINARY = "circomspect"
INSTALL_HINT = "cargo install circomspect"

#: Default seconds for the whole corpus. circomspect is a linter, not a solver:
#: it costs well under a second per template, so one budget covers the run.
DEFAULT_TIMEOUT = 600

#: circomspect exits 1 when it finds issues and 0 when it does not, so a
#: non-zero code is its ORDINARY success path, not a failure. Reading rc != 0 as
#: an error — the reflex every other analyzer wrapper here encodes, because for
#: them it is right — would file `status="error"` on precisely the runs that
#: worked. Only a code above this is a real fault. (#3704)
_ISSUES_FOUND_RC = 1

#: Rule id → canonical severity. Keyed on the rule, NOT on the SARIF level,
#: because circomspect reports almost everything at level ``warning``: an
#: unconstrained signal (a proof-forgery bug) and an unused variable arrive with
#: the same level, and mapping by level would flatten the one distinction an
#: auditor is reading this table for. Ids come from circomspect's own
#: ``ReportCode`` enum, so a rule it adds later is unmapped rather than
#: mis-mapped — see :func:`_severity_for`.
_SEVERITY_BY_RULE: dict[str, str] = {
    # ── soundness: an invalid witness can satisfy the constraint system ──
    "CA01": "High",    # UnconstrainedSignal — signal in no constraint at all
    "CS0017": "High",  # UnderConstrainedSignal
    "CS0014": "High",  # UnconstrainedLessThan — LessThan without a range check
    "CS0015": "High",  # UnconstrainedDivision — no non-zero constraint on the divisor
    "CS0010": "High",  # NonStrictBinaryConversion — Num2Bits aliasing the field
    # ── structural: the constraint system is not what the author described ──
    "CA02": "Medium",  # OneConstraintIntermediate
    "CA03": "Medium",  # NoOutputInInstance
    # SignalAssignmentStatement: `<--` assigned this signal and — absent a
    # secondary label — nothing constrains it. See _MITIGATED_SEVERITY.
    "CS0005": "High",
    "CS0003": "Medium",  # FieldElementComparison
    "CS0004": "Medium",  # FieldElementArithmetic
    "CS0016": "Medium",  # Bn254SpecificCircuit
    # ── correctness smells ──
    "CS0009": "Low",  # ConstantBranchCondition
    "CS0013": "Low",  # UnnecessarySignalAssignment
    "CS0001": "Low",  # ShadowingVariable
    "CS0002": "Low",  # ParameterNameCollision
    # ── hygiene ──
    "CS0006": "Informational",  # UnusedVariableValue
    "CS0007": "Informational",  # UnusedParameterValue
    "CS0008": "Informational",  # VariableWithoutSideEffect
    "CS0018": "Informational",  # UnusedOutputSignal
    "CS0011": "Informational",  # CyclomaticComplexity
    "CS0012": "Informational",  # TooManyArguments
}

#: Rule-id prefixes that are analysis RESULTS. Everything else circomspect can
#: put in the same array (``P…`` parse/include failures, ``T…`` type errors) is a
#: failure to analyse, not a property of the circuit.
_FINDING_PREFIXES = ("CA", "CS")

#: Severity for an analysis rule this table does not know yet. Medium mirrors
#: `_normalize_severity`'s own fallback: a new circomspect rule should be read,
#: not silently filed as noise or as a critical.
_UNMAPPED_SEVERITY = "Medium"


def _log(msg: str) -> None:
    log(PHASE, msg)


#: Severity when the finding carries a secondary label, for the three rules
#: whose labels state that the flagged signal IS constrained somewhere.
#:
#: Exactly three of circomspect's passes attach secondary labels, and all three
#: use them the same way — to name the place the concern is already handled:
#: `CS0005` "The signal `c` is constrained here", `CS0017` "The intermediate
#: signal is constrained here", `CS0014` "`v` is constrained to `N` bits here".
#: They reach SARIF as ``relatedLocations``.
#:
#: A flat rule → severity map throws that away, and it throws away the half of
#: the signal that decides whether the finding is a bug. `c <-- a / b;` followed
#: by `c * b === a;` is the *documented* way to divide in Circom: circomspect
#: reports it, attaches the constraint as a secondary label, and a flat map
#: files the canonical correct idiom at the same severity as an output nothing
#: constrains. Rating by rule alone is wrong in both directions here — it cries
#: wolf on every well-written division and under-rates a forgeable signal.
#: (#3704)
_MITIGATED_SEVERITY: dict[str, str] = {
    # The `<-- … ===` idiom, with circomspect pointing at the constraint.
    "CS0005": "Low",
    # Partially constrained: still the under-constrained family, so not Low.
    "CS0017": "Medium",
    # A bit-width bound exists; whether it is small enough relative to p/2 is
    # what circomspect cannot decide, so this stays worth a look.
    "CS0014": "Medium",
}


def _severity_for(rule_id: str, *, mitigated: bool = False) -> str:
    """Canonical severity for *rule_id*.

    *mitigated* is True when the finding carried a secondary label saying the
    signal is constrained somewhere — see :data:`_MITIGATED_SEVERITY`. A rule
    with no mitigated entry is unaffected by it, which is every rule but three.
    """
    if mitigated and rule_id in _MITIGATED_SEVERITY:
        return _MITIGATED_SEVERITY[rule_id]
    return _SEVERITY_BY_RULE.get(rule_id, _UNMAPPED_SEVERITY)


def _is_finding(rule_id: str) -> bool:
    """Whether *rule_id* is an analysis result rather than a failure to analyse."""
    return rule_id.startswith(_FINDING_PREFIXES)


def _rel_path(uri: str, repo: Path) -> str:
    """The repo-relative path a SARIF ``artifactLocation.uri`` points at.

    circomspect writes an absolute ``file://`` URI. An artefact consumer needs
    the same repo-relative form every other analyzer records, and `validate`
    rejects a finding with an empty ``file``, so an unparseable URI falls back
    to the raw string rather than to nothing.
    """
    if not uri:
        return ""
    path = unquote(urlparse(uri).path) if uri.startswith("file:") else uri
    try:
        return str(Path(path).resolve().relative_to(repo.resolve()))
    except (ValueError, OSError):
        return path or uri


def parse_sarif(text: str, repo: Path) -> tuple[list[StaticAnalysisFinding], list[str]]:
    """Split circomspect's SARIF into ``(findings, diagnostics)``.

    *diagnostics* are the human-readable ``P…``/``T…`` messages describing what
    circomspect could NOT analyse; the caller turns them into the run's
    ``coverageLimitation``. Pure, so the mapping is testable without the binary.
    """
    findings: list[StaticAnalysisFinding] = []
    diagnostics: list[str] = []
    try:
        doc = json.loads(text or "")
    except (ValueError, TypeError):
        return findings, diagnostics
    if not isinstance(doc, dict):
        return findings, diagnostics

    for sarif_run in doc.get("runs") or []:
        if not isinstance(sarif_run, dict):
            continue
        for res in sarif_run.get("results") or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "")
            message = str((res.get("message") or {}).get("text") or "").strip()
            if not _is_finding(rule_id):
                diagnostics.append(f"{rule_id}: {message}" if rule_id else message)
                continue
            locations = res.get("locations") or []
            physical: dict = {}
            if locations and isinstance(locations[0], dict):
                physical = locations[0].get("physicalLocation") or {}
            uri = str((physical.get("artifactLocation") or {}).get("uri") or "")
            line = (physical.get("region") or {}).get("startLine") or 0
            # The location message carries the specific half ("The signal `a`
            # does not occur in a constraint"); the result message carries the
            # general half. Both, because either alone loses the anchor.
            detail = ""
            if locations and isinstance(locations[0], dict):
                detail = str((locations[0].get("message") or {}).get("text") or "").strip()
            # A secondary label names where the signal IS constrained, which is
            # what separates the correct `<-- … ===` idiom from a forgeable
            # signal. It travels into the description too: a reader seeing a
            # downgraded severity has to be able to see the reason for it.
            related = [
                str((rl.get("message") or {}).get("text") or "").strip()
                for rl in (res.get("relatedLocations") or [])
                if isinstance(rl, dict)
            ]
            related = [r for r in related if r]
            mitigated = bool(related)
            description = " ".join(p for p in (message, detail) if p)
            if mitigated:
                description += " circomspect also reports: " + " ".join(related)
            findings.append(StaticAnalysisFinding(
                detector=rule_id,
                severity=_severity_for(rule_id, mitigated=mitigated),
                rawSeverity=str(res.get("level") or ""),
                file=_rel_path(uri, repo),
                line=int(line) if isinstance(line, int) else 0,
                description=f"[circomspect] {description}",
                confidence="medium",
            ))
    return findings, diagnostics


def _skipped_run(reason: str, command: str) -> StaticAnalysisRun:
    """A run that never analysed anything, saying why. Empty is not clean."""
    _log(f"skipped: {reason}")
    return StaticAnalysisRun(
        tool=BINARY, command=command, pathFilters=[], findings=[],
        returnCode=None, status="skipped", skippedReason=reason,
    )


def run_circomspect(
    repo: Path,
    circuits: list[Path],
    *,
    output_dir: Path | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> StaticAnalysisRun:
    """Run circomspect over *circuits* (repo-relative) and parse its SARIF.

    The SARIF file is written to a scratch directory OUTSIDE the audited tree.
    The tree is read-only input — a run checks that no producer modified what it
    was measuring — and ``output_dir`` is optional, so it cannot be the place
    the tool is pointed at either. (#3708)
    """
    rel = [str(c) for c in circuits]
    command = f"circomspect --sarif-file <scratch> {' '.join(rel)}"
    with tempfile.TemporaryDirectory(prefix="audit-core-circomspect-") as td:
        sarif = Path(td) / "circomspect.sarif"
        cmd = [BINARY, *rel, "--sarif-file", str(sarif)]
        _log(f"{BINARY}: analysing {len(rel)} circuit source(s)")
        proc = run(cmd, repo, timeout=timeout)
        raw = (proc.stdout or "") + (proc.stderr or "")
        save_raw(output_dir, "circomspect", raw)

        # A timeout, an unrunnable binary or a signal death is not a verdict.
        unfinished = result_skip_reason(proc)
        if unfinished:
            row = _skipped_run(f"{BINARY} {unfinished}", command)
            row.returnCode = proc.returncode
            return row

        if proc.returncode > _ISSUES_FOUND_RC:
            _log(f"{BINARY}: exit {proc.returncode}, recording an error")
            return StaticAnalysisRun(
                tool=BINARY, command=command, pathFilters=rel, findings=[],
                returnCode=proc.returncode, status="error",
                error=(raw.strip().splitlines() or [""])[-1][:300],
            )

        sarif_text = sarif.read_text(errors="replace") if sarif.is_file() else ""

    if not sarif_text:
        # circomspect writes the file even for a clean run, so its absence means
        # the run produced nothing to read — unknown, not clean.
        row = _skipped_run(f"{BINARY} wrote no SARIF output", command)
        row.returnCode = proc.returncode
        return row

    findings, diagnostics = parse_sarif(sarif_text, repo)
    row = StaticAnalysisRun(
        tool=BINARY, command=command, pathFilters=rel, findings=findings,
        returnCode=proc.returncode, status="ok",
        analysedTargets=len(rel), totalTargets=len(rel),
    )
    if diagnostics:
        shown = "; ".join(diagnostics[:5])
        more = "" if len(diagnostics) <= 5 else f" (+{len(diagnostics) - 5} more)"
        row.coverageLimitation = (
            f"circomspect could not fully analyse the corpus: {shown}{more}. "
            f"Templates behind a failed include or parse are NOT covered by the "
            f"findings above"
        )
        _log(f"{BINARY}: {len(diagnostics)} diagnostic(s) limit coverage")
    _log(f"{BINARY}: {len(findings)} finding(s)")
    return row


def run_circomspect_analysis(
    repo: Path,
    scope: dict | None = None,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    timeout: int = DEFAULT_TIMEOUT,
) -> StaticAnalysis:
    """Phase 3.1.74 — circomspect over the target's ZK circuits.

    Degrades to a recorded ``skipped`` run when the binary is absent, when
    ``--skip-tools`` is set, or when the target ships no circuit — never to a
    silent zero.
    """
    _log("starting circomspect analysis")
    command = "circomspect --sarif-file <scratch> <circuits>"

    reason = tool_skip_reason(BINARY, skip_tools=skip_tools, install_hint=INSTALL_HINT)
    if reason:
        return StaticAnalysis(runs=[_skipped_run(reason, command)])

    from audit_core.phases.p1_fingerprinting.fork_delta import iter_circuit_paths

    circuits = iter_circuit_paths(Path(repo))
    if not circuits:
        return StaticAnalysis(runs=[_skipped_run(
            "no ZK circuit source (*.circom) to analyse", command)])

    return StaticAnalysis(runs=[run_circomspect(
        Path(repo), circuits, output_dir=output_dir, timeout=timeout)])
