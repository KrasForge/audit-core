"""
Phase 3.1.1 — Standard Static Analyzers

Runs Layer 1–4 static analysis tools, parses their output into
structured findings, and writes ``static-analysis.json``.

→ writes ``static-analysis.json``
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, cast

from audit_core.models import (
    CrossContractGap,
    DegradedTool,
    LockVulnerability,
    ReentrancyLockScope,
    SharedStateConflict,
    SorobanAuthFinding,
    SorobanAuthScope,
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.phases.p3_automated_triage._solparse import strip_noncode
from audit_core.runner import (
    SOLCX_BINARY_PATH_VAR,
    describe_process_failure,
    ensure_solcx_version,
    installed_solc_versions,
    log,
    result_skip_reason,
    run,
    run_slither_json,
    save_raw,
    semgrep_env,
    slither_compile_flags,
    slither_detector_exclusions,
    slither_plugin_detectors,
    which,
)

PHASE = "3.1.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _as_dict(value: object) -> dict:
    """Coerce a value to a dict, treating ``null``/non-dict as empty.

    Tools sometimes emit an explicit ``null`` for a nested object (e.g. slither
    writes ``"results": null`` when the target will not compile). ``dict.get``
    only substitutes its default when the *key is absent*, so a present-but-null
    field would otherwise reach ``None.get(...)`` and raise. This keeps the
    parsers on their graceful-degradation path instead.
    """
    return value if isinstance(value, dict) else {}


def _as_str(value: object) -> str:
    """Coerce a value to a str, treating ``null`` as empty (not the text
    ``"None"``). Used before slicing tool-supplied text that may be null."""
    return value if isinstance(value, str) else ""


# ── canonical severity normalization (#1030) ───────────────────────────────
#
# Each tool speaks its own dialect (semgrep ERROR/WARNING/INFO, slither
# High/…, solhint error/warning, wake Warning/Error/Info, pyrometer High/Med/
# Low, …). Storing those raw strings in ``severity`` meant downstream triage
# could not compare or sort a finding from one tool against another. Every
# runner now routes its native label through the single ``_normalize_severity``
# function below, which maps it onto one canonical Title-case ladder —
# ``Critical`` > ``High`` > ``Medium`` > ``Low`` > ``Informational`` — while the
# original label is preserved on ``rawSeverity``.
#
# Title-case is deliberate: it is the form the p3 correlation code
# (``bytecode_evm_analysis._SEV_ORDER``) and the p8 report prep already speak,
# and the p3 ``triage_workflow`` lowercases before ranking, so one canonical
# form satisfies every consumer.

_CANONICAL_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")

# Tool-specific label → canonical. Linter-style tools (semgrep/wake) use a
# three-tier error/warning/info ladder; solhint is a pure style linter and is
# down-weighted a tier. Keys are lowercased before lookup.
_SEVERITY_BY_TOOL: dict[str, dict[str, str]] = {
    "semgrep": {"error": "High", "warning": "Medium", "info": "Low"},
    "wake": {"error": "High", "warning": "Medium", "info": "Low"},
    "solhint": {"error": "Medium", "warning": "Low", "info": "Informational"},
    "slither": {
        "high": "High", "medium": "Medium", "low": "Low",
        "informational": "Informational", "optimization": "Informational",
    },
    "aderyn": {
        "high": "High", "medium": "Medium", "low": "Low",
        "informational": "Informational",
    },
    "mythril": {
        "high": "High", "medium": "Medium", "low": "Low",
        "informational": "Informational",
    },
    "pyrometer": {"high": "High", "medium": "Medium", "low": "Low"},
    "olympix": {
        "critical": "Critical", "high": "High", "medium": "Medium",
        "low": "Low", "informational": "Informational",
    },
    "4naly3er": {
        "medium": "Medium", "low": "Low", "informational": "Informational",
    },
    "c4udit": {"low": "Low", "informational": "Informational"},
    # clippy speaks the rustc diagnostic ladder (error/warning); a lint
    # *warning* is a Low finding, an *error* (denied lint / compile failure) is
    # High. The canonical words are kept too for any pre-mapped callers.
    "cargo-clippy": {
        "error": "High", "warning": "Low",
        "high": "High", "medium": "Medium", "low": "Low",
    },
    "cargo-audit": {
        "critical": "Critical", "high": "High", "medium": "Medium",
        "low": "Low", "informational": "Informational", "none": "Informational",
        # RUSTSEC advisory-warning kinds (unmaintained / unsound / yanked /
        # notice) are not CVSS severities — surface them low-priority.
        "unmaintained": "Low", "unsound": "Low", "yanked": "Low",
        "notice": "Informational",
    },
}

# Fallback for any label not covered by a tool map (or an unknown tool). Covers
# the common spellings/synonyms seen across the ecosystem.
_SEVERITY_FALLBACK: dict[str, str] = {
    "critical": "Critical", "crit": "Critical",
    "high": "High",
    "medium": "Medium", "med": "Medium",
    "low": "Low",
    "informational": "Informational", "info": "Informational",
    "note": "Informational", "nc": "Informational",
    "optimization": "Informational", "gas": "Informational", "none": "Informational",
    "error": "High", "warning": "Medium", "warn": "Medium",
}


def _normalize_severity(tool: str, raw: str) -> str:
    """Map a tool's native severity label onto the canonical ladder.

    Returns one of :data:`_CANONICAL_SEVERITIES`, ``""`` when *raw* is empty
    (the tool emitted no severity), or ``"Medium"`` as a conservative default
    for an unrecognised non-empty label.
    """
    key = (raw or "").strip().lower()
    if not key:
        return ""
    tool_map = _SEVERITY_BY_TOOL.get(tool)
    if tool_map and key in tool_map:
        return tool_map[key]
    return _SEVERITY_FALLBACK.get(key, "Medium")


# ── path-filter helpers ────────────────────────────────────────────────────

#: Seconds of headroom between mythril's own budget and the subprocess kill.
#:
#: `--execution-timeout` was hardcoded to 300 at every call site while
#: `timeout_per_target` (default 600) drove only the kill timer. So
#: `--timeout-per-target 240` produced `timeout -k 10 240 myth analyze …
#: --execution-timeout 300`: the wrapper killed the process 60 seconds before
#: mythril intended to stop exploring and serialise. A target that used its full
#: budget was killed with NO OUTPUT AT ALL rather than receiving mythril's own
#: graceful partial report, and the resulting `returnCode: 124` was recorded for
#: the whole run even though most targets had succeeded.
#:
#: The parameter reads as "how long mythril gets on each target" and did the
#: opposite below ~330: lowering it did not shorten the analysis, it discarded
#: it. One knob, one meaning. (#3584)
MYTHRIL_KILL_HEADROOM = 30

#: Never below this, or mythril has no time to reach a single branch.
MYTHRIL_MIN_EXECUTION_TIMEOUT = 30


def mythril_execution_timeout(timeout_per_target: int) -> int:
    """Mythril's own budget, always inside the kill timer. Pure. (#3584)"""
    try:
        budget = int(timeout_per_target)
    except (TypeError, ValueError):
        budget = 600
    return max(MYTHRIL_MIN_EXECUTION_TIMEOUT, budget - MYTHRIL_KILL_HEADROOM)


def _build_filter_paths(scope: dict) -> list[str]:
    """Build ``--filter-paths`` list from scope.json ``outOfScope``.

    The pipeline's own generated trees are always appended, whether or not the
    engagement listed them. audit-core writes ``.sol`` into ``audit-output/``
    itself — p1's flattened copies, p5's handler and invariant scaffolds — so a
    whole-tree scanner re-analyses the pipeline's output as if it were target
    source, double-counting findings and anchoring them to paths that do not
    exist in the repo. Relying on ``scope.outOfScope`` to carry the exclusion
    made that dependent on how the engagement was scoped: a scope.json listing
    only ``node_modules/`` and ``out/`` left the generated tree in. (#3306)
    """
    from audit_core.sol_scope import analyzer_exclude_dirs

    out = [p for p in scope.get("outOfScope", []) or [] if p]
    # Derived from `sol_scope`, not from a list maintained here. The two used to
    # be independent, and this one lacked `node_modules` -- so slither filtered
    # the mocks correctly and still reported 185 findings from
    # `node_modules/@balancer-labs/**`, an out-of-scope upstream dependency.
    # wake and slitherin inherit slither's compilation unit, so they inherited
    # the same hole (58 and 29 more). (#3479)
    # `scope` is passed through so a segment an explicit `inScope` path
    # traverses stops being an exclusion. Without it, a project whose audited
    # contracts live under `test/` handed slither `--filter-paths test/` and
    # slither analysed 0 contracts. (#3514)
    return out + [
        f"{d}/" for d in analyzer_exclude_dirs(scope) if f"{d}/" not in out
    ]


def anchored_filters(filters: list[str], repo: Path) -> list[str]:
    """Path filters anchored inside *repo*. Pure-ish (resolves the path). (#3576)

    slither's `valid_result` matches each `--filter-paths` entry as an
    UNANCHORED regex against the resolved ABSOLUTE path of every result. The
    filter list holds bare directory names, `test/` among them — so a repository
    checked out under a directory whose own name contains `test` matched every
    finding in the tree and slither reported `0 result(s) found`, `returnCode:
    0`, `status: ok`, no `coverageLimitation`.

    That is not hypothetical: `042_mochi-contest/` contains the substring
    `test/`, and all 43 in-scope files were dropped. Same repo, same audit-core,
    moved one directory up: 380 findings instead of 0. slither was the sole
    detector for three real bugs on that target.

    Prefixing each entry with the escaped repo root makes `test/` mean "the
    repo's `test/` directory" rather than "any path containing those four
    characters followed by a slash", which is what the filter always meant.
    An entry that is already absolute is left alone. This is the fourth site of
    the `test/` path-segment family (#3498 / #3499 / #3514) and the first where
    the match happens OUTSIDE the repository.
    """
    root = re.escape(str(Path(repo).resolve()).rstrip("/"))
    out: list[str] = []
    for f in filters:
        if not f:
            continue
        out.append(f if f.startswith("/") else f"{root}/(?:.*/)?{f}")
    return out


def _filter_paths_arg(filters: list[str], repo: Path | None = None) -> list[str]:
    """Return slither ``--filter-paths`` args or empty list."""
    if not filters:
        return []
    if repo is not None:
        filters = anchored_filters(filters, repo)
        if not filters:
            return []
    return ["--filter-paths", "|".join(filters)]


def _degraded_tools(runs: list[StaticAnalysisRun]) -> list[DegradedTool]:
    """Every run that decided nothing, named, with its one-line reason.

    ``degraded: true`` named nobody: `static-analysis.json`'s top-level keys
    were runs / customRuleSets / reentrancyLockScope / sorobanAuthScope / notes
    / degraded, and `notes` carries risk-cluster prose. So an operator reading
    the phase summary saw "87 runs" with healthy-looking counts and no prominent
    signal that 4 of the 10 heavyweight analyzers had contributed nothing. The
    only way to find out was to walk 87 run records by hand. (#3414)
    """
    return [
        DegradedTool(
            tool=r.tool,
            status=r.status,
            returnCode=r.returnCode,
            findings=len(r.findings),
            reason=(r.skippedReason or r.error or "").strip(),
        )
        for r in runs
        if r.status != "ok"
    ]


#: ``(row tool name, the binary that must be on PATH)`` for every analyzer this
#: pass is expected to run over a Solidity target. The dispatch below is a chain
#: of ``if which(<binary>): runs.append(run_<tool>(...))``, so an absent binary
#: produced no row at all — and an absent row is indistinguishable from both a
#: clean result and a row carried forward from an earlier pass. Naming the
#: roster is what lets the pass say "ran N of M" and record the other M-N as
#: `skipped` with the binary named. (#3742)
#:
#: mythril is deliberately absent: it is its own registered pass (#3334).
_EXPECTED_SOLIDITY_ANALYZERS: tuple[tuple[str, str], ...] = (
    ("slither", "slither"),
    ("aderyn", "aderyn"),
    ("wake", "wake"),
    ("solhint", "solhint"),
    ("4naly3er", "4naly3er"),
    ("c4udit", "c4udit"),
    ("pyrometer", "pyrometer"),
    ("slitherin", "slither"),      # runs as a slither plugin
    ("olympix", "olympix"),
    ("semgrep", "semgrep"),
)

#: The same roster for the Soroban / Rust branch. ``cargo audit`` needs ``cargo``
#: itself, not the standalone plugin binary — see the guard at its call site.
_EXPECTED_SOROBAN_ANALYZERS: tuple[tuple[str, str], ...] = (
    ("cargo-clippy", "cargo"),
    ("cargo-audit", "cargo"),
    ("semgrep-rust", "semgrep"),
)


def _missing_analyzer_runs(
    roster: tuple[tuple[str, str], ...], produced: list[StaticAnalysisRun],
) -> list[StaticAnalysisRun]:
    """A ``skipped`` row, naming the binary, for every roster tool with no row.

    An analyzer that is not on PATH used to leave nothing behind but a ``_log``
    line. Absence of a row and a stale row look the same from the consumer's
    side, and neither is distinguishable from a clean result: the pass that
    reported this ran 2 of 10 analyzers under a ``systemd-run --user`` PATH and
    its artefact showed ten healthy rows, eight of them survivors. (#3742)
    """
    have = {r.tool for r in produced}
    missing: list[StaticAnalysisRun] = []
    for tool, binary in roster:
        if tool in have or which(binary):
            continue
        missing.append(StaticAnalysisRun(
            tool=tool,
            status="skipped",
            skippedReason=(
                f"{binary!r} was not found on PATH, so {tool} did not run. This "
                f"is UNKNOWN, not clean. If an earlier pass did run it, its row "
                f"survives here marked carriedForward and is not a result of "
                f"this pass."
            ),
        ))
    return missing


def _coverage_verdict(
    runs: list[StaticAnalysisRun], notes: str,
    roster: tuple[tuple[str, str], ...] = (),
) -> tuple[str, bool]:
    """Fold errored runs into the artefact's ``notes`` and ``degraded`` flag.

    An analyzer that errored examined nothing, yet its zero findings land in
    ``static-analysis.json`` indistinguishable from a clean scan. Keying
    ``degraded`` solely off "did ANY tool succeed" meant four dead analyzers
    among 96 runs still reported ``degraded: false``, and the only way to
    notice was to walk ``runs[].status`` by hand. A partial run is degraded
    coverage, not clean coverage. (#1279, #1027, #2713, #3306)

    *roster* extends that from "which runs failed" to "which runs never
    happened". An analyzer whose binary is off PATH errored nothing and left no
    row, so every prior signal read clean: the pass that reported this executed
    2 of its 10 analyzers and wrote ``degraded: false``. Running fewer analyzers
    than expected is degraded coverage on exactly the same grounds as an
    analyzer crashing. (#3742)
    """
    ran = {r.tool for r in runs if r.status == "ok"}
    absent = [tool for tool, _ in roster if tool not in ran]
    if roster and absent:
        notes = (notes + "\n" if notes else "") + (
            f"PARTIAL ANALYZER COVERAGE: this pass produced a result from "
            f"{len(roster) - len(absent)} of {len(roster)} expected analyzers. "
            f"No result from: {', '.join(absent)}. Any row for those tools in "
            f"this artefact is carried forward from an earlier pass and is NOT "
            f"a result of this one."
        )
        _log(
            f"WARNING: {len(roster) - len(absent)} of {len(roster)} expected "
            f"analyzers produced a result; missing: {', '.join(absent)}"
        )
    errored = [r for r in runs if r.status == "error"]
    if errored:
        detail = ", ".join(
            r.tool + (f" (rc={r.returnCode})" if r.returnCode is not None else "")
            for r in errored[:10]
        )
        notes = (notes + "\n" if notes else "") + (
            f"DEGRADED COVERAGE: {len(errored)} of {len(runs)} analyzer run(s) "
            f"errored and examined nothing, so their zero findings are UNKNOWN, "
            f"not clean: {detail}" + (" …" if len(errored) > 10 else "")
        )
        _log(f"WARNING: {len(errored)} analyzer run(s) errored: {detail}")
    degraded = (
        bool(errored)
        or bool(roster and absent)
        or not any(r.status == "ok" for r in runs)
    )
    return notes, degraded


def _generated_exclude_args(scope: dict | None = None) -> list[str]:
    """``--exclude`` args keeping a whole-tree scanner out of generated trees.

    semgrep is pointed at ``.`` and walks everything, so without these it
    reports against ``audit-output/p1_fingerprinting/visualizations/flattened/``
    — the pipeline's own flattened duplicates of the in-scope sources. The
    ``.sol`` selectors (:data:`_GENERATED_DIRS` via :func:`_in_scope_sol_files`)
    already exclude these; the raw-tree scanners did not. (#3306)
    """
    from audit_core.sol_scope import analyzer_exclude_dirs

    # Same derivation as `_build_filter_paths`: one source of truth, so a
    # directory added to the scope rule reaches every analyzer at once. (#3479)
    return [arg for d in analyzer_exclude_dirs(scope) for arg in ("--exclude", d)]


# ── Soroban / Rust path helpers ────────────────────────────────────────────

_RS_SOURCE_DIRS = ("contracts", "crates", "src", "programs")


def _find_rs_source_root(repo: Path) -> Path:
    """Find the first directory containing .rs files."""
    for d in _RS_SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    return repo


def _collect_rs_source_files(root: Path) -> list[Path]:
    """Collect .rs files under *root*, excluding ``target/``."""
    return sorted(
        p for p in root.rglob("*.rs")
        if "target" not in p.parts
    )


def _in_scope_rs_files(repo: Path, scope: dict) -> list[str]:
    """Return list of in-scope .rs file paths relative to repo."""
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])

    rs_files: list[str] = []
    for p in repo.rglob("*.rs"):
        rel = str(p.relative_to(repo))
        # Skip build output and tests by whole path *segment*, as
        # `_in_scope_sol_files` already does: the substring test
        # (`"test/" in rel`) also dropped in-scope sources under directories
        # whose name merely ends in "test" (`contracts/latest/`) or contains
        # "target" (`contracts/subtarget/`). (#2710)
        if {"target", "test", "tests"} & set(p.relative_to(repo).parts):
            continue
        if out_scope and any(o in rel for o in out_scope):
            continue
        if in_scope and not any(s in rel for s in in_scope):
            continue
        rs_files.append(rel)

    return sorted(rs_files)


# ── slither ────────────────────────────────────────────────────────────────

def _parse_slither_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse slither JSON output into findings."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    if isinstance(data, dict):
        detectors = _as_dict(data.get("results")).get("detectors") or []
    elif isinstance(data, list):
        detectors = data
    else:
        return findings

    for det in detectors:
        if not isinstance(det, dict):
            continue
        desc = _as_str(det.get("description")).strip()
        elements = det.get("elements") or []
        src_file = ""
        src_line = 0
        if elements:
            src_map = _as_dict(elements[0].get("source_mapping") if isinstance(elements[0], dict) else None)
            src_file = src_map.get("filename_relative", "")
            lines = src_map.get("lines") or []
            if lines:
                src_line = lines[0]
        raw_sev = det.get("impact", "")
        findings.append(StaticAnalysisFinding(
            detector=det.get("check", ""),
            severity=_normalize_severity("slither", raw_sev),
            rawSeverity=raw_sev,
            file=src_file,
            line=src_line,
            description=desc[:500],
            confidence=det.get("confidence", ""),
            # `elements: []` is slither saying the result has no source
            # mapping, not this parser failing to read one: `solc-version`
            # reports "solc-0.4.18 is an outdated solc version" about the
            # compilation unit and there is no file to name. Distinguished
            # from an element whose mapping we could not read (`elements`
            # non-empty, `filename_relative` missing), which stays an
            # unmarked empty file and stays a `validate` error. (#3707)
            projectLevel=not elements,
        ))

    return findings


def _run_meta(
    result: object,
    *,
    success_returncodes: tuple[int, ...] = (0,),
    parsed_ok: bool = False,
    raw_name: str = "",
) -> dict:
    """returnCode / status / error for a :class:`StaticAnalysisRun`, derived from a
    process result. A non-zero exit means the tool errored (e.g. a project that
    will not compile) — Phase 3.2 must not read that as a clean run. (#1027)

    Some tools (``solhint`` / ``myth`` / ``cargo audit``) have no ``--no-fail``
    switch and return a non-zero code precisely *when they find issues*; keying
    ``status`` off the raw exit alone would file a good run — with real findings
    — as an error and let Phase 3.2 discard it. Callers therefore pass
    ``parsed_ok=True`` when the run produced parseable findings (a non-zero exit
    then reflects issues-found, not a tool failure), and/or ``success_returncodes``
    to whitelist a tool's known "issues found" exit code. A genuine crash still
    exits non-zero *without* usable output, so it stays an error.

    A failed run always carries a non-empty ``error``. Reading it straight off
    ``stderr`` assumed a failing tool always says something there; one that says
    nothing on either stream was filed with ``error: ""``, so a dead analyzer's
    zero findings entered the artefact with nothing at all to explain them.
    :func:`~audit_core.runner.describe_process_failure` always yields a reason —
    pass *raw_name* so it can point at the raw capture. (#3311)"""
    rc = getattr(result, "returncode", None)

    # A child that died by signal, timed out, or could not be executed decided
    # NOTHING, and that verdict does not depend on whether some partial output
    # happened to parse. `parsed_ok` exists for tools that exit non-zero *because
    # they found issues* — a solhint that lints cleanly and exits 1. It must not
    # launder an OOM kill into a clean run, which is exactly what happened when a
    # memory cap killed solhint and semgrep and both were filed as `0 findings`
    # with nothing to explain them. `runner.run` has stamped the signal since
    # #2887; reading it here is what makes the artefact say so. (#3348)
    # ``result`` is typed ``object`` because callers pass process-shaped stand-ins
    # as well as real ``CompletedProcess``. ``result_skip_reason`` is pure
    # ``getattr`` with defaults, so it is safe on both.
    skipped_reason = (
        result_skip_reason(cast("subprocess.CompletedProcess[Any]", result))
        if result is not None else ""
    )

    failed = (
        rc is not None
        and rc not in success_returncodes
        # `parsed_ok` exempts a tool that exits non-zero *because it found
        # issues*. It must not exempt one that never finished: a signal death or
        # a timeout decided nothing whatever partial output happened to parse.
        and not (parsed_ok and not skipped_reason)
    )
    return {
        "returnCode": rc,
        "status": "error" if failed else "ok",
        "error": (
            describe_process_failure(result, raw_name=raw_name) if failed else ""
        ),
        "skippedReason": skipped_reason,
    }


def _no_target_run(tool: str, command: str, what: str) -> StaticAnalysisRun:
    """A run record for a multi-target tool that had nothing to analyse.

    ``_run_meta(None)`` reads ``returncode=None`` as "no failure" and files
    ``status="ok"``, so a runner that never launched the tool once looked
    exactly like a clean scan — and the artefact-level ``degraded`` flag stayed
    False even though no analyzer examined a single line. Empty ≠ clean: record
    the run as ``skipped`` with the reason instead. (#2713)"""
    _log(f"{tool}: no {what}, nothing analysed")
    return StaticAnalysisRun(
        returnCode=None,
        status="skipped",
        error=f"no {what} to analyse",
        tool=tool,
        command=command,
        pathFilters=[],
        findings=[],
    )


def _slitherin_available() -> bool:
    """Whether the slitherin slither-plugin is installed.

    slither on PATH is not enough — slitherin ships its detectors as a Python
    entry-point plugin. Detect it by its CLI entry point or an importable
    ``slitherin`` package, so an absent plugin degrades to a *skipped* run
    rather than a *failed* one. (#3xxx)
    """
    if which("slitherin"):
        return True
    import importlib.util
    return importlib.util.find_spec("slitherin") is not None


def _worst_result(current: object, candidate: object) -> object:
    """Reduce a multi-target loop to the result that should drive run status.

    A failure (non-zero exit) on any target must not be masked by a later
    clean target, so the first errored result wins; otherwise the latest
    result is kept. Call as ``worst = _worst_result(worst, result)`` per
    iteration starting from ``None``. (#1654)"""
    cur_rc = getattr(current, "returncode", None)
    if cur_rc is not None and cur_rc != 0:
        return current
    return candidate


def run_slither(
    repo: Path,
    path_filters: list[str],
    *,
    output_dir: Path | None = None,
    scope: dict | None = None,
) -> StaticAnalysisRun:
    """Run ``slither . --json -`` and parse findings.

    When no ``.sol`` files exist under *repo* but *scope* contains on-chain
    addresses, falls back to ``slither <address> --etherscan-apikey`` so
    that address-only / bug-bounty engagements still get static analysis.
    """
    import os

    # Detect address-only mode: no Solidity sources in repo
    has_sol = any(True for _ in repo.rglob("*.sol"))
    addresses = _scope_addresses(scope or {}) if not has_sol else []

    if addresses:
        api_key = os.environ.get("ETHERSCAN_API_KEY", "")
        all_findings: list[StaticAnalysisFinding] = []
        commands: list[str] = []
        worst = None
        for address in addresses:
            cmd = ["slither", address, "--no-fail"]
            cmd += slither_detector_exclusions()
            if api_key:
                cmd += ["--etherscan-apikey", api_key]
            _log(f"slither (etherscan) {address}")
            result, raw_json = run_slither_json(
                cmd, repo,
                output_dir=output_dir, raw_name=f"slither-{address[:10]}",
            )
            worst = _worst_result(worst, result)
            all_findings.extend(_parse_slither_json(raw_json))
            commands.append(" ".join(cmd[:3] + ["..."]))
        _log(f"slither (etherscan): {len(all_findings)} findings")
        return StaticAnalysisRun(
            **_run_meta(worst, raw_name="slither-address"),
            tool="slither",
            command="; ".join(commands) or "slither <address>",
            pathFilters=path_filters,
            findings=all_findings,
        )

    cmd = ["slither", "."]
    cmd += _filter_paths_arg(path_filters, repo)
    cmd += ["--no-fail"]
    cmd += slither_compile_flags(repo)
    # Keep third-party detectors out of the general run: one of them raising
    # aborts slither's whole detector loop, and the builtin coverage that
    # already ran is reported as zero findings. run_slitherin covers them under
    # a record of their own. (#3311)
    cmd += slither_detector_exclusions()

    _log(f"slither {' '.join(cmd[1:])}")
    result, raw_json = run_slither_json(
        cmd, repo, output_dir=output_dir, raw_name="slither-full",
    )

    findings = _parse_slither_json(raw_json)
    recovery = ""
    raw_name = "slither-full"
    reported: object = result

    # crytic-compile found no build system and no target, so `slither .`
    # compiled nothing at all. Per-file is the compilation unit that works on a
    # config-less tree of flat sources. (#3701)
    per_file_outcome = None
    if not findings and _compiled_nothing(result):
        per_file = _run_slither_per_file(
            repo, path_filters, output_dir=output_dir, scope=scope,
        )
        if per_file is not None:
            per_file_outcome = per_file
            reported = per_file.result
            findings = per_file.findings
            cmd = [per_file.command]
            recovery = per_file.note
            raw_name = per_file.rawName

    _log(f"slither: {len(findings)} findings")

    run_row = StaticAnalysisRun(
        **_run_meta(reported, parsed_ok=bool(findings), raw_name=raw_name),
        tool="slither",
        command=" ".join(cmd),
        pathFilters=path_filters,
        findings=findings,
    )
    # `coverageLimitation` rather than a note of its own: a run recovered by
    # falling back is not the run the command line describes, and that is
    # exactly what this field is read for. Set before the markers below, which
    # all defer to an existing limitation.
    if recovery:
        run_row.coverageLimitation = recovery
    if per_file_outcome is not None:
        run_row.analysedTargets = per_file_outcome.analysed
        run_row.totalTargets = per_file_outcome.total
    _mark_if_plugins_dropped(run_row, reported)
    _mark_if_nothing_compiled(run_row, reported, path_filters)
    _mark_if_all_filtered(run_row, reported, path_filters)
    return run_row


def _compiled_nothing(result: object) -> bool:
    """Whether slither's own log says its compilation unit held no contract."""
    text = (
        (getattr(result, "stdout", "") or "")
        + (getattr(result, "stderr", "") or "")
    ).lower()
    return any(marker in text for marker in _NOTHING_COMPILED)


@dataclass
class _PerFileOutcome:
    """What the per-file fallback recovered, for the row the caller builds."""

    result: object
    findings: list[StaticAnalysisFinding]
    command: str
    note: str
    rawName: str
    analysed: int
    total: int


#: How many sources the per-file fallback will compile. The fallback only fires
#: on a tree with no build system, which is small by construction; the cap stops
#: a pathological one from turning a 60-second run into an hour, and is recorded
#: rather than silent.
_PER_FILE_LIMIT = 60


def _run_slither_per_file(
    repo: Path, path_filters: list[str], *,
    output_dir: Path | None, scope: dict | None,
) -> _PerFileOutcome | None:
    """Analyse each in-scope source as its own compilation unit. (#3701)

    ``slither .`` asks crytic-compile to find a build system. On a tree of flat
    ``.sol`` files with no ``foundry.toml`` / ``hardhat.config`` / ``truffle``
    marker it finds none, produces an EMPTY compilation unit, and slither
    reports ``analyzed (0 contracts)`` — the run is recorded as an error, and
    every detector's coverage is lost. Naming each file explicitly gives
    crytic-compile the one thing it was missing, and on the reported target
    recovered 124 findings from a run that had reported 0.

    Per file rather than per directory because such a tree routinely mixes
    incompatible pragmas (0.6.9, 0.6.11 and ^0.8 in one folder): one solc cannot
    compile them together, and the file's own pragma names the one that can.

    Returns ``None`` when there is nothing to fall back to, so the caller keeps
    the original — and honest — empty result.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import iter_source_paths

    rels = iter_source_paths(repo, scope)
    capped = rels[:_PER_FILE_LIMIT]
    if not capped:
        return None
    all_findings: list[StaticAnalysisFinding] = []
    seen: set[tuple[str, str, int, str]] = set()
    commands: list[str] = []
    worst: object = None
    worst_raw = ""
    analysed = 0
    failed: list[str] = []
    for rel in capped:
        cmd = ["slither", rel.as_posix()]
        cmd += _filter_paths_arg(path_filters, repo)
        cmd += ["--no-fail"]
        cmd += slither_solcs_select_args(repo / rel)
        cmd += slither_detector_exclusions()
        raw_name = f"slither-{rel.name}"
        _log(f"slither (per-file) {rel.as_posix()}")
        result, raw_json = run_slither_json(
            cmd, repo, output_dir=output_dir, raw_name=raw_name,
        )
        previous = worst
        worst = _worst_result(worst, result)
        if worst is not previous:
            worst_raw = raw_name
        commands.append(" ".join(cmd))
        # "It did not say it compiled nothing" is not "it compiled something":
        # market.sol imports OpenZeppelin over https, so solc failed outright
        # and printed no `analyzed (...)` line at all. Counting that as analysed
        # would put a never-looked-at file into the coverage tally, which is the
        # exact failure this fallback exists to fix.
        if _analysed_contracts(result) > 0:
            analysed += 1
        else:
            failed.append(rel.as_posix())
        for f in _parse_slither_json(raw_json):
            # A flat file inlines its dependencies and a non-flat one imports
            # them, so the same finding is reachable from several units. Keyed
            # on the location, which is what makes it the same finding.
            key = (f.detector, f.file, f.line, f.description[:120])
            if key in seen:
                continue
            seen.add(key)
            all_findings.append(f)
    if not analysed:
        return None  # per-file compiled nothing either — keep the honest zero
    note = (
        f"`slither .` produced an empty compilation unit (no build system was "
        f"detected), so each in-scope source was analysed as its own "
        f"compilation unit: {analysed} of {len(capped)} compiled, "
        f"{len(all_findings)} finding(s)"
    )
    if failed:
        note += (
            f". No detector ran over {', '.join(failed[:8])}, which did not "
            f"compile, so those file(s) are UNDECIDED rather than clean"
        )
    if len(rels) > len(capped):
        note += (
            f". Only the first {_PER_FILE_LIMIT} of {len(rels)} sources were "
            f"analysed, so this run is INCOMPLETE"
        )
    return _PerFileOutcome(
        result=worst, findings=all_findings, command="; ".join(commands),
        note=note, rawName=worst_raw or "slither-full",
        analysed=analysed, total=len(rels),
    )


def slither_solcs_select_args(source: Path) -> list[str]:
    """``--solc-solcs-select`` for *source*'s own pragma, or nothing. (#3701)

    A flat file carries several ``pragma solidity`` lines — the inlined
    OpenZeppelin headers say ``^0.6.0`` while the protocol contract at the
    bottom pins ``0.6.11`` — and the compiler has to satisfy **all** of them.
    Taking the first one picks 0.6.12 for a file that only builds under 0.6.11.
    """
    from audit_core.foundry_env import PRAGMA_RE
    from audit_core.phases.p5_dynamic_analysis.smtchecker import pragma_allows

    if not which("solc-select"):
        return []
    try:
        text = source.read_text(errors="replace")
    except OSError:
        return []
    specs = [s.strip() for s in PRAGMA_RE.findall(text)]
    if not specs:
        return []
    for cand in installed_solc_versions():  # newest first
        if all(pragma_allows(spec, cand) for spec in specs):
            return ["--solc-solcs-select", ".".join(str(p) for p in cand)]
    return []


#: `. analyzed (91 contracts with 101 detectors), 0 result(s) found`
_ANALYZED_RE = re.compile(r"analyzed\s*\((\d+)\s+contracts?", re.IGNORECASE)


def _analysed_contracts(result: object) -> int:
    """How many contracts slither says it analysed. Absent line means none.

    A run that died in crytic-compile never prints the line at all, and that is
    a zero, not an unknown: no detector executed. (#3701)
    """
    text = (
        (getattr(result, "stdout", "") or "")
        + (getattr(result, "stderr", "") or "")
    )
    counts = [int(m) for m in _ANALYZED_RE.findall(text)]
    return max(counts) if counts else 0


def _mark_if_all_filtered(
    row: StaticAnalysisRun, result: object, path_filters: list[str],
) -> None:
    """A zero reached through a filter is not the same zero. (#3576)

    `_mark_if_nothing_compiled` covers the case where slither compiled nothing.
    The Mochi failure is the other one: slither compiled 91 contracts, ran 101
    detectors, produced 380 results, and `--filter-paths` dropped every one — so
    the row read `findings: []`, `returnCode: 0`, `status: ok`, no limitation.
    The anchoring above stops that particular cause, but a filter list is a
    filter list: whenever one is in force and the answer is zero, say so.
    """
    if row.findings or not path_filters:
        return
    text = (
        (getattr(result, "stdout", "") or "")
        + (getattr(result, "stderr", "") or "")
    )
    m = _ANALYZED_RE.search(text)
    if not m or int(m.group(1)) <= 0:
        return  # nothing compiled — `_mark_if_nothing_compiled` owns that
    row.analysedTargets = int(m.group(1))
    if row.coverageLimitation:
        return
    row.coverageLimitation = (
        f"slither analysed {m.group(1)} contract(s) and reported 0 result(s) "
        f"with {len(path_filters)} path filter(s) in force. A zero reached "
        f"through a filter is not the same zero as a zero without one: confirm "
        f"the filters do not cover the audited tree"
    )


#: What slither prints when its compilation unit came back empty. Every one of
#: these means "analysed nothing"; none means "found nothing".
_NOTHING_COMPILED = (
    "no contract was analyzed",
    "no contract found",
    "nothing to analyze",
)


def _mark_if_nothing_compiled(
    row: StaticAnalysisRun, result: object, path_filters: list[str],
) -> None:
    """Record an empty compilation unit as ERRORED, not as a clean run. (#3514)

    slither logged ``No contract was analyzed … 0 result(s) found`` and the row
    was stored as ``status: ok, findings: 0, skippedReason: ''``. Nothing
    downstream can tell "this target is clean" from "nothing was analysed", and
    on the reported target the cause was a ``--filter-paths test/`` that excluded
    100% of the audited code. That is the whole "empty != clean" contract, at the
    one tool whose zero is most likely to be believed.

    The filters are named in the message because they are the usual cause and
    they are in hand here.
    """
    if row.findings:
        return
    if not _compiled_nothing(result):
        return
    row.status = "error"
    if not row.error:
        # Names the mechanism, not a guess at the cause. "slither compiled 0
        # contracts" is true of a detector crash too, and reading it there sent
        # an operator to debug scope and remappings on a target that had
        # compiled perfectly. (#3701)
        row.error = "crytic-compile produced an empty compilation unit"
    row.analysedTargets = 0
    limitation = (
        "slither analysed 0 contracts, so its 0 findings are UNDECIDED, not "
        "clean. Nothing was compiled, so no detector executed. "
    )
    # Blame the filters only when there ARE filters. The message used to name
    # `--filter-paths` as "the most common cause" unconditionally, so on a
    # target with no filters and no scope file it described a mechanism that
    # was not in play, which is worse than saying nothing. (#3701)
    if path_filters:
        limitation += (
            f"The most common cause is that --filter-paths excluded the whole "
            f"in-scope tree (filters: {', '.join(path_filters[:8])}). Check "
            f"scope.json inScope against the paths the sources actually live "
            f"under"
        )
    else:
        limitation += (
            "No path filter was in force, so the compilation unit itself came "
            "back empty: crytic-compile detected no build system (no "
            "foundry.toml / hardhat.config / truffle-config) and `slither .` "
            "compiles nothing on such a tree. Name the sources individually, "
            "or add the build config the project builds with"
        )
    row.coverageLimitation = limitation


def _mark_if_plugins_dropped(row: StaticAnalysisRun, result: object) -> None:
    """Carry #3517's plugin-drop recovery into the artefact. (#3701)

    ``run_slither_json`` already survives a plugin detector that raises: it
    retries with the builtin ``--detect`` list and stamps
    :data:`~audit_core.runner.PLUGIN_DROPPED_NOTE` onto the recovered result's
    stderr. But a recovered run exits 0 with findings, so ``_run_meta`` files it
    as an ordinary clean run and the stamp reaches nobody — the plugin
    detectors were UNDECIDED for that target and ``static-analysis.json`` said
    the run was fine. The recovery is only honest if the narrowing is recorded
    where the coverage reconciliation reads it.
    """
    from audit_core.runner import PLUGIN_DROPPED_NOTE

    stamped = (getattr(result, "stderr", "") or "")
    if PLUGIN_DROPPED_NOTE not in stamped:
        return
    if row.coverageLimitation:
        return
    tail = stamped[stamped.index(PLUGIN_DROPPED_NOTE):].splitlines()[0]
    row.coverageLimitation = tail.strip()


# ── aderyn ─────────────────────────────────────────────────────────────────

def _parse_aderyn_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse aderyn JSON output into findings."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings
    if not isinstance(data, dict):
        return findings

    for severity_key in ("high_issues", "low_issues"):
        issues = data.get(severity_key, {})
        if isinstance(issues, dict):
            issues = issues.get("issues") or []
        elif not isinstance(issues, list):
            continue
        sev = "High" if "high" in severity_key else "Low"
        for issue in issues:
            if not isinstance(issue, dict):
                continue
            instances = issue.get("instances") or [{}]
            title = _as_str(issue.get("title"))
            detector = issue.get("detector_name", title)
            for inst in instances:
                inst = _as_dict(inst)
                # aderyn emits contract_path + line_no; `src` is a byte-offset
                # source-map ("1234:20:0"), not "file:line", so splitting it
                # produced garbage file/line locations. (#1011)
                file_path = inst.get("contract_path", "")
                line_raw = inst.get("line_no", 0)
                try:
                    line_no = int(line_raw)
                except (TypeError, ValueError):
                    line_no = 0
                findings.append(StaticAnalysisFinding(
                    detector=detector,
                    severity=_normalize_severity("aderyn", sev),
                    rawSeverity=sev,
                    file=file_path,
                    line=line_no,
                    description=title[:500],
                    confidence="",
                ))

    return findings


#: solc's "wrong pragma" diagnostic, and the source file it points at. aderyn
#: compiles every discovered source under ONE solc version, so a single file
#: pinning an incompatible pragma — a vendored flat dependency, an out-of-scope
#: legacy contract — aborts the run *before any detector executes*: aderyn exits
#: non-zero having written no report, and the tool records 0 findings, which
#: reads as "clean" rather than "never looked". On sushi-trident one
#: out-of-scope `contracts/flat/BentoBoxV1Flat.sol` (pragma 0.6.12, against an
#: 0.8.7 tree) cost all 88 detectors over the 33 in-scope files; excluding it
#: recovered 8 high-severity issue groups. (#3312)
_ADERYN_PRAGMA_ERR_RE = re.compile(
    r"requires different compiler version.*?-->\s*(?P<file>\S+?\.sol):",
    re.DOTALL,
)

#: How many times to re-run aderyn, each pass excluding the sources the last
#: one rejected. solc reports the offenders it reached, not necessarily all of
#: them, so a tree with several distinct legacy pragmas can need more than one
#: pass; the cap stops a pathological repo from looping.
_ADERYN_MAX_PRAGMA_RETRIES = 4


def _aderyn_pragma_offenders(raw: str) -> list[str]:
    """Repo-relative ``.sol`` paths aderyn could not compile under its solc."""
    stripped = _ANSI_RE.sub("", raw)
    offenders: list[str] = []
    for m in _ADERYN_PRAGMA_ERR_RE.finditer(stripped):
        path = m.group("file").strip()
        if path and path not in offenders:
            offenders.append(path)
    return offenders


def _aderyn_src_dir(sol_files: list[str]) -> str:
    """The root-relative directory to hand aderyn as ``--src``, or ``""``.

    aderyn AUTO-DETECTS its source directory and prefers the Foundry `src/`
    when one exists, whatever is in it. A Hardhat project keeps its Solidity in
    `contracts/` and routinely also carries a `src/` of something else —
    generated TypeScript typings, a frontend. aderyn then resolves `Source` to
    that `src/`, finds no Solidity in it, evaluates the `-i` in-scope list
    against an empty scope and exits with `No solidity files found in given
    scope!`, having run 0 of its 88 detectors. Every root of the europeum
    monorepo is that shape: sources in `<root>/contracts/`, a `<root>/src/types`
    of `.ts`, and 9 of 9 roots scanned nothing. (#3733)

    The directory is DERIVED from the in-scope list rather than assumed, so a
    Foundry root still gets `src` and a `contracts/`-layout root gets
    `contracts`: it is the longest common parent of the files aderyn was asked
    to report on. When that parent is the root itself — files at the top level,
    or an in-scope set spanning several top-level directories — the answer is
    `""` and the flag is omitted, because `--src .` would put every vendored
    tree under `node_modules/` into the compilation unit. A target this cannot
    resolve therefore degrades to aderyn's own auto-detection rather than to a
    worse scan.
    """
    parents: list[tuple[str, ...]] = []
    for f in sol_files:
        if not f:
            continue
        p = PurePosixPath(str(f).replace("\\", "/"))
        if p.is_absolute():
            # A path that is not root-relative cannot say where the root's
            # sources live; withhold rather than guess.
            return ""
        parents.append(p.parent.parts)
    if not parents:
        return ""
    common = list(parents[0])
    for other in parents[1:]:
        keep = 0
        while keep < len(common) and keep < len(other) and common[keep] == other[keep]:
            keep += 1
        common = common[:keep]
        if not common:
            return ""
    return "/".join(common)


def run_aderyn(
    repo: Path,
    sol_files: list[str] | None = None,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``aderyn`` over the in-scope sources and parse its findings.

    *sol_files* is the ``sol_scope`` in-scope list, repo-relative and rooted at
    *repo*, passed to aderyn as ``-i``. Without it aderyn compiled the WHOLE
    tree, which it is uniquely unable to survive: it builds one compilation unit
    under one solc, so a single unbuildable out-of-scope file aborts the run
    *before any detector executes* — aderyn writes no report and the tool records
    0 findings, which reads as "clean" rather than "never looked". On tcg-vault
    one vendored mock, ``contracts/test/BEP20TokenImplementation.sol``, carried
    three SPDX headers; solc's ``Error (3716)`` cost all 88 detectors over the 20
    in-scope files, while slither (142 findings), wake (34) and semgrep (47) —
    each of which IS handed the exclusion — ran fine on the same tree. #3479
    named this wrapper as a consumer of the shared `sol_scope` derivation and it
    was the one that never got wired to it. (#3689)

    The in-scope list is passed as an **inclusion**, not as the exclusion the
    other wrappers use, because ``-i``/``-x`` match uninterpreted path
    *fragments*: the fragment ``test/`` also matches ``contracts/latest/`` and
    ``out/`` also matches ``contracts/layout/``, the #3498/#3514/#3576 family.
    An exact file list cannot over-exclude, and it is the same set every
    file-list wrapper here (wake, solhint, 4naly3er, c4udit) already receives.
    Imports are still resolved by solc from disk, so an in-scope file that
    imports an unlisted one still compiles; only what aderyn *reports on* is
    restricted. When the list is empty the flag is omitted and the whole tree is
    scanned, so a target this selector cannot resolve degrades to the old
    behaviour rather than to zero files.

    Any source whose pragma the selected solc still rejects is excluded and the
    run retried — see :data:`_ADERYN_PRAGMA_ERR_RE`. Only files aderyn *itself*
    reported are excluded there, for the same fragment reason.

    ``--output`` is pointed at a scratch path OUTSIDE the audited tree, and the
    durable copy is `save_raw`'s ``raw/aderyn-report.txt`` like every other
    tool's output here. This wrapper used to write ``aderyn-report.json`` into
    *repo* and never remove it, so a producer left a file in the evidence: the
    audited tree is read-only input, and `git status --porcelain` over it is
    how a run checks that no tool modified what it was measuring. One producer
    dirtying the tree costs that check for every tool, and the auditor deleted
    the file by hand after each run. aderyn takes an absolute path here and
    writes nothing else (no `report.md`, no `.aderyn/`), so the tree stays
    clean. Scratch rather than *output_dir* because ``output_dir`` is optional
    and the tree must stay clean when it is absent too. (#3708)
    """
    includes = [str(f) for f in (sol_files or []) if f]
    src_dir = _aderyn_src_dir(includes)
    excludes: list[str] = []
    cmd = ["aderyn", "."]
    raw_json = ""

    with tempfile.TemporaryDirectory(prefix="audit-core-aderyn-") as td:
        out_file = Path(td) / "aderyn-report.json"

        for _ in range(_ADERYN_MAX_PRAGMA_RETRIES + 1):
            cmd = ["aderyn", "."]
            if src_dir:
                # Where this root's in-scope sources actually live. aderyn's own
                # auto-detection picks `src/` whenever one exists and scans
                # nothing when that `src/` holds no Solidity; see
                # `_aderyn_src_dir`. `-i` fragments stay ROOT-relative and still
                # match with `--src` set. (#3733)
                cmd += ["--src", src_dir]
            if includes:
                # `-i` takes comma-delimited path fragments; a repo-relative
                # file path is itself a valid fragment, so the in-scope set is
                # named exactly rather than approximated by directory name.
                cmd += ["-i", ",".join(includes)]
            if excludes:
                # `-x` takes comma-delimited path fragments; a repo-relative
                # file path is itself a valid fragment, so an offender is
                # dropped exactly rather than by excluding its whole directory.
                cmd += ["-x", ",".join(excludes)]
            cmd += ["--output", str(out_file)]

            # A report left by an earlier attempt would otherwise be parsed as
            # if this attempt had produced it.
            out_file.unlink(missing_ok=True)

            _log(" ".join(cmd))
            result = run(cmd, cwd=repo)
            combined = (result.stdout or "") + "\n" + (result.stderr or "")

            if result.returncode == 0:
                break
            new = [f for f in _aderyn_pragma_offenders(combined) if f not in excludes]
            if not new:
                break
            excludes += new
            _log(f"aderyn: {', '.join(new)} rejected the tree's solc version; "
                 f"excluding and retrying")

        save_raw(output_dir, "aderyn", combined)

        if out_file.is_file():
            # `errors="replace"`, like every other file read in this module: a
            # bare `read_text()` let a single non-UTF-8 byte in aderyn's report
            # raise `UnicodeDecodeError` out of the wrapper and abort the whole
            # Phase 3.1 orchestrator instead of degrading to zero findings.
            # (#2711)
            raw_json = out_file.read_text(encoding="utf-8", errors="replace")
            save_raw(output_dir, "aderyn-report", raw_json)

    findings = _parse_aderyn_json(raw_json)
    _log(f"aderyn: {len(findings)} findings")

    return StaticAnalysisRun(
        **_run_meta(result, parsed_ok=bool(findings)),
        tool="aderyn",
        command=" ".join(cmd),
        # What the run covered is part of the coverage claim: a run restricted
        # to the in-scope list, or one that skipped sources it could not
        # compile, is not a run over the whole tree. Excludes stay bare paths
        # (the #3312 shape); the inclusion is labelled so the two are not read
        # as one list.
        pathFilters=list(excludes) + [f"only: {f}" for f in includes],
        findings=findings,
    )


# ── wake ───────────────────────────────────────────────────────────────────

# Strip SGR colour codes wake emits when writing to a TTY-like stream.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

_WAKE_LINE_RE = re.compile(
    r"^(?P<severity>Warning|Info|Error):\s*(?P<detector>\S+)\s+"
    r"(?P<file>[^\s:]+):(?P<line>\d+)",
)


def _parse_wake_text(raw: str) -> list[StaticAnalysisFinding]:
    """Parse wake detect text output.

    Real ``wake detect`` output is rich-formatted: colour (ANSI SGR) codes and
    leading indentation may prefix the ``Warning:``/``Info:``/``Error:`` header,
    so strip ANSI and left-trim each line before anchoring the match.
    """
    findings: list[StaticAnalysisFinding] = []
    for line in _ANSI_RE.sub("", raw).splitlines():
        m = _WAKE_LINE_RE.match(line.lstrip())
        if m:
            raw_sev = m.group("severity")
            findings.append(StaticAnalysisFinding(
                detector=m.group("detector"),
                severity=_normalize_severity("wake", raw_sev),
                rawSeverity=raw_sev,
                file=m.group("file"),
                line=int(m.group("line")),
                description=line.strip()[:500],
                confidence="",
            ))
    return findings


#: Directories wake must not try to compile as target sources — the audit
#: harness (``test/audit-core``, ``shim``), vendored deps, and build output. A
#: Foundry test tree importing ``forge-std`` with no remapping is the classic
#: reason wake aborts having "analysed nothing".
#: SARIF ``level`` → wake's native three-tier dialect, which
#: ``_normalize_severity("wake", …)`` maps onto the canonical ladder
#: (error→High, warning→Medium, note/other→Low). wake's ``note`` tier is the
#: code-quality detectors (unused-import/-function), correctly the low end.
_WAKE_SARIF_LEVEL = {"error": "error", "warning": "warning", "note": "info"}


def _parse_wake_sarif(raw: str, staged_root: Path) -> list[StaticAnalysisFinding]:
    """Parse wake's ``--export sarif`` output.

    wake 4.x emits rich box-drawing text to stdout (which the old line-anchored
    parser could not read) but also exports a SARIF 2.1 document. That is the
    stable, machine-readable surface: each result carries ``rule.id`` (the
    detector — ``reentrancy`` / ``unchecked-return-value`` / ``tx-origin`` / …),
    a ``level`` (error/warning/note), and a physical location. File URIs point
    into the isolated staging dir, so they are rebased to the target-relative
    path. (#3xxx)
    """
    findings: list[StaticAnalysisFinding] = []
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings
    root = str(staged_root)
    for run_ in (doc.get("runs") or []):
        for res in (run_.get("results") or []):
            if not isinstance(res, dict):
                continue
            rule = (res.get("rule") or {}).get("id") or "wake"
            level = res.get("level")
            raw_sev = _WAKE_SARIF_LEVEL.get(
                level if isinstance(level, str) else "", "info")
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation")
                   or {})
            uri = (loc.get("artifactLocation") or {}).get("uri") or ""
            if uri.startswith("file://"):
                uri = uri[7:]
            if uri.startswith(root):
                uri = uri[len(root):].lstrip("/")
            # A source reached through the import mirror is a REAL file of the
            # project, read through a symlink whose name is audit-core's. The
            # mirror is repo-relative underneath, so dropping its name restores
            # the project-relative path the rest of the pipeline anchors and
            # scope-filters on. Left in place, the path names a dot-directory
            # that exists nowhere, and `out_of_scope_finding` drops the finding
            # as pipeline-generated — which is how a fix for an UNDECIDED root
            # would have gone on reporting nothing. (#3849)
            if uri.startswith(_WAKE_IMPORT_MIRROR + "/"):
                uri = uri[len(_WAKE_IMPORT_MIRROR) + 1:]
            line = (loc.get("region") or {}).get("startLine", 0) or 0
            desc = ((res.get("message") or {}).get("text") or "").strip()
            findings.append(StaticAnalysisFinding(
                detector=rule,
                severity=_normalize_severity("wake", raw_sev),
                rawSeverity=level if isinstance(level, str) else "note",
                file=uri,
                line=int(line) if isinstance(line, int) else 0,
                description=desc[:500],
                confidence="",
            ))
    return findings


#: Files never copied into the isolated wake project — the audit harness, the
#: vendored dep trees, and build output. Only the in-scope target sources (plus
#: the console shim, added explicitly) should reach the compiled graph.
_WAKE_STAGE_SKIP_PARTS = frozenset({
    "lib", "node_modules", "out", "cache", "artifacts",
})


#: Dependency roots a Solidity project conventionally vendors its imports into.
_DEP_ROOTS = ("node_modules", "lib")


#: `remappings = [ "a/=b/", … ]` inside a `foundry.toml` profile table.
_FOUNDRY_REMAPPINGS_RE = re.compile(
    r"^\s*remappings\s*=\s*\[(.*?)\]", re.MULTILINE | re.DOTALL)
_REMAP_ENTRY_RE = re.compile(r"[\"\']([^\"\']+?)=([^\"\']+?)[\"\']")


def foundry_remappings(repo: Path) -> list[tuple[str, str]]:
    """``(prefix, target)`` pairs declared in ``foundry.toml``. Pure. (#3578)

    Parsed with a regex rather than a TOML reader on purpose: this must not add
    a dependency, and it must not fail closed on a profile table shape it does
    not model. Every `remappings = [...]` array in the file contributes, first
    declaration of a prefix wins.
    """
    toml = Path(repo) / "foundry.toml"
    if not toml.is_file():
        return []
    try:
        text = toml.read_text(errors="replace")
    except OSError:
        return []
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for block in _FOUNDRY_REMAPPINGS_RE.finditer(text):
        for m in _REMAP_ENTRY_RE.finditer(block.group(1)):
            prefix, target = m.group(1).strip(), m.group(2).strip()
            if prefix and target and prefix not in seen:
                seen.add(prefix)
                out.append((prefix, target))
    return out


def _dependency_remappings(repo: Path) -> list[str]:
    """The target's import remappings, rewritten against *repo*'s absolute path.

    Reads ``remappings.txt`` when present, otherwise synthesises the
    conventional ones from whatever dependency roots the repo actually vendors
    (``node_modules/<pkg>/``, ``lib/<pkg>/``). Every target is absolute so the
    mapping still resolves from a staged project outside the repo. Returns
    ``[]`` for a repo with no dependencies, which is the pre-existing
    behaviour. (#3306)
    """
    remaps: list[str] = []
    seen: set[str] = set()

    # `foundry.toml` is a THIRD source, and on a monorepo it is the only one
    # that can carry the mappings that matter: `@mochifi/library/=projects/
    # mochi-library/` maps a prefix onto the target's OWN source tree, not onto
    # a vendored dependency root, so the `node_modules/`/`lib/` synthesiser
    # below structurally cannot produce it. This target ships no
    # `remappings.txt` at all, so wake and 4naly3er both died at import
    # resolution and contributed nothing to a 3587-finding run — for a reason
    # with nothing to do with the code under review. Any project that remaps a
    # prefix to a sibling package inside the repo hits it. (#3578, #3306)
    for prefix, target in foundry_remappings(repo):
        if prefix in seen:
            continue
        resolved = (repo / target).resolve()
        if not resolved.exists():
            continue
        remaps.append(f"{prefix}={resolved}/")
        seen.add(prefix)

    txt = repo / "remappings.txt"
    if txt.is_file():
        try:
            lines = txt.read_text(errors="replace").splitlines()
        except OSError:
            lines = []
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            prefix, _, target = line.partition("=")
            if not prefix or not target:
                continue
            resolved = (repo / target).resolve()
            if not resolved.exists():
                continue
            # `resolve()` never returns a trailing separator, so appending one
            # yields exactly one.
            remaps.append(f"{prefix}={resolved}/")
            seen.add(prefix)

    # Fall back to (and top up with) the conventional vendored layouts.
    for rootname in _DEP_ROOTS:
        droot = repo / rootname
        if not droot.is_dir():
            continue
        for pkg in sorted(droot.iterdir()):
            if not pkg.is_dir():
                continue
            names = (
                [f"{p.name}/" for p in sorted(pkg.iterdir()) if p.is_dir()]
                if pkg.name.startswith("@") else [f"{pkg.name}/"]
            )
            for name in names:
                prefix = f"{pkg.name}/{name}" if pkg.name.startswith("@") else name
                if prefix in seen:
                    continue
                dest = (pkg / name.rstrip("/")) if pkg.name.startswith("@") else pkg
                remaps.append(f"{prefix}={dest.resolve()}/")
                seen.add(prefix)

    return remaps


def project_remappings(repo: Path) -> list[str]:
    """Every import remapping *repo* compiles under, absolute. One selector.

    Unioned widest-first: the project's own ``remappings.txt``, then ``forge
    remappings``, then the vendored ``node_modules`` / ``lib`` layouts
    (:func:`_dependency_remappings`). First writer wins per prefix, so an
    explicit declaration always beats a synthesised one.

    All three sources are needed, and a wrapper that reads fewer resolves fewer
    imports than ``forge build`` does — which is a ParserError, before any
    detector runs, on a file the tool was pointed at:

    * ``foundry.toml``'s ``remappings`` key is the one place a Foundry project
      may declare them and a bare ``remappings.txt`` does not;
    * ``forge remappings`` additionally derives the **nested** ones a
      dependency's own lib tree needs (``openzeppelin-contracts/=lib/
      openzeppelin-contracts-upgradeable/lib/openzeppelin-contracts/``), which
      no scan of *this* project's top-level ``lib/`` can produce, and corrects
      the ones the scan gets structurally wrong (``forge-std/=lib/forge-std/
      src/``, not ``lib/forge-std/``);
    * the vendored-layout scan still covers a project with no Foundry config,
      or with ``forge`` absent from the box.

    Written once here because the wrappers kept growing their own subset. The
    mythril fix (#3311) was the first to need the full union; wake carried only
    the last of the three and died on citrea's token-bridge at
    ``openzeppelin-contracts/contracts/access/Ownable2Step.sol not found``,
    with the whole bridge surface UNDECIDED. (#3849)
    """
    lines: list[str] = []
    existing = repo / "remappings.txt"
    if existing.is_file():
        lines += existing.read_text(encoding="utf-8", errors="replace").splitlines()
    # Only shell out on a project that could actually declare remappings in
    # foundry.toml; elsewhere `forge remappings` costs a subprocess to say
    # nothing the vendored-layout scan does not already cover.
    if (repo / "foundry.toml").is_file() and which("forge"):
        proc = run(["forge", "remappings"], cwd=repo, timeout=120)
        if proc.returncode == 0:
            lines += (proc.stdout or "").splitlines()

    remaps: list[str] = []
    seen: set[str] = set()
    for entry in [*_absolutise_remappings(repo, lines), *_dependency_remappings(repo)]:
        prefix = entry.split("=", 1)[0]
        if prefix in seen:
            continue
        seen.add(prefix)
        remaps.append(entry)
    return remaps


def _wake_compiler_settings(repo: Path) -> str:
    """The project's own codegen settings, as ``[compiler.solc]`` TOML lines.

    A staged project inherits wake's defaults — optimizer off, ``via_IR`` off —
    and a target that needs either does not compile under them. citrea's
    system-contracts declares both in ``foundry.toml``
    (``optimizer = true`` / ``optimizer_runs = 200``, plus a
    ``compilation_restrictions`` entry pinning ``src/Bridge.sol`` to
    ``via_ir = true``), and without them wake stopped at ``CompilerError: Stack
    too deep`` on ``Bridge.sol:301`` — the deposit path of the Bitcoin peg —
    having run no detector on the root at all. Under the project's own settings
    the same run reports on ``Bridge.deposit`` normally.

    ``via_IR`` is taken as a whole-project setting when the profile OR any
    per-file restriction asks for it. wake has no per-file compilation
    restrictions, so the choice is between compiling that file the way the
    project does and not compiling it at all.

    Read through ``forge config --json``, which resolves the active profile and
    is what p1's ``environment_setup`` already trusts for the same question.
    Returns ``""`` when there is nothing to say, which leaves wake's defaults
    exactly as they were. (#3849)
    """
    if not (repo / "foundry.toml").is_file() or not which("forge"):
        return ""
    proc = run(["forge", "config", "--json"], cwd=repo, timeout=120)
    if proc.returncode != 0:
        return ""
    try:
        cfg = json.loads(proc.stdout or "{}")
    except (json.JSONDecodeError, TypeError):
        return ""
    if not isinstance(cfg, dict):
        return ""

    lines = ""
    restrictions = cfg.get("compilation_restrictions")
    via_ir = bool(cfg.get("via_ir")) or (
        isinstance(restrictions, list)
        and any(isinstance(r, dict) and r.get("via_ir") for r in restrictions)
    )
    if via_ir:
        lines += "via_IR = true\n"
    if cfg.get("optimizer"):
        runs = cfg.get("optimizer_runs")
        # A sub-table, so it has to be the LAST thing appended to the
        # `[compiler.solc]` section or it swallows the keys written after it.
        lines += "[compiler.solc.optimizer]\nenabled = true\n"
        if isinstance(runs, int):
            lines += f"runs = {runs}\n"
    return lines


#: Where the staged wake project keeps its symlinks back to the real project
#: root. Dot-prefixed on purpose: ``wake detect`` discovers sources with
#: ``glob.iglob(project_root / "**/*.sol", recursive=True)``, and glob does not
#: descend into a dot-directory. So nothing under here is ever compiled as a
#: project source — the whole point of the staging, which exists to keep a
#: vendored ``lib/`` out of the compiled graph (5.5 GB → OOM) — while an
#: *import* can still resolve through it.
_WAKE_IMPORT_MIRROR = ".audit-core-imports"


def _mirror_import_roots(repo: Path, staged_root: Path) -> Path | None:
    """Symlink the un-staged top level of *repo* into the staged project.

    A remapping only answers an import that carries a REMAPPED PREFIX. The two
    other import forms a Foundry project routinely uses resolve against the
    project root instead, and the staged project is not that root:

    * a **direct path** import (``import "lib/forge-std/src/interfaces/
      IERC165.sol"``), which solc takes as a source unit name and looks up
      under the base path, then the include paths. ``forge`` sets the base path
      to the project root so it compiles; the staged copy has no ``lib/`` and
      it did not.
    * a **relative** import that climbs out of the staged subtree
      (``src/Bridge.sol`` doing ``import "../lib/WitnessUtils.sol"``), which
      normalises to the source unit name ``lib/WitnessUtils.sol`` and is looked
      up the same way — and ``lib/`` is exactly what :func:`_stage_wake_project`
      does not copy, whether the target keeps its OWN sources there (citrea
      names ``lib/WitnessUtils.sol`` and ``lib/bitcoin-spv/**`` in
      ``scope.inScope``) or not.

    Both died in solc's parser before a single detector ran, so the root
    recorded zero findings and the merged row read "1 of 3 root(s) completed" —
    the two roots holding the whole Bitcoin peg and the whole bridge surface
    were UNDECIDED. (#3849)

    A **mirror**, rather than naming the repo itself as the include path,
    because solc treats a source unit name found under both the base path and
    an include path as ``ParserError: Ambiguous import`` rather than preferring
    one. The staged project mirrors repo-relative paths by construction, so
    every staged file collides — pointing the include path at the repo turned
    two dead roots into three (``Source "src/GaugeVotes.sol" not found:
    Ambiguous import``). Only a top-level entry the stage does NOT itself
    provide is linked, which is what keeps the two path spaces disjoint.

    Returns the mirror directory, or ``None`` when there is nothing to link.
    """
    repo = Path(repo).resolve()
    mirror = staged_root / _WAKE_IMPORT_MIRROR
    linked = False
    try:
        mirror.mkdir(parents=True, exist_ok=True)
        for entry in sorted(repo.iterdir()):
            if (staged_root / entry.name).exists():
                continue
            (mirror / entry.name).symlink_to(entry)
            linked = True
    except OSError:
        return mirror if linked else None
    return mirror if linked else None


def _stage_wake_project(repo: Path, sol_files: list[str]) -> Path | None:
    """Copy the in-scope ``.sol`` into a throwaway minimal wake project.

    wake compiles the *whole discovered tree* before detecting, and its
    ``exclude_paths`` only filters which detections are reported — not what is
    compiled. On a repo carrying a Foundry test tree + vendored ``lib/forge-std``
    (e.g. the audit's own harness), that meant wake compiled hundreds of files
    and used **5.5 GB**, getting OOM-killed. Staging *only* the target's own
    sources into a temp project bounds the compiled graph to the contracts under
    review — dropping peak memory to ~0.5 GB — and, because nothing there imports
    ``forge-std``, also removes the ParserError that made wake analyse nothing.
    Returns the temp root, or ``None`` when there is nothing to stage. (#3xxx)
    """
    # Anchor the skip at the repo root: `lib`/`node_modules` mean "vendored"
    # only as a top-level dependency root. Matching them at any depth dropped
    # the target's own `contracts/lib/*.sol` from the staged project while
    # keeping the files that import them, so the graph could not compile and
    # wake analysed nothing. (#3306)
    files = [
        f for f in (sol_files or [])
        if f and f.endswith(".sol") and (repo / f).is_file()
        and Path(f).parts[:1] != ("lib",)
        and not (set(Path(f).parts) & (_WAKE_STAGE_SKIP_PARTS - {"lib"}))
    ]
    if not files:
        return None
    root = Path(tempfile.mkdtemp(prefix="wake-iso-"))
    try:
        for rel in files:
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / rel, dst)
        remaps: list[str] = []
        # The console shim (hardhat/console.sol) is the one import the target's
        # own sources commonly carry; copy it and remap so they still compile.
        shim = repo / "shim" / "hardhat"
        if shim.is_dir():
            (root / "shim" / "hardhat").mkdir(parents=True, exist_ok=True)
            for f in shim.glob("*.sol"):
                shutil.copyfile(f, root / "shim" / "hardhat" / f.name)
            remaps.append("hardhat/=shim/hardhat/")
        # Carry the target's *dependency* remappings too, rewritten to absolute
        # paths into the original repo. Staging only the in-scope sources left
        # every external import unresolvable, so on any target that imports
        # OpenZeppelin — i.e. most of them — wake died with
        # `ParserError: Source "@openzeppelin/..." not found`, exited 2, wrote
        # no SARIF, and the pass recorded zero findings. The staging bounded
        # memory (its purpose) by making wake analyse nothing. (#3306)
        #
        # Through the shared selector, not `_dependency_remappings` alone: that
        # is only the third of its three sources, and it cannot derive a
        # dependency's OWN nested remappings. (#3849)
        remaps.extend(project_remappings(repo))
        cfg = "[compiler.solc]\n"
        if remaps:
            cfg += "remappings = [" + ", ".join(f'"{r}"' for r in remaps) + "]\n"
        # Everything the staging deliberately did not copy, reachable by
        # import but invisible to wake's source discovery. (#3849)
        mirror = _mirror_import_roots(repo, root)
        if mirror is not None:
            cfg += f'include_paths = ["{mirror.as_posix()}"]\n'
        # LAST: this may open a `[compiler.solc.optimizer]` sub-table, which
        # would swallow any `[compiler.solc]` key written after it.
        cfg += _wake_compiler_settings(repo)
        (root / "wake.toml").write_text(cfg)
    except OSError:
        shutil.rmtree(root, ignore_errors=True)
        return None
    return root


def run_wake(
    repo: Path,
    sol_files: list[str] | None = None,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run wake's full detector set over the in-scope contracts and parse SARIF.

    Three things made wake contribute nothing before:

    * ``--ignore-errors`` is **not a valid option** in wake 4.x (`No such
      option`), so the invocation errored outright with a usage dump;
    * wake compiles the *whole* discovered tree, so a Foundry test harness +
      vendored ``lib/forge-std`` blew memory to 5.5 GB → OOM kill; and
    * the old text parser did not understand wake 4.x's box-drawing output.

    The fix runs wake against an isolated copy of just the in-scope sources
    (:func:`_stage_wake_project`, ~0.5 GB, no ParserError), drops the bogus
    flag, and reads the structured ``--export sarif`` document
    (:func:`_parse_wake_sarif`). A residual OOM/timeout still degrades to a
    clean skip. (#3xxx)
    """
    staged = _stage_wake_project(repo, sol_files or [])
    if staged is None:
        return _no_target_run(
            "wake", "wake detect --export sarif all", "in-scope Solidity",
        )

    cmd = ["wake", "detect", "--export", "sarif", "all"]
    _log("wake detect --export sarif all (isolated project)")
    try:
        result = run(cmd, cwd=staged, timeout=900)
        sarif_path = staged / "wake-detections.sarif"
        raw = sarif_path.read_text(errors="replace") if sarif_path.is_file() else ""
        findings = _parse_wake_sarif(raw, staged)
        save_raw(
            output_dir, "wake-detect",
            (raw or "")[:200_000]
            + "\n--- stderr ---\n" + (result.stderr or "")[:20_000],
        )
    finally:
        shutil.rmtree(staged, ignore_errors=True)

    _log(f"wake: {len(findings)} findings")

    # wake's detectors do whole-program dataflow analysis; even isolated it can
    # exhaust memory (OOM → SIGKILL rc 137 / -9) or time out (rc 124) on a
    # pathological graph. When killed with no usable output, record a graceful
    # skip with the reason rather than a bare error. (#3xxx)
    rc = getattr(result, "returncode", None)
    if not findings and rc in (124, 137, -9, -15):
        reason = (
            "timed out" if rc == 124
            else "killed (out of memory / signal) during whole-program analysis"
        )
        _log(f"wake {reason}, recording as skipped")
        return StaticAnalysisRun(
            returnCode=rc,
            status="skipped",
            error=f"wake {reason}; whole-program analysis exceeded resources "
                  f"on this target (upstream scalability limit)",
            tool="wake",
            command=" ".join(cmd),
            pathFilters=[],
            findings=[],
        )

    return StaticAnalysisRun(
        **_run_meta(result, parsed_ok=bool(findings)),
        tool="wake",
        command=" ".join(cmd) + "  (isolated in-scope project)",
        pathFilters=[],
        findings=findings,
    )


# ── solhint ────────────────────────────────────────────────────────────────

_SOLHINT_LINE_RE = re.compile(
    r"^\s*(?P<file>[^\s:]+):(?P<line>\d+):\d+:\s*(?P<severity>\w+)\s+(?P<desc>.+?)"
    r"\s+(?P<detector>\S+)\s*$",
)


def _parse_solhint_text(raw: str) -> list[StaticAnalysisFinding]:
    """Parse solhint text output (legacy fallback)."""
    findings: list[StaticAnalysisFinding] = []
    for line in raw.splitlines():
        m = _SOLHINT_LINE_RE.match(line)
        if m:
            raw_sev = m.group("severity")
            findings.append(StaticAnalysisFinding(
                detector=m.group("detector"),
                severity=_normalize_severity("solhint", raw_sev),
                rawSeverity=raw_sev,
                file=m.group("file"),
                line=int(m.group("line")),
                description=m.group("desc").strip()[:500],
                confidence="",
            ))
    return findings


_SOLHINT_SEV_MAP: dict[int, str] = {
    1: "warning",
    2: "error",
    3: "warning",
}


def _solhint_msg_severity(msg: dict) -> str:
    """Normalise a solhint JSON message's severity to ``error``/``warning``.

    solhint 6.x emits a STRING (``"Error"`` / ``"Warning"``); older versions
    emitted the ESLint numeric code (2 = error, 1 = warning). Handle both.
    """
    sev = msg.get("severity")
    if isinstance(sev, str):
        s = sev.strip().lower()
        return "error" if s.startswith("err") else "warning"
    if isinstance(sev, (int, float)):
        return _SOLHINT_SEV_MAP.get(int(sev), "warning")
    return "warning"


def _solhint_finding_from_msg(msg: dict, filepath: str) -> StaticAnalysisFinding:
    raw_sev = _solhint_msg_severity(msg)
    return StaticAnalysisFinding(
        detector=msg.get("ruleId", ""),
        severity=_normalize_severity("solhint", raw_sev),
        rawSeverity=raw_sev,
        file=msg.get("filePath") or filepath,
        line=msg.get("line", 0),
        description=_as_str(msg.get("message"))[:500],
        confidence="",
    )


def _json_array_in(raw: str) -> list | None:
    """The first top-level JSON ARRAY in *raw*, ignoring any preamble. (#3729)

    solhint 6.x prints its self-update notice — "A new version of Solhint is
    available: 6.2.4" — on **stdout**, ahead of the JSON body, so
    ``json.loads(stdout)`` raised on the very first character and the parser
    returned no findings. The run then recorded ``solhint: 0 findings`` while
    its own raw log held hundreds of lint diagnostics, and the row's ``error``
    field carried the dropped JSON verbatim. Nothing about the target caused
    it: any host whose solhint is one release behind gets a silent zero.
    The hardhat counterpart of this preamble already has a parser (#2282).
    """
    if not isinstance(raw, str):
        # Callers hand this whatever a subprocess produced, including None.
        return None
    starts = [0]
    # Only the first few candidates: a whole solhint payload holds thousands of
    # `[`, and re-parsing 64 KB at each of them costs more than the findings are
    # worth. A preamble is one or two lines of prose and the body starts at the
    # first bracket after it.
    at = raw.find("[")
    while at >= 0 and len(starts) < 4:
        starts.append(at)
        at = raw.find("[", at + 1)
    for start in starts:
        try:
            data = json.loads(raw[start:])
        except (json.JSONDecodeError, TypeError):
            continue
        return data if isinstance(data, list) else None
    return None


def _parse_solhint_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse solhint ``--formatter json`` output.

    Two on-the-wire shapes exist and both must be handled:

    * **solhint 6.x** — a FLAT array of message objects, each carrying its own
      ``filePath``, a STRING ``severity`` (``"Error"``/``"Warning"``) and
      ``ruleId``. This is the current format; the parser previously only
      understood the legacy shape, so it read valid JSON, found no ``messages``
      key, returned 0 findings, and the run was recorded as an *errored* tool
      even though solhint had succeeded. (#3xxx)
    * **legacy / ESLint-style** — an array of per-file objects
      ``{filePath, messages: [{severity: <int>, ...}]}``.
    """
    findings: list[StaticAnalysisFinding] = []
    data = _json_array_in(raw)
    if data is None:
        return findings

    for entry in data:
        if not isinstance(entry, dict):
            continue
        # The presence of a ``messages`` key marks the legacy per-file shape —
        # even when it is null/empty (which must yield no findings, not be
        # misread as a flat message). Only an entry WITHOUT that key is the
        # solhint-6.x flat shape, where the entry itself is a message.
        if "messages" in entry:
            filepath = entry.get("filePath", "")
            # No message-ness guard here: inside ``messages`` solhint has already
            # declared the entry a diagnostic, so a sparse one is kept (defaults
            # apply). The summary problem is specific to the flat shape below.
            for msg in entry.get("messages") or []:
                if isinstance(msg, dict):
                    findings.append(_solhint_finding_from_msg(msg, filepath))
        elif _is_solhint_message(entry):
            findings.append(_solhint_finding_from_msg(entry, entry.get("filePath", "")))

    return findings


#: Keys that mark a solhint 6.x *flat-shape* entry as an actual diagnostic rather
#: than a per-file **summary**. Alongside its messages solhint emits summary objects
#: (``{filePath, errorCount, warningCount}``), and treating every non-``messages``
#: dict as a diagnostic turned each summary into a completely blank finding — no
#: detector, no description, no file, ``line: 0``. On one target that produced 21
#: unreviewable rows inside solhint's 1,055, inflating every downstream count and
#: accounting for the bulk of ``audit-core validate``'s errors. A row with nothing
#: to read is noise, not a finding.
#:
#: Scoped to the flat shape on purpose: inside a legacy ``messages`` array solhint
#: has already declared the entry a diagnostic, so a sparse message there is kept
#: with defaults (``test_missing_fields_defaults``). (#3290)
_SOLHINT_MESSAGE_KEYS = ("ruleId", "message", "line", "column")


def _is_solhint_message(entry: dict) -> bool:
    """True when a solhint JSON entry carries a reviewable diagnostic."""
    return any(entry.get(k) not in (None, "", 0) for k in _SOLHINT_MESSAGE_KEYS)


def _solhint_fallback_config(output_dir: Path | None, repo: Path) -> Path | None:
    """Write a recommended-ruleset solhint config and return its path.

    Prefers the run's output dir so the artefact is inspectable; falls back to
    a temp file when there is none. Returns ``None`` if neither can be written,
    in which case the caller runs solhint unconfigured exactly as before.
    """
    body = json.dumps({"extends": "solhint:recommended", "rules": {"compiler-version": "off"}})
    for base in ([output_dir] if output_dir else []) + [None]:
        try:
            if base is not None:
                base.mkdir(parents=True, exist_ok=True)
                path = base / "solhint-fallback.json"
                path.write_text(body, encoding="utf-8")
            else:
                fd, name = tempfile.mkstemp(prefix="solhint-", suffix=".json")
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(body)
                path = Path(name)
            return path
        except OSError:
            continue
    return None


def run_solhint(
    repo: Path,
    sol_files: list[str] | None = None,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``solhint --formatter json`` over the in-scope contracts and parse findings.

    The resolved in-scope ``.sol`` files are passed explicitly (as slither /
    mythril do). The old hardcoded ``contracts/**/*.sol`` glob matched zero
    files on Foundry / ``src/`` layouts, so solhint exited clean and silently
    contributed nothing; when no in-scope files are supplied it is kept only as
    a last-resort fallback.
    """
    explicit = [f for f in (sol_files or []) if f]
    targets = explicit or ["contracts/**/*.sol"]

    base = ["solhint", "--formatter", "json"]
    # solhint refuses to run at all without a config ("Failed to load a
    # solhint's config file.") and most audit targets do not ship one, so the
    # tool was recorded as an errored run on every such repo. Supply a
    # recommended-ruleset config of our own when the target has none; a config
    # the project *does* ship always wins.
    if not any(
        (repo / name).exists()
        for name in (
            ".solhint.json", ".solhintrc", ".solhintrc.json",
            ".solhintrc.js", "solhint.config.js",
        )
    ):
        fallback = _solhint_fallback_config(output_dir, repo)
        if fallback:
            base = ["solhint", "--formatter", "json", "-c", str(fallback)]

    # solhint 6.x (Node) truncates its own `process.stdout` at ~64 KB when the
    # output is a pipe and the buffer has not drained before `process.exit`, so
    # a multi-file run over a real codebase emitted 65 536 bytes of *invalid*
    # (mid-array) JSON — which parsed to nothing and recorded solhint as an
    # errored tool despite it having succeeded. Invoke it per file (each stays
    # well under the cap; a single Vader file is ~10 KB) and merge, exactly as
    # mythril is already driven per file. The bulk-glob fallback (no in-scope
    # files resolved) stays a single best-effort run. (#3xxx)
    findings: list[StaticAnalysisFinding] = []
    combined_parts: list[str] = []
    last_result = None
    run_targets = explicit if explicit else targets
    _log(f"solhint --formatter json ({len(run_targets)} target(s), per-file)")
    for t in run_targets:
        cmd = base + [t]
        result = run(cmd, cwd=repo)
        last_result = result
        combined_parts.append((result.stdout or "") + "\n" + (result.stderr or ""))
        fs = _parse_solhint_json(result.stdout)
        if not fs and result.stdout:
            fs = _parse_solhint_text(result.stdout)
        findings.extend(fs)

    save_raw(output_dir, "solhint", "\n".join(combined_parts))
    _log(f"solhint: {len(findings)} findings")

    # solhint exits non-zero when it finds lint errors (no --no-fail), so a run
    # that parsed into findings is a clean run, not a tool failure. Use the last
    # per-file invocation for run metadata but the aggregate parse for status.
    meta_result = last_result or run(base + run_targets[:1], cwd=repo)
    return StaticAnalysisRun(
        **_run_meta(meta_result, parsed_ok=bool(findings)),
        tool="solhint",
        command=" ".join(base) + " <per-file>",
        pathFilters=[],
        findings=findings,
    )


# ── mythril ────────────────────────────────────────────────────────────────

def _parse_mythril_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse mythril --format json output."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    issues = data if isinstance(data, list) else (_as_dict(data).get("issues") or [])
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        raw_sev = issue.get("severity", "")
        findings.append(StaticAnalysisFinding(
            detector=issue.get("title", ""),
            severity=_normalize_severity("mythril", raw_sev),
            rawSeverity=raw_sev,
            file=issue.get("filename", ""),
            line=issue.get("lineno", 0),
            description=_as_str(issue.get("description"))[:500],
            confidence="",
        ))
    return findings


def prioritise_targets(
    sol_files: list[str], *, output_dir: Path | None = None,
    repo: Path | None = None, scope: dict | None = None,
) -> list[str]:
    """Order files most-worth-analysing first, for a pass that must cap.

    A capped analyser's coverage is decided by this order, and listing order is
    an accident of the filesystem. Two rankings already exist upstream and are
    reused in preference order:

    * ``p1_fingerprinting/fork-delta.json`` ``reviewOrder`` — on a fork, the
      modified hunks. "The bug lives in the diff" is the whole premise of that
      artefact, so a file the fork changed outranks one it inherited verbatim.
    * ``p2_threat_modeling/threat-model.json`` ``reviewQueue`` — the risk-ranked
      manual-review order.

    Files absent from both keep their original relative order behind those that
    rank, so this only ever reorders — nothing is dropped here. Missing or
    unreadable artefacts leave the input untouched. (#3280)

    When neither artefact ranks anything — a fresh run, or one where p1/p2 came
    back empty — two more signals apply, in this order:

    * ``scope.inScope`` order, the engagement's own stated ordering. A sponsor
      README usually lists the headline contract first.
    * **nSLOC descending.** Filling a budget alphabetically spends it on
      whichever directory sorts first, which is uncorrelated with where the risk
      is: on one target the six mythril slots went to ``marketplace/`` and the
      run never reached ``swivel/Swivel.sol`` — 490 lines, all the fund custody,
      and the primary subject of the audit — because ``m`` < ``s``. The phase's
      most expensive analysis was spent entirely on the simpler contracts.
      (#3518)
    """
    files = [f for f in (sol_files or []) if f]
    if not files:
        return files
    if output_dir is None:
        return _rank_by_scope_then_size(files, repo, scope)

    def _locators(rel: str, artefact: str, key: str) -> list[str]:
        try:
            data = json.loads((output_dir / rel / artefact).read_text())
        except (OSError, ValueError):
            return []
        out: list[str] = []
        for entry in (data.get(key) or []):
            if isinstance(entry, str):
                out.append(entry)
            elif isinstance(entry, dict):
                # `entryPoint` is what `ReviewQueueEntry` actually declares —
                # the dataclass has no `file` and no `locator`, and never has.
                # So `_locators(... "reviewQueue")` returned `[]` on every EVM
                # target, `ranked` was falsy, and this fell through to the
                # alphabetical `_rank_by_scope_then_size`: exactly the failure
                # #3518 was opened and closed to fix. On the Mochi target the
                # six files mythril analysed were the alphabetical head of
                # `scope.inScope`, so `MochiVault.sol` (375 lines, all the
                # collateral custody and debt math), `UniswapV2CSSR.sol` and
                # `DutchAuctionLiquidator.sol` were never symbolically
                # executed. (#3577, #3518)
                loc = (
                    entry.get("file")
                    or entry.get("locator")
                    or entry.get("entryPoint")
                    or ""
                )
                if loc:
                    out.append(str(loc))
        return out

    ranked = (
        _locators("p1_fingerprinting", "fork-delta.json", "reviewOrder")
        or _locators("p2_threat_modeling", "threat-model.json", "reviewQueue")
    )
    if not ranked:
        return _rank_by_scope_then_size(files, repo, scope)

    # Locators are `file:start-end`; match on the path, earliest rank wins.
    rank: dict[str, int] = {}
    for i, loc in enumerate(ranked):
        path = loc.rsplit(":", 1)[0].strip()
        stem = path.rsplit("/", 1)[-1]
        for k in (path, stem):
            if k and k not in rank:
                rank[k] = i

    def _key(f: str) -> tuple[int, int]:
        stem = f.rsplit("/", 1)[-1]
        for k in (f, stem):
            if k in rank:
                return (0, rank[k])
        return (1, files.index(f))

    return sorted(files, key=_key)



def _rank_by_scope_then_size(
    files: list[str], repo: Path | None, scope: dict | None,
) -> list[str]:
    """The fallback ranking when no upstream artefact ordered anything. (#3518)

    ``scope.inScope`` order first — it is the engagement's own statement of what
    matters — then size descending, which is the cheapest proxy for "where the
    risk is" and the one that would have put the reported target's 490-line
    custody contract in the first slot instead of nowhere.
    """
    in_scope = [str(s) for s in ((scope or {}).get("inScope") or []) if s]
    scope_rank: dict[str, int] = {}
    for i, entry in enumerate(in_scope):
        for f in files:
            if entry in f and f not in scope_rank:
                scope_rank[f] = i

    def _size(f: str) -> int:
        if repo is None:
            return 0
        try:
            return (Path(repo) / f).stat().st_size
        except OSError:
            return 0

    order = {f: i for i, f in enumerate(files)}
    return sorted(
        files,
        key=lambda f: (scope_rank.get(f, len(in_scope)), -_size(f), order[f]),
    )


_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _file_pragma_specs(path: Path) -> list[str]:
    """EVERY ``pragma solidity`` spec declared in *path*, in source order. (#3752)

    Not the first one. A **flattened** source — one file carrying the vendored
    dependency tree above the project's own contract — declares several, and
    solc enforces all of them over the single source unit: the vendored
    OpenZeppelin half says ``^0.6.0`` at the top and the project's own contract
    says ``0.6.9`` a thousand lines down. Resolving from the first spec alone
    picked the newest installed 0.6.x (0.6.12), which the second pragma rejects,
    and mythril died at ``ParserError: Source file requires different compiler
    version`` on every target of a target whose exact compiler WAS installed.

    Comments and string literals are blanked first, so a pragma someone
    commented out cannot add a constraint the compiler never sees.
    """
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return []
    specs: list[str] = []
    for m in _PRAGMA_RE.finditer(_strip_comments(text)):
        spec = m.group(1).strip()
        if spec and spec not in specs:
            specs.append(spec)
    return specs


def _pragma_solc_version(path: Path) -> str:
    """The concrete solc version *path*'s pragmas call for, or ``""``.

    mythril compiles with whatever ``solc`` it finds — 0.8.0 in a stock
    install — and does not honour the source pragma. On a contract pinning
    anything else it aborts with ``SolidityVersionMismatch`` before analysing a
    single instruction. Returns the highest version literal across EVERY pragma
    in the file, which is the right pick for an exact pin (``0.8.4``), for a
    caret or range (``^0.8.4``, ``>=0.7.0 <0.9.0`` → the range's own floor is
    what solc would reject, so the highest literal is the safest satisfying
    choice we can name without a full semver solver), and — since #3752 — for a
    flattened file whose own contract pins a version a thousand lines below the
    vendored ``^0.6.0`` that used to be the only pragma read. (#3306, #3752)
    """
    specs = _file_pragma_specs(path)
    if not specs:
        return ""
    versions: list[tuple[int, int, int]] = []
    for spec in specs:
        for major, minor, patch in _SEMVER_RE.findall(spec):
            parsed = (int(major), int(minor), int(patch))
            if parsed not in versions:
                versions.append(parsed)
    if not versions:
        return ""
    return ".".join(str(part) for part in max(versions))


#: ``foundry.toml`` keys naming the compiler, and hardhat's ``version:`` field.
_FOUNDRY_SOLC_KEYS = ("solc", "solc_version")
_HARDHAT_SOLC_RE = re.compile(r"""version\s*:\s*["'](\d+\.\d+\.\d+)["']""")


def _project_solc_pin(repo: Path) -> str:
    """The solc version *repo*'s own build config pins, or ``""``.

    Ground truth beats inference. A pragma like ``>=0.8.0`` names only a
    *floor*, and the floor is routinely a version the code does not actually
    compile under: sushi-trident pins 0.8.7 in both foundry.toml and
    hardhat.config.ts, but 0.8.0 rejects ``@notice`` on a non-public state
    variable, so resolving ``>=0.8.0`` to its literal killed every target that
    reaches ``TridentHelper.sol`` with a DocstringParsingError. The project
    builds green at its pinned version by definition, so that is the version to
    hand the analyzer. (#3312)
    """
    toml = repo / "foundry.toml"
    if toml.is_file():
        try:
            import tomllib

            data = tomllib.loads(toml.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError, ImportError):
            data = {}
        # Keyed on the active profile like `foundry_test_dir`, so a
        # `[profile.ci]` block cannot answer for `default`.
        profile = os.environ.get("FOUNDRY_PROFILE", "").strip() or "default"
        profiles = data.get("profile") if isinstance(data, dict) else None
        if isinstance(profiles, dict):
            for name in (profile, "default"):
                section = profiles.get(name)
                if not isinstance(section, dict):
                    continue
                for key in _FOUNDRY_SOLC_KEYS:
                    val = section.get(key)
                    if isinstance(val, str) and _SEMVER_RE.fullmatch(val.strip()):
                        return val.strip()

    for name in ("hardhat.config.ts", "hardhat.config.js"):
        cfg = repo / name
        if not cfg.is_file():
            continue
        try:
            text = cfg.read_text(errors="replace")
        except OSError:
            continue
        # A hardhat config may list several compilers; the newest is the one
        # the in-scope (newest-pragma) sources build under.
        found = _HARDHAT_SOLC_RE.findall(text)
        if found:
            return max(found, key=lambda v: tuple(int(x) for x in v.split(".")))

    return ""


def _resolve_solc_pin(path: Path, *, project_pin: str = "") -> str:
    """The solc version to compile *path* with, best-available first.

    In order: the project's own pinned compiler (when the file's pragma admits
    it and it is installed), then the newest installed version the pragma
    admits, then — unchanged from before — the highest literal in the pragma.
    The last is what :func:`_pragma_solc_version` alone returned, and on an
    open-ended range it names the *floor*, which is both the least likely
    version to be installed and the most likely to reject modern syntax.
    """
    # Deferred like smtchecker's own cross-phase imports: p5 reaches into this
    # module at call time, so a module-level import here would close the cycle.
    from audit_core.phases.p5_dynamic_analysis.smtchecker import pragma_allows

    # ALL of the file's pragmas, because solc enforces all of them over the one
    # source unit. See :func:`_file_pragma_specs`. (#3752)
    specs = _file_pragma_specs(path)
    if not specs:
        return ""

    def admitted(version: tuple[int, int, int]) -> bool:
        return all(pragma_allows(spec, version) for spec in specs)

    installed = installed_solc_versions()
    if project_pin:
        try:
            pin = tuple(int(x) for x in project_pin.split("."))
        except ValueError:
            pin = ()
        if len(pin) == 3 and pin in installed and admitted(pin):
            return project_pin
    for cand in installed:  # newest first
        if admitted(cand):
            return ".".join(str(part) for part in cand)
    return _pragma_solc_version(path)


def _mythril_fatal_error(raw: str) -> str:
    """mythril's own error string when it reports failure, else ``""``.

    ``myth analyze -o json`` exits **0** while emitting
    ``{"success": false, "error": "..."}`` for a hard compile failure, so the
    exit code alone files a crash as a clean pass — the one failure mode a
    reader of ``runs[].status`` cannot catch. (#3306)
    """
    for chunk in (raw or "").splitlines():
        chunk = chunk.strip()
        if not chunk.startswith("{"):
            continue
        try:
            data = json.loads(chunk)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(data, dict) and data.get("success") is False:
            return _as_str(data.get("error"))[:400] or "mythril reported success=false"
    return ""


#: mythril's complaint when a target holds no *analysable* contract — an
#: interface-only or pure-abstract file. There is nothing to symbolically
#: execute, so this is an empty target, not a failed one. Conflating the two
#: made the pass read far worse than it was: on sushi-trident 14 of the 28
#: "failures" were interface files, which flipped the whole run to status
#: ``error`` and buried the compile failures that actually mattered. (#3312)
_MYTHRIL_NO_CONTRACT = "do not contain any valid contracts"


def _mythril_solc_settings(repo: Path, workdir: Path) -> Path | None:
    """Write mythril a solc standard-json ``settings`` file, or ``None``.

    ``myth analyze`` shells out to solc with no import remappings of its own, so
    on any target whose sources import a dependency every file died at
    ``ParserError: Source "@openzeppelin/contracts/..." not found`` and the
    analyzer reported zero findings for a reason that had nothing to do with the
    code. ``--solc-json`` takes the ``settings`` object of solc's standard-json
    input, and ``remappings`` is a key of it.

    This is a *separate* failure from the compiler-version one (#3306/#3311):
    staging a solc binary into py-solc-x fixes version resolution and gets the
    run as far as the parser, where it then dies for want of remappings. Both
    fixes are needed on a Foundry or Hardhat project.

    The remappings come from :func:`project_remappings`; see there for why the
    project's own declarations are not enough on their own. (#3311)
    """
    remaps = project_remappings(repo)
    if not remaps:
        return None

    # A real file, not a process substitution: mythril seeks the handle, and
    # `<(...)` is not seekable, which fails as a JSONDecodeError that reads like
    # malformed content rather than an unreadable stream.
    path = workdir / "solc-settings.json"
    path.write_text(json.dumps({"remappings": remaps}), encoding="utf-8")
    return path


#: A declaration that yields deployable runtime bytecode. `interface` and a
#: purely-abstract `contract` do not, but an `abstract contract` is impossible
#: to tell from a concrete one without compiling, so `contract` is accepted and
#: the cheap, certain case -- a file that declares nothing at all -- is the one
#: this rules out.
_DEPLOYABLE_DECL_RE = re.compile(
    r"^\s*(?:abstract\s+)?(?:contract|library)\s+\w", re.MULTILINE)


def _partition_analysable(
    sol_files: list[str], repo: Path,
) -> tuple[list[str], list[str]]:
    """``(analysable, unanalysable)`` split of *sol_files*. (#3477)

    A file that declares no `contract` or `library` has nothing for a symbolic
    executor to execute. The reported case is seven lines whose entire body is
    two imports, with a TODO explaining that it exists to force the build system
    to emit artifacts for two dependency contracts.

    A file that cannot be read stays in the analysable set: refusing to analyse
    something because we could not open it would trade a crash for a silent gap.
    """
    analysable: list[str] = []
    unanalysable: list[str] = []
    for rel in sol_files:
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            analysable.append(rel)
            continue
        if _DEPLOYABLE_DECL_RE.search(strip_noncode(text)):
            analysable.append(rel)
        else:
            unanalysable.append(rel)
    return analysable, unanalysable


def run_mythril(
    repo: Path,
    sol_files: list[str],
    *,
    output_dir: Path | None = None,
    max_targets: int = 10,
    timeout_per_target: int = 600,
    addresses: list[str] | None = None,
    scope: dict | None = None,
) -> StaticAnalysisRun:
    """Run ``myth analyze`` on contracts and parse findings.

    When *sol_files* is empty and *addresses* are provided, analyses each
    address on-chain via ``myth analyze -a <address>``.
    """
    all_findings: list[StaticAnalysisFinding] = []
    worst = None

    # ── address-only / on-chain mode ────────────────────────────────────
    if not sol_files and addresses:
        for address in addresses[:max_targets]:
            cmd = ["myth", "analyze", "-a", address,
                   "--execution-timeout",
                   str(mythril_execution_timeout(timeout_per_target)),
                   "--solver-timeout", "60", "-o", "json"]
            _log(f"myth analyze -a {address}")
            result = run(cmd, cwd=repo, timeout=timeout_per_target)
            worst = _worst_result(worst, result)
            combined = (result.stdout or "") + "\n" + (result.stderr or "")
            save_raw(output_dir, f"mythril-{address[:10]}", combined)
            all_findings.extend(_parse_mythril_json(result.stdout))
        _log(f"mythril (on-chain): {len(all_findings)} findings")
        return StaticAnalysisRun(
            # myth returns non-zero when it detects issues; a run that produced
            # findings is not a tool failure.
            **_run_meta(worst, parsed_ok=bool(all_findings)),
            tool="mythril",
            command="myth analyze -a <address>",
            pathFilters=[],
            findings=all_findings,
        )

    # ── source-file mode ────────────────────────────────────────────────
    # Mythril is far too slow to run over a whole codebase, so it self-caps.
    # Which files survive the cap therefore decides what the pass can find, and
    # taking the first N in listing order made that an accident of alphabetical
    # position: on one engagement it analysed the first 10 of 31 files and every
    # High lived in the oracle package it never reached. Rank first. (#3280)
    # An import-only file has no bytecode to execute, so pointing a symbolic
    # executor at it is a guaranteed crash in `load_code` before analysis
    # starts -- and that one crash flipped the whole pass to `status: error`.
    # The shape is a common Hardhat idiom, not an exotic one: a stub that
    # imports a dependency purely to force artifact generation, usually with a
    # TODO saying so. Mythril is the most expensive tool in the phase, so the
    # wasted budget matters on its own. (#3477)
    ordered, unanalysable = _partition_analysable(sol_files, repo)
    if unanalysable:
        _log(
            f"mythril: {len(unanalysable)} file(s) declare no contract, so they "
            f"have no deployable bytecode: {', '.join(unanalysable[:5])}"
            + (", …" if len(unanalysable) > 5 else "")
        )
    ordered = prioritise_targets(
        ordered, output_dir=output_dir, repo=repo, scope=scope)
    targets = ordered[:max_targets]
    if not targets:
        if unanalysable:
            # Vacuity, not absence: there WERE in-scope files, and every one of
            # them declares no contract. Saying "no in-scope contracts" here
            # would send the operator to fix their scope. (#3416, #3477)
            vacuous = _no_target_run(
                "mythril", "myth analyze <contracts>",
                "in-scope contracts or addresses",
            )
            vacuous.skippedReason = (
                f"all {len(unanalysable)} in-scope file(s) declare no contract, "
                f"so none holds deployable bytecode and mythril has no "
                f"analysable contract to execute: "
                + ", ".join(unanalysable[:8])
                + (", …" if len(unanalysable) > 8 else "")
            )
            vacuous.coverageLimitation = vacuous.skippedReason
            return vacuous
        return _no_target_run(
            "mythril", "myth analyze <contracts>", "in-scope contracts or addresses",
        )
    dropped = ordered[max_targets:]
    limitation = ""
    if dropped:
        limitation = (
            f"analysed {len(targets)} of {len(ordered)} in-scope file(s); "
            f"{len(dropped)} not analysed (mythril target cap). Absence of "
            f"findings in those files is UNKNOWN, not clean: "
            + ", ".join(dropped[:8]) + (", …" if len(dropped) > 8 else "")
        )
        _log(f"WARNING: mythril capped at {max_targets}/{len(ordered)} files, "
             f"{len(dropped)} files will NOT be analysed")

    fatal: list[str] = []
    solc_notes: list[str] = []
    with tempfile.TemporaryDirectory(prefix="audit-core-myth-") as tmp:
        settings = _mythril_solc_settings(repo, Path(tmp))
        worst, all_findings, fatal, solc_notes, empty, incomplete = (
            _run_mythril_targets(
                repo, targets, settings,
                output_dir=output_dir, timeout_per_target=timeout_per_target,
            )
        )
        # A compile failure on every target is the signature of sources that
        # only resolve as a whole project, and mutually referencing interface
        # files are normal rather than exotic: on the reported target
        # `IBasket.sol` uses `IFactory.Proposal` and reaches `IFactory` only
        # transitively, through a *circular* import pair. Hardhat compiles every
        # source as one standard-JSON input so it resolves and the build is
        # clean; compiling `IBasket.sol` alone does not, and all six targets
        # failed that way with correct remappings. Retry the whole unit, which
        # mythril accepts positionally and compiles together.
        #
        # Only on that failure, never speculatively: mythril is minutes per
        # contract, and a second pass on a run that already worked would double
        # the slowest analyzer in the phase for nothing. (#3416)
        if fatal and not all_findings and len(targets) > 1:
            retry = _run_mythril_project(
                repo, targets, settings,
                output_dir=output_dir, timeout_per_target=timeout_per_target,
            )
            if retry[1] or not retry[2]:
                worst, all_findings, fatal, solc_notes, empty, incomplete = retry

    return _mythril_result(
        worst, all_findings, fatal, solc_notes,
        targets=targets, ordered=ordered, limitation=limitation, empty=empty,
        unanalysable=unanalysable, incomplete=incomplete,
    )


def _run_mythril_project(
    repo: Path,
    targets: list[str],
    settings: Path | None,
    *,
    output_dir: Path | None,
    timeout_per_target: int,
) -> tuple[object, list[StaticAnalysisFinding], list[str], list[str], list[str],
           list[str]]:
    """One ``myth analyze`` over every target at once. (#3416)

    Mythril takes several sources positionally and compiles them as one unit,
    which is what makes a transitively-reached or circularly-imported identifier
    resolve. Returns the same tuple shape as :func:`_run_mythril_targets` so the
    caller can choose between them.
    """
    cmd = ["myth", "analyze", *targets,
           "--execution-timeout", str(mythril_execution_timeout(timeout_per_target)),
           "--solver-timeout", "60", "-o", "json"]
    if settings is not None:
        cmd += ["--solc-json", str(settings)]
    solc_notes: list[str] = []
    env = None
    solv = _project_solc_pin(repo)
    if solv:
        solcx_dir, why = ensure_solcx_version(solv)
        if solcx_dir is not None:
            cmd += ["--solv", solv]
            env = {SOLCX_BINARY_PATH_VAR: str(solcx_dir)}
        else:
            solc_notes.append(why)
    _log(f"myth analyze (whole project, {len(targets)} source(s))")
    # `env` carries the staged solc directory when the pin resolved: without it
    # py-solc-x tries to download the pinned compiler from a mirror that no
    # longer exists, and the retry dies for a reason unrelated to the code.
    result = run(cmd, cwd=repo, timeout=timeout_per_target * 2, env=env)
    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "mythril-project", combined)

    findings = _parse_mythril_json(result.stdout)
    err = _mythril_fatal_error(result.stdout)
    fatal = [f"whole-project compile: {err}"] if err and not findings else []
    unfinished = result_skip_reason(result)
    incomplete = (
        [f"whole project: {unfinished}"] if unfinished and not findings else []
    )
    _log(f"mythril (whole project): {len(findings)} findings"
         + (f", failed: {err[:80]}" if err else ""))
    return result, findings, fatal, solc_notes, [], incomplete


#: Path segments that mark the start of the RULE's own identity. Everything to
#: their left in a `check_id` is where the rules happen to live on this machine.
_RULES_ROOT_SEGMENTS = ("semgrep-rules", "semgrep_rules", "rules")


def normalize_check_id(check_id: object) -> str:
    """A semgrep ``check_id`` with the local rules path stripped. Pure. (#3621)

    Run against a local ``--config`` directory, semgrep derives a rule id from
    the rules FILE PATH:
    ``/home/ik/audit-core/semgrep-rules/solidity/access-control/x.yaml``
    becomes ``home.ik.audit-core.semgrep-rules.solidity.access-control.x``.
    Both parsers stored that verbatim, `coverage_dashboard` copied it into the
    published dashboard, and `coverage.md` — handed to the client beside
    `report.md` — listed the operator's home directory and username 60 times.

    The redaction guard could not have caught it: ``_HOMEDIR_RE`` matches a
    SLASH-separated ``/home/<user>/``, and this shape has been flattened to dots
    with the leading slash already gone. Fixing it at the parser is both the
    cheapest place and the most useful one — the absolute prefix is noise in
    `static-analysis.json` too.
    """
    text = str(check_id or "").strip()
    if not text:
        return ""
    parts = text.split(".")
    for i in range(len(parts) - 1, -1, -1):
        if parts[i] in _RULES_ROOT_SEGMENTS:
            tail = parts[i + 1:]
            return ".".join(tail) if tail else text
    return text


def _run_mythril_targets(
    repo: Path,
    targets: list[str],
    settings: Path | None,
    *,
    output_dir: Path | None,
    timeout_per_target: int,
) -> tuple[object, list[StaticAnalysisFinding], list[str], list[str], list[str],
           list[str]]:
    """Analyse each target: ``(worst, findings, fatal, solc_notes, empty,
    incomplete)``."""
    all_findings: list[StaticAnalysisFinding] = []
    worst = None
    fatal: list[str] = []
    empty: list[str] = []
    incomplete: list[str] = []
    solc_notes: list[str] = []
    # Read once: it is a per-project fact, not a per-file one.
    project_pin = _project_solc_pin(repo)
    for sol in targets:
        cmd = ["myth", "analyze", sol,
               "--execution-timeout", str(mythril_execution_timeout(timeout_per_target)),
               "--solver-timeout", "60", "-o", "json"]
        # Without the project's remappings solc cannot resolve a single
        # dependency import, so every target dies at ParserError before any
        # analysis happens. (#3311)
        if settings is not None:
            cmd += ["--solc-json", str(settings)]
        # Pin solc to the source pragma, or mythril compiles with its default
        # and aborts on any target that is not on that exact version. (#3306)
        #
        # Pinning alone is not enough: when py-solc-x has no binary for the
        # pinned version it *downloads* one, from a mirror that no longer
        # resolves. Every target then died in urllib3 with a name-resolution
        # error and the analyzer reported zero findings for a reason that had
        # nothing to do with the code. Stage a locally installed solc into
        # py-solc-x's directory first, and only pin when one is available; a
        # version this host does not have degrades to mythril's default
        # compiler with the reason recorded, which is a narrower loss than
        # failing every target. (#3311)
        solv = _resolve_solc_pin(repo / sol, project_pin=project_pin)
        env = None
        if solv:
            solcx_dir, why = ensure_solcx_version(solv)
            if solcx_dir is not None:
                cmd += ["--solv", solv]
                env = {SOLCX_BINARY_PATH_VAR: str(solcx_dir)}
            else:
                if why not in solc_notes:
                    solc_notes.append(why)
                _log(f"mythril: not pinning solc {solv} for {sol}: {why}")
        _log(f"myth analyze {sol}" + (f" --solv {solv}" if env else ""))
        result = run(cmd, cwd=repo, timeout=timeout_per_target, env=env)
        worst = _worst_result(worst, result)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_name = Path(sol).stem
        save_raw(output_dir, f"mythril-{safe_name}", combined)

        err = _mythril_fatal_error(result.stdout)
        # A target the process never finished — the 600s wall clock, an OOM
        # kill, a segfault — reported NOTHING, so mythril has no error JSON to
        # parse and `err` is empty. It was therefore counted among the analysed
        # targets, and `analysedTargets: 10 of 10` was written for a run where
        # one file was never symbolically executed at all: the exact
        # attempts-as-successes overstatement #3416 removed from the compile
        # path, still live on the timeout path. Tracked separately from `fatal`
        # because `fatal` also triggers the whole-project compile retry, and
        # re-running the whole project cannot fix a wall clock — it doubles it.
        # (#3692)
        unfinished = result_skip_reason(result)
        if unfinished:
            _log(f"mythril: {sol} DID NOT FINISH: {unfinished}")
            incomplete.append(f"{sol}: {unfinished}")
        elif err and _MYTHRIL_NO_CONTRACT in err:
            _log(f"mythril: {sol} holds no analysable contract, skipping")
            empty.append(sol)
        elif err:
            _log(f"mythril: {sol} FAILED: {err[:120]}")
            fatal.append(f"{sol}: {err}")

        all_findings.extend(_parse_mythril_json(result.stdout))

    return worst, all_findings, fatal, solc_notes, empty, incomplete


def _mythril_result(
    worst: object,
    all_findings: list[StaticAnalysisFinding],
    fatal: list[str],
    solc_notes: list[str],
    *,
    targets: list[str],
    ordered: list[str],
    limitation: str,
    empty: list[str] | None = None,
    unanalysable: list[str] | None = None,
    incomplete: list[str] | None = None,
) -> StaticAnalysisRun:
    """Fold the per-target outcomes into one :class:`StaticAnalysisRun`."""
    empty = empty or []
    unanalysable = unanalysable or []
    incomplete = incomplete or []
    # Successes, not attempts. `analysedTargets: 6` / `totalTargets: 6` was
    # reported while 5 of the 6 failed to compile, so any consumer computing
    # coverage from the ratio read 100% for a pass that decided nothing. A
    # target that never compiled was not analysed. (#3416)
    failed_names = {f.split(":", 1)[0].strip() for f in fatal}
    # A target the process never finished was not analysed either, for the same
    # reason a target that never compiled was not: it produced no verdict. (#3692)
    unfinished_names = {f.split(":", 1)[0].strip() for f in incomplete}
    analysed = [
        t for t in targets
        if t not in set(empty)
        and t not in failed_names
        and t not in unfinished_names
    ]
    analysable = [t for t in targets if t not in set(empty)]
    _log(f"mythril: {len(all_findings)} findings across {len(analysed)} files")

    meta = _run_meta(worst, parsed_ok=bool(all_findings), raw_name="mythril-*")
    if empty:
        # Stated, not silent: a reader still needs to know these files were
        # never symbolically executed — just that it was vacuity, not failure.
        limitation = (limitation + " | " if limitation else "") + (
            f"{len(empty)} of {len(targets)} target(s) hold no analysable "
            f"contract (interface/abstract only), so mythril skipped them: "
            + ", ".join(empty[:8]) + (", …" if len(empty) > 8 else "")
        )
    if incomplete:
        # Named, because "mythril found nothing here" and "mythril never got
        # here" are different claims and only one of them is coverage. (#3692)
        limitation = (limitation + " | " if limitation else "") + (
            f"{len(incomplete)} of {len(analysable)} analysable target(s) did "
            f"not finish, so absence of findings in them is UNKNOWN, not clean: "
            + "; ".join(incomplete[:8]) + (" …" if len(incomplete) > 8 else "")
        )
    if solc_notes:
        limitation = (limitation + " | " if limitation else "") + (
            "compiler not pinned to the source pragma on some targets: "
            + "; ".join(solc_notes[:3])
        )
    if unanalysable:
        # Recorded rather than silently absent, so the target count reconciles.
        limitation = (limitation + " | " if limitation else "") + (
            f"{len(unanalysable)} file(s) declare no contract, so they have no "
            f"deployable bytecode and were not analysable: "
            + ", ".join(unanalysable[:8])
            + (", …" if len(unanalysable) > 8 else "")
        )
    # A target mythril could not even compile analysed nothing. Without this the
    # run lands as status "ok" with zero findings — a hard failure filed as a
    # clean pass, which is worse than an error because nothing downstream can
    # tell it from a genuinely clean contract. (#3306)
    #
    # `>= len(analysable)`, not `fatal and not all_findings`: one crashed target
    # among six that completed is a coverage gap, not a broken run, and flipping
    # the whole pass to `error` on it made "6 clean analyses plus 1 unanalysable
    # stub" indistinguishable from "mythril did not work". Zero findings across
    # six healthy targets is a legitimate result. (#3477)
    if fatal and not all_findings and len(fatal) >= len(analysable):
        meta["status"] = "error"
        meta["error"] = (
            f"mythril failed on all {len(analysable)} analysable target(s) and "
            f"produced no findings. This is UNKNOWN, not clean: "
            + "; ".join(fatal[:3]) + (" …" if len(fatal) > 3 else "")
        )
    elif fatal:
        limitation = (limitation + " | " if limitation else "") + (
            f"mythril failed on {len(fatal)} of {len(analysable)} analysable "
            f"target(s); "
            f"absence of findings in those files is UNKNOWN, not clean: "
            + "; ".join(f.split(":")[0] for f in fatal[:8])
        )

    return StaticAnalysisRun(
        # myth returns non-zero when it detects issues; a run that produced
        # findings is not a tool failure. A genuine crash exits non-zero with no
        # parseable output and still records as an error (#1654).
        **meta,
        tool="mythril",
        command="myth analyze <contracts>",
        pathFilters=[],
        findings=all_findings,
        coverageLimitation=limitation,
        # What was actually symbolically executed — counting the interface-only
        # files here would overstate the coverage the pass really achieved.
        analysedTargets=len(analysed),
        totalTargets=len(ordered),
    )


# ── semgrep ────────────────────────────────────────────────────────────────

def _parse_semgrep_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse semgrep --json output."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings
    if not isinstance(data, dict):
        return findings

    for r in data.get("results") or []:
        if not isinstance(r, dict):
            continue
        extra = _as_dict(r.get("extra"))
        raw_sev = extra.get("severity", "")
        findings.append(StaticAnalysisFinding(
            # Not verbatim: a local `--config` run flattens the rules PATH into
            # the id, and it reaches the published coverage dashboard. (#3621)
            detector=normalize_check_id(r.get("check_id")),
            severity=_normalize_severity("semgrep", raw_sev),
            rawSeverity=raw_sev,
            file=r.get("path", ""),
            line=_as_dict(r.get("start")).get("line", 0),
            description=_as_str(extra.get("message"))[:500],
            confidence="",
        ))
    return findings


def run_semgrep(
    repo: Path,
    *,
    output_dir: Path | None = None,
    scope: dict | None = None,
) -> StaticAnalysisRun:
    """Run ``semgrep --config p/smart-contracts --json`` and parse findings."""
    cmd = ["semgrep", "--config", "p/smart-contracts", "--json"]
    cmd += _generated_exclude_args(scope)
    cmd += ["."]

    _log("semgrep --config p/smart-contracts")
    result = run(cmd, cwd=repo, env=semgrep_env())

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "semgrep", combined)

    findings = _parse_semgrep_json(result.stdout)
    _log(f"semgrep: {len(findings)} findings")

    return StaticAnalysisRun(
        **_run_meta(result, parsed_ok=bool(findings)),
        tool="semgrep",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── 4naly3er ───────────────────────────────────────────────────────────────

# 4naly3er's `analyze.ts` emits each issue as
#     ### <a name="NC-1"></a>[NC-1] <title>
# and this matched only a bare ``## [NC-1] <title>``, which the tool has never
# written — so every real report parsed to zero findings while the unit tests
# passed against a sample invented in the same shape as the regex. Accept the
# anchored form the generator actually produces, and stay lenient about the
# heading depth and the anchor so an older report still parses.
_ANALYSER_SEV_RE = re.compile(
    r"^#{2,4}[ \t]+(?:<a\s+name=\"[^\"]*\"></a>[ \t]*)?"
    r"\[(?P<tag>[A-Z]+)-(?P<num>\d+)\][ \t]+(?P<title>.+)$",
    re.MULTILINE,
)

# Instances are rendered as a fenced block per file:
#     ```solidity
#     File: contracts/Vault.sol
#
#     42: <source line>
# so the file name is a header for the line numbers that follow it, not a
# field repeated on each one. Both anchors must sit at column 0 — a wrapped
# snippet line is indented, and stripping first would let source that happens
# to start with ``<digits>:`` register as an instance.
_ANALYSER_FILE_RE = re.compile(r"^File:[ \t]*(?P<file>\S+\.sol)[ \t]*$")
_ANALYSER_SNIPPET_RE = re.compile(r"^(?P<line>\d+):[ \t]")

# Older/hand-written reports put the location on a bullet instead.
_ANALYSER_LOC_RE = re.compile(
    r"-\s+\*?\*?(?:Found in|File)?\*?\*?\s*`?(?P<file>[^\s`:]+\.sol)`?(?::(?P<line>\d+))?",
)

# `H` completes the set in 4naly3er's own `IssueTypes` enum. Without it a High
# fell through the `.get(tag, "Informational")` default and was filed as
# Informational — the one severity that must never be lost.
_ANALYSER_SEV_MAP: dict[str, str] = {
    "H": "High",
    "M": "Medium",
    "L": "Low",
    "NC": "Informational",
    "GAS": "Informational",
}


def _analyser_locations(body: str) -> list[tuple[str, int]]:
    """The ``(file, line)`` pairs named in one 4naly3er issue body."""
    found: list[tuple[str, int]] = []
    current_file = ""
    for raw in body.splitlines():
        file_match = _ANALYSER_FILE_RE.match(raw)
        if file_match:
            current_file = file_match.group("file")
            continue
        snippet_match = _ANALYSER_SNIPPET_RE.match(raw)
        if snippet_match and current_file:
            found.append((current_file, int(snippet_match.group("line"))))
            continue
        bullet_match = _ANALYSER_LOC_RE.match(raw.strip())
        if bullet_match:
            found.append((
                bullet_match.group("file"),
                int(bullet_match.group("line") or 0),
            ))
    return found


def _parse_4naly3er_md(raw: str) -> list[StaticAnalysisFinding]:
    """Parse 4naly3er markdown report into findings."""
    findings: list[StaticAnalysisFinding] = []
    sections = _ANALYSER_SEV_RE.split(raw)
    # sections: [pre, tag, num, title, body, tag, num, title, body, ...]
    i = 1
    while i + 3 <= len(sections):
        tag = sections[i]
        title = sections[i + 2]
        body = sections[i + 3] if i + 3 < len(sections) else ""
        # #1030 traceability: rawSeverity must carry 4naly3er's *native* section
        # tag (M / L / NC / GAS), not the already-canonicalized bucket.
        raw_sev = tag
        canon_sev = _normalize_severity("4naly3er", _ANALYSER_SEV_MAP.get(tag, "Informational"))
        detector = f"4naly3er-{tag}-{sections[i + 1]}"
        locations = _analyser_locations(body)
        for file_name, line_no in locations:
            findings.append(StaticAnalysisFinding(
                detector=detector,
                severity=canon_sev,
                rawSeverity=raw_sev,
                file=file_name,
                line=line_no,
                description=title.strip()[:500],
                confidence="",
            ))
        if not locations:
            findings.append(StaticAnalysisFinding(
                detector=detector,
                severity=canon_sev,
                rawSeverity=raw_sev,
                file="",
                line=0,
                description=title.strip()[:500],
                confidence="",
            ))
        i += 4
    return findings


def _write_scope_file(
    sol_files: list[str], output_dir: Path | None, name: str,
) -> Path | None:
    """A newline-separated scope file for a tool that accepts one. (#3415)

    4naly3er discovers its own sources when handed a bare directory, and on a
    Hardhat repo that discovery is `node_modules` — its reported `Scope:` list
    was entirely `node_modules/hardhat-deploy/**` and the target's own
    `contracts/*.sol` appeared nowhere. Had the run succeeded it would have
    reported on vendored dependency code as if it were the audit target: a prior
    engagement had 1213 of 3762 p3 findings originate in a vendored tree.
    `select_solidity_files` already produces the correct set, and
    `_detect_upgrade_model` already consumes it — the same source of truth should
    reach the external tools.
    """
    if not sol_files or output_dir is None:
        return None
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        path = output_dir / name
        path.write_text("\n".join(sol_files) + "\n")
    except OSError:
        return None
    return path


def _scope_was_reached(raw: str, sol_files: list[str]) -> str:
    """``""`` when the run's own output names an in-scope file, else why not.

    An invariant asserted after the fact: a run whose reported scope contains
    zero in-scope files is a failed run regardless of its exit code. Cheap to
    check, and it would have caught the `node_modules`-only scan without anyone
    reading a raw log. Withholds when the output names no path at all — that is
    a tool that does not report its scope, not a tool that scanned the wrong
    thing. (#3415)
    """
    if not sol_files or not raw:
        return ""
    mentioned = set(re.findall(r"[\w./-]+\.sol", raw))
    if not mentioned:
        return ""
    wanted = {Path(f).name for f in sol_files}
    if any(Path(m).name in wanted for m in mentioned):
        return ""
    vendored = sorted({m for m in mentioned if "node_modules" in m or "/lib/" in m})
    return (
        f"the run reported {len(mentioned)} source file(s) and none is in scope"
        + (f" (it scanned vendored code: {vendored[0]} …)" if vendored else "")
        + ". Its findings, had it produced any, would describe dependency code "
          "rather than the audit target"
    )


#: Where the 4naly3er checkout lives. audit-core's own installer clones it here
#: and puts a launcher on PATH that `cd`s into it (`scripts/
#: install-audit-toolchains.sh`), so this is the framework's own convention and
#: the only way back to the checkout from the PATH entry.
_4NALY3ER_HOME_ENV = "FOUR_NALY3ER_HOME"


def _4naly3er_home() -> Path | None:
    """The 4naly3er checkout, or ``None`` when it cannot be located."""
    candidates = []
    env = os.environ.get(_4NALY3ER_HOME_ENV, "").strip()
    if env:
        candidates.append(Path(env))
    candidates.append(Path.home() / ".local/lib/4naly3er")
    for cand in candidates:
        if (cand / "package.json").is_file():
            return cand
    return None


def _4naly3er_solc_corpus() -> list[tuple[int, int, int]]:
    """The solc releases 4naly3er can build an AST with, newest first.

    4naly3er does not shell out to ``solc``: ``src/compile.ts`` picks a compiler
    by ``require('solc-<version>')`` over the ``solc-*`` packages pinned in its
    own ``package.json``, so its reachable version set is whatever was vendored
    into ``node_modules`` at install time — currently 0.6.6 … 0.8.23, and no
    ``solc-0.8.24``-or-later package exists on npm to extend it.

    A file whose pragma no vendored release satisfies is silently never handed
    to a compiler at all: it matches no ``filteredSources`` batch, keeps
    ``ast: undefined``, and the first detector to reach it dies with
    ``TypeError: Cannot read properties of undefined (reading 'nodeType')`` —
    taking the whole root down, including the files that DID compile. Read the
    set so the caller can leave those files out rather than crash on them.
    (#3851)

    Returns ``[]`` when the checkout cannot be found, which the caller reads as
    "do not filter" — the pre-existing behaviour.
    """
    home = _4naly3er_home()
    if home is None:
        return []
    try:
        deps = json.loads((home / "package.json").read_text(errors="replace"))
    except (OSError, ValueError):
        return []
    names = {
        str(k) for k in (deps.get("dependencies") or {}) if str(k).startswith("solc-")
    }
    out: list[tuple[int, int, int]] = []
    for name in names:
        # Pinned but never installed is not usable: `require` would throw and
        # reject the compile promise. Take the intersection with node_modules.
        if not (home / "node_modules" / name).is_dir():
            continue
        parts = name[len("solc-"):].split(".")
        if len(parts) != 3 or not all(p.isdigit() for p in parts):
            continue
        out.append((int(parts[0]), int(parts[1]), int(parts[2])))
    return sorted(out, reverse=True)


def _4naly3er_compilable(
    repo: Path, sol_files: list[str],
) -> tuple[list[str], list[str]]:
    """Split *sol_files* into (analysable, out-of-corpus) by their own pragma.

    Every ``pragma solidity`` line in a file has to be satisfied by ONE vendored
    release, the same rule :func:`slither_solcs_select_args` applies — a flat
    file carrying an inlined dependency header states several. (#3851)
    """
    from audit_core.foundry_env import PRAGMA_RE
    from audit_core.phases.p5_dynamic_analysis.smtchecker import pragma_allows

    corpus = _4naly3er_solc_corpus()
    if not corpus:
        return list(sol_files), []
    keep: list[str] = []
    drop: list[str] = []
    for rel in sol_files:
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            keep.append(rel)
            continue
        specs = [s.strip() for s in PRAGMA_RE.findall(text)]
        if not specs or any(
            all(pragma_allows(spec, cand) for spec in specs) for cand in corpus
        ):
            keep.append(rel)
        else:
            drop.append(rel)
    return keep, drop


def _stage_4naly3er_base(repo: Path) -> Path | None:
    """A throwaway basePath that mirrors *repo* and resolves its imports.

    4naly3er resolves every import itself, in ``src/compile.ts::findImports``,
    against three roots under the basePath it was given:
    ``<basePath>/node_modules/<import>``, then the remappings in
    ``<basePath>/remappings.txt``, then a plain relative path. It never reads
    ``foundry.toml``. A Foundry project that declares its remappings there (or
    leaves ``forge`` to derive them from ``lib/``) and ships no
    ``remappings.txt`` — which is most of them — therefore misses on every
    remapped import, ``findImports`` returns ``undefined``, and solc's import
    callback dies with ``TypeError: Cannot read properties of undefined
    (reading 'contents')``, killing the root. (#3851)

    audit-core already knows the right answer: :func:`project_remappings` is the
    same set ``forge`` compiles under, nested entries included. The blocker was
    only that handing it over meant writing a ``remappings.txt`` into the
    audited tree, and the audited tree is read-only evidence. So the mapping is
    expressed **out of tree**, as a symlink farm under a temp basePath:

    * every top-level entry of *repo* is symlinked in, so the scope file's
      root-relative paths still resolve (``main`` checks ``existsSync`` on each)
      and so do direct-path and climbing-relative imports (``lib/
      WitnessUtils.sol``);
    * each remapping becomes ``node_modules/<prefix> -> <absolute target>``,
      which is resolution root **one** and therefore hit before the
      ``remappings.txt`` branch is ever reached.

    A symlink farm rather than a generated ``remappings.txt``, because that
    branch is not safe to feed: it applies every line as an unanchored
    ``String.replace`` to a path it has ALREADY rewritten, and keeps the
    mutation. On citrea's token-bridge, ``@openzeppelin/contracts/`` correctly
    became ``…/lib/openzeppelin-contracts-upgradeable/lib/
    openzeppelin-contracts/contracts/…`` and the later
    ``openzeppelin-contracts/=…`` line then matched inside that absolute path
    and spliced a second absolute path into the middle of it. Root one does no
    string surgery at all.

    Returns the temp basePath, or ``None`` when it cannot be built — the caller
    then runs against *repo* itself, as before.
    """
    repo = Path(repo).resolve()
    base = Path(tempfile.mkdtemp(prefix="4naly3er-base-"))
    try:
        farm = base / "node_modules"
        farm.mkdir()
        # A repo that vendors its own node_modules keeps it: those links go in
        # first so a real package always wins over a synthesised one.
        real = repo / "node_modules"
        if real.is_dir():
            for entry in sorted(real.iterdir()):
                (farm / entry.name).symlink_to(entry)
        for entry in sorted(repo.iterdir()):
            if entry.name == "node_modules":
                continue
            (base / entry.name).symlink_to(entry)
        for mapping in project_remappings(repo):
            prefix, _, target = mapping.partition("=")
            prefix = prefix.strip().strip("/")
            if not prefix or not target.strip():
                continue
            link = farm / prefix
            if link.is_symlink() or link.exists():
                continue  # first writer wins, as in `project_remappings`
            try:
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(Path(target.strip()))
            except OSError:
                # A deeper prefix already occupies the parent as a symlink
                # (`foo/` then `foo/bar/`); the more general mapping stands.
                continue
    except OSError:
        shutil.rmtree(base, ignore_errors=True)
        return None
    return base


def run_4naly3er(
    repo: Path,
    sol_files: list[str] | None = None,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``4naly3er`` over the in-scope contracts and parse the markdown report.

    Two independent things stopped it deciding anything on a Foundry project,
    and each one takes down a whole root rather than a file:

    * its import resolution never reads ``foundry.toml``
      (:func:`_stage_4naly3er_base`); and
    * its compiler corpus is vendored and ends at 0.8.23, so a newer pragma
      leaves the file with no AST and the first detector to touch it crashes
      (:func:`_4naly3er_solc_corpus`).

    Both were live on citrea, whose three roots recorded ``0 of 3 completed``.
    (#3851)
    """
    in_scope = list(sol_files or [])
    analysable, out_of_corpus = _4naly3er_compilable(repo, in_scope)
    corpus = _4naly3er_solc_corpus()
    newest = ".".join(str(p) for p in corpus[0]) if corpus else ""
    if in_scope and not analysable:
        # Nothing to hand over. Say why in the tool's own terms, rather than
        # letting it crash on an undefined AST and filing a TypeError.
        ceiling = newest or "an unknown version"
        reason = (
            f"none of the {len(in_scope)} in-scope file(s) declare a pragma that "
            f"4naly3er's vendored solc corpus (up to {ceiling}) satisfies, so it "
            f"can build no AST for them. Those file(s) are UNDECIDED by this "
            f"tool rather than clean"
        )
        _log(f"4naly3er: {reason}")
        return StaticAnalysisRun(
            returnCode=None,
            status="skipped",
            error=reason,
            skippedReason=reason,
            coverageLimitation=reason,
            tool="4naly3er",
            command=f"4naly3er {repo}",
            pathFilters=[],
            findings=[],
        )

    scope_file = _write_scope_file(analysable, output_dir, "4naly3er-scope.txt")
    # The basePath is a staged mirror, not the repo — see
    # `_stage_4naly3er_base`. `command` records the logical invocation (as
    # run_wake does), because the mirror is a transparent stand-in for `repo`
    # and its temp path is gone by the time anyone reads the artefact.
    base = _stage_4naly3er_base(repo) or repo
    cmd = ["4naly3er", str(base)]
    if scope_file is not None:
        # 4naly3er takes an optional scope file as its second positional
        # argument, one path per line.
        cmd.append(str(scope_file))
    logical_cmd = " ".join(["4naly3er", str(repo)] + cmd[2:])

    _log("4naly3er")
    try:
        # cwd is the staged mirror, never the target: a hand-rolled launcher
        # that does not `cd` into its own checkout writes `report.md` into cwd,
        # and the audited tree is read-only evidence.
        result = run(cmd, cwd=base)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")

        # 4naly3er's own `main` ends in `fs.writeFileSync('report.md', …)` and
        # puts nothing but its scope list on stdout, so parsing the captured
        # streams alone found zero findings on every run that used an unwrapped
        # invocation — a clean 0-finding pass rather than a visible failure. The
        # launcher in the install hint redirects the report to stdout, but a
        # hand-rolled one (or a plain `yarn analyze`) will not, so fall back to
        # the report file that the tool is documented to write. `base` first: it
        # is this run's cwd, so a launcher that writes relative to cwd puts it
        # there, and it is read before the tree is removed below.
        for candidate in (base / "report.md", repo / "report.md",
                          Path.cwd() / "report.md"):
            if _ANALYSER_SEV_RE.search(combined):
                break
            try:
                if candidate.is_file():
                    report_md = candidate.read_text(errors="replace")
                    if _ANALYSER_SEV_RE.search(report_md):
                        combined = f"{combined}\n{report_md}"
                        break
            except OSError:
                continue
    finally:
        if base != repo:
            shutil.rmtree(base, ignore_errors=True)

    save_raw(output_dir, "4naly3er", combined)

    # Parse the combined stream: 4naly3er may write its markdown report to
    # stderr (or interleave it), so scanning only stdout can miss the report.
    findings = _parse_4naly3er_md(combined)
    _log(f"4naly3er: {len(findings)} findings")

    meta = _run_meta(result, parsed_ok=bool(findings))
    off_scope = _scope_was_reached(combined, analysable)
    if off_scope:
        _log(f"4naly3er: {off_scope}")
        meta["status"] = "error"
        meta["error"] = (meta["error"] + "; " if meta["error"] else "") + off_scope
        meta["skippedReason"] = off_scope
    if not corpus and not meta.get("coverageLimitation"):
        # The corpus is read off the 4naly3er CHECKOUT, which is unversioned
        # local state (`$FOUR_NALY3ER_HOME`, else audit-core's own installer
        # location). When it cannot be found, the pragma split above degrades to
        # "hand over everything" — the pre-#3851 behaviour — and a file the
        # vendored compilers cannot build silently takes the whole root down
        # with "reading 'nodeType'". Say that here, or the row shows a bare
        # TypeError and the next reader re-derives the whole diagnosis. A fix
        # whose degradation is invisible is not a durable fix. (#3851)
        meta["coverageLimitation"] = (
            f"4naly3er's checkout could not be located (${_4NALY3ER_HOME_ENV} "
            f"unset and ~/.local/lib/4naly3er absent), so the solc releases it "
            f"can load are unknown and no pragma filter was applied. If this "
            f"row also carries a 'nodeType' TypeError, that is a file whose "
            f"pragma no vendored compiler satisfies, not a defect in the "
            f"contract: the root is UNDECIDED, not clean"
        )
    if out_of_corpus and not meta.get("coverageLimitation"):
        # Partial coverage is still coverage — but it is not a clean root.
        meta["coverageLimitation"] = (
            f"{len(out_of_corpus)} of {len(in_scope)} in-scope file(s) were not "
            f"handed to 4naly3er: their pragma is outside its vendored solc "
            f"corpus (up to {newest or 'an unknown version'}), which builds no "
            f"AST for them and crashes the whole root if they are included. "
            f"UNDECIDED, not clean: "
            + ", ".join(out_of_corpus[:8])
        )
    return StaticAnalysisRun(
        **meta,
        tool="4naly3er",
        command=logical_cmd,
        pathFilters=analysable,
        findings=findings,
    )


# ── c4udit ─────────────────────────────────────────────────────────────────

_C4UDIT_LINE_RE = re.compile(
    r"^\s*\[(?P<sev>GAS|NC|LOW)\]\s+(?P<file>[^\s:]+):(?P<line>\d+)\s+(?P<desc>.+)$",
    re.MULTILINE,
)

_C4UDIT_SEV_MAP: dict[str, str] = {
    "LOW": "Low",
    "NC": "Informational",
    "GAS": "Informational",
}

#: The format c4udit ACTUALLY prints. Its report is not a stream of tagged
#: lines: it is an `Issues found:` section of c4-common-issues code headers,
#: each governing an indented block of instances, and the instance rows use
#: `::` between file and line and ` => ` before the offending source::
#:
#:     Issues found:
#:      G001:
#:       contracts/Timestamp.sol::366 => for (uint256 i = 0; i < howMany; i++) {
#:
#: `_C4UDIT_LINE_RE` above wants `[GAS] path:123 description` and matches none
#: of it — wrong severity form (a bare `G001:` header, not a bracketed inline
#: tag), wrong separator (`::`, not `:`) and a description behind ` => `. So a
#: 10.5 KB report full of hits parsed to zero and the wrapper logged
#: `c4udit: 0 findings` with `status: ok`: the only one of the nine analyzers
#: whose failure on this target was indistinguishable from a clean scan. Same
#: class as the taint_scan slither-data-dependency parser that matched a format
#: slither never emits. The bracketed form is kept below in case some build
#: emits it. (#3734)
_C4UDIT_BLOCK_HEAD_RE = re.compile(r"^\s*(?P<code>[A-Z]\d{3}):\s*$")
_C4UDIT_INSTANCE_RE = re.compile(
    r"^\s+(?P<file>\S+)::(?P<line>\d+)\s*=>\s?(?P<code_line>.*)$"
)

#: c4-common-issues namespaces its codes by first letter: `G` gas optimization,
#: `N` non-critical, `L` low risk. `M`/`H` are not in the catalogue c4udit
#: implements but cost nothing to honour, and an unknown letter falls through to
#: Informational rather than being dropped.
_C4UDIT_CODE_SEV: dict[str, str] = {
    "G": "Informational",
    "N": "Informational",
    "L": "Low",
    "M": "Medium",
    "H": "High",
}


def _parse_c4udit_text(raw: str) -> list[StaticAnalysisFinding]:
    """Parse c4udit text output into findings."""
    findings: list[StaticAnalysisFinding] = []

    # The real grammar: a code header line, then its indented instance rows.
    code = ""
    for line in raw.splitlines():
        head = _C4UDIT_BLOCK_HEAD_RE.match(line)
        if head:
            code = head.group("code")
            continue
        if not code:
            continue
        inst = _C4UDIT_INSTANCE_RE.match(line)
        if not inst:
            # A blank line ends the block; anything else non-indented does too.
            if not line.strip():
                code = ""
            continue
        canon_sev = _C4UDIT_CODE_SEV.get(code[0], "Informational")
        # The plain-text report carries no issue title, only the offending
        # source line, so the code is kept in the description as well as in the
        # detector: a reader of `description` alone would otherwise see a bare
        # `for (uint256 i = 0; …)` with nothing saying what is wrong with it.
        snippet = inst.group("code_line").strip()
        findings.append(StaticAnalysisFinding(
            detector=f"c4udit-{code}",
            severity=_normalize_severity("c4udit", canon_sev),
            # #1030 traceability: keep c4udit's native code, not the bucket.
            rawSeverity=code,
            file=inst.group("file"),
            line=int(inst.group("line")),
            description=(f"{code}: {snippet}" if snippet else code)[:500],
            confidence="",
        ))

    for m in _C4UDIT_LINE_RE.finditer(raw):
        native_sev = m.group("sev")  # c4udit native tag: GAS / NC / LOW
        canon_sev = _C4UDIT_SEV_MAP.get(native_sev, "Informational")
        findings.append(StaticAnalysisFinding(
            detector=f"c4udit-{native_sev.lower()}",
            severity=_normalize_severity("c4udit", canon_sev),
            # #1030 traceability: keep c4udit's native label, not the bucket.
            rawSeverity=native_sev,
            file=m.group("file"),
            line=int(m.group("line")),
            description=m.group("desc").strip()[:500],
            confidence="",
        ))
    return findings


def run_c4udit(
    repo: Path,
    sol_files: list[str] | None = None,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``c4udit`` and parse findings.

    The last wrapper with no scope. It was handed the repo root and walked
    everything — `lib/`, `node_modules/`, the pipeline's own generated trees —
    and reported `pathFilters: []` by construction, so nothing in the artefact
    said the findings included vendored dependency code. Every sibling analyzer
    has taken the `sol_scope` file list since #3478/#3479; this one did not.
    c4udit accepts explicit paths, so the in-scope list is passed directly and
    `pathFilters` records what was applied. (#3587)
    """
    targets = [f for f in (sol_files or []) if f]
    cmd = ["c4udit", *(targets or [str(repo)])]

    _log(f"c4udit ({len(targets) or 'whole tree'})")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "c4udit", combined)

    findings = _parse_c4udit_text(combined)
    _log(f"c4udit: {len(findings)} findings")

    row = StaticAnalysisRun(
        **_run_meta(result, parsed_ok=bool(findings)),
        tool="c4udit",
        command=" ".join(cmd[:4] + (["..."] if len(cmd) > 4 else [])),
        pathFilters=["<sol_scope in-scope file list>"] if targets else [],
        findings=findings,
    )
    if not targets:
        row.coverageLimitation = (
            "c4udit was handed the repo root with no in-scope file list, so it "
            "walked every .sol in the tree including vendored dependencies. "
            "Findings may not be about the audited code"
        )
    return row


# ── pyrometer ──────────────────────────────────────────────────────────────

_PYRO_LINE_RE = re.compile(
    r"(?P<severity>warn|error|info)\s*[:\[]\s*(?P<file>[^\s:]+\.sol):(?P<line>\d+)",
    re.IGNORECASE,
)

#: How many contracts pyrometer is given. Whole-program range analysis is slow.
_PYROMETER_TARGET_CAP = 20

_PYRO_SEV_MAP: dict[str, str] = {
    "error": "High",
    "warn": "Medium",
    "info": "Low",
}


#: Any ANSI CSI / SGR escape. pyrometer wraps EVERY character in colour codes,
#: so the severity token and the file path never sit adjacent in the raw bytes.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

#: pyrometer's box-drawing location line: `╭─[/abs/path/File.sol:29:90]`.
_PYRO_BOX_LOC_RE = re.compile(r"[╭├]\s*─*\s*\[([^\]\s]+\.sol):(\d+)(?::\d+)?\]")

#: The severity header that precedes it, on its OWN line.
_PYRO_HEADER_RE = re.compile(
    r"^\s*(Error|Warning|Warn|Info)\s*:\s*(.*)$", re.IGNORECASE | re.MULTILINE)

#: Header word to the native severity `_PYRO_SEV_MAP` is keyed on. This was
#: `sev.lower().rstrip("ing")`, and `rstrip` takes a character SET, not a
#: suffix: `"warning"` lost its trailing `g`, `n`, `i` AND `n` and came back
#: `"war"`, which is in neither map, so every pyrometer warning was filed as
#: Low. An explicit table cannot mis-strip. (#3645)
_PYRO_NATIVE: dict[str, str] = {
    "error": "error", "warning": "warn", "warn": "warn", "info": "info",
}

#: pyrometer dying in its own Rust rather than finishing an analysis.
#:
#: A panic is NOT a parse failure and must not be reported as one. The two
#: sites it fires from on a real target are `primitive-types`' width assertion
#: and `crates/graph/src/nodes/func_ty.rs`' `expect("Unnamed function")`, both
#: upstream bugs audit-core cannot fix; what audit-core owes the reader is the
#: right *name* for what happened, and which targets it happened to. (#3737)
_PYRO_PANIC_RE = re.compile(r"thread '[^']*'[^\n]*panicked at ")

#: pyrometer telling us its own analysis failed, while still exiting 0.
#:
#: The literal was `This is a bug\.` — a string pyrometer does not emit. Its
#: actual wording is "This is potentially a bug." (and "…, but more likely a
#: variable name is mistyped."), so the guard matched 0 times in 40,873 lines
#: of crash output and every escalation below it was dead code. (#3645)
_PYRO_INTERNAL_ERROR_RE = re.compile(
    r"This is (?:potentially )?a bug", re.IGNORECASE)


def parse_pyrometer_box(raw: str) -> list[StaticAnalysisFinding]:
    """Parse pyrometer's ANSI box-drawing diagnostics. Pure. (#3588)

    `_PYRO_LINE_RE` expects `error: path.sol:29` on one line. pyrometer emits
    the severity and the location on DIFFERENT lines, with every character
    individually wrapped in colour escapes, so that pattern cannot match its
    output under any input — 900 KB of diagnostics parsed to zero findings and
    the row read `status: ok, findings: []`. This is the same failure already
    found and fixed for wake ("the old text parser did not understand wake 4.x's
    box-drawing output"); pyrometer was left on the text parser.

    Strip ANSI first, then group the location lines under the severity header
    that precedes them: **one finding per diagnostic, not per rendered row**.

    That grouping is the #3645 fix and it is the whole difference between a
    signal and 1816 copies of one string. A pyrometer diagnostic renders as a
    header followed by however many location boxes it needs to point at every
    span it involves, and the old loop emitted one `StaticAnalysisFinding` per
    box. Two crashes on a 476-line contract rendered 1944 boxes, of which 1816
    survived scope filtering — 67% of the entire phase's output, one identical
    description filed at High on 1816 distinct lines of the audited code.

    A diagnostic whose subject is pyrometer ITSELF ("Graph IR Error: … This is
    potentially a bug") is dropped rather than severity-mapped. `_PYRO_SEV_MAP`
    grades a native `error` as High, and pyrometer prints its own crashes under
    the `Error:` header, so a tool-health signal was being reported as a
    property of the contract. A run that crashed decided nothing about the
    target; `run_pyrometer` escalates the row instead.
    """
    text = _ANSI_RE.sub("", raw or "")
    headers = [(m.start(), m.group(1), m.group(2).strip())
               for m in _PYRO_HEADER_RE.finditer(text)]
    locs = [(m.start(), m.group(1), int(m.group(2)))
            for m in _PYRO_BOX_LOC_RE.finditer(text)]

    #: Location rows bucketed by the index of the nearest preceding header
    #: (`-1` for rows that precede every header — a layout we have not seen,
    #: kept as one generic finding rather than dropped).
    groups: dict[int, list[tuple[int, str, int]]] = {}
    for loc in locs:
        idx = -1
        for i, (pos, _sev, _msg) in enumerate(headers):
            if pos < loc[0]:
                idx = i
            else:
                break
        groups.setdefault(idx, []).append(loc)

    out: list[StaticAnalysisFinding] = []
    for idx in sorted(groups):
        spans = groups[idx]
        native, desc = "info", ""
        if idx >= 0:
            _pos, sev, desc = headers[idx]
            native = _PYRO_NATIVE.get(sev.lower(), "info")
        if _PYRO_INTERNAL_ERROR_RE.search(desc):
            continue
        canon = _PYRO_SEV_MAP.get(native, "Low")
        _start, file, line = spans[0]
        text_ = desc or "pyrometer diagnostic"
        if len(spans) > 1:
            text_ += f" (spans {len(spans)} locations)"
        out.append(StaticAnalysisFinding(
            detector="pyrometer",
            severity=_normalize_severity("pyrometer", canon),
            rawSeverity=native,
            file=file,
            line=line,
            description=text_,
        ))
    return out


def _parse_pyrometer_text(raw: str) -> list[StaticAnalysisFinding]:
    """Parse pyrometer text output into findings."""
    findings: list[StaticAnalysisFinding] = list(parse_pyrometer_box(raw))
    for m in _PYRO_LINE_RE.finditer(raw):
        # Get description from the rest of the line. `find` returns -1 on the
        # last line of an unterminated buffer, and the old `end > start` guard
        # then threw the description away and filed the generic placeholder —
        # so whether a real finding kept its text depended on nothing but a
        # trailing newline. Clamp to end-of-buffer instead. (#2716)
        start = m.end()
        end = raw.find("\n", start)
        if end == -1:
            end = len(raw)
        desc = raw[start:end].strip(" :-")
        native_sev = m.group("severity")  # pyrometer native: warn / error / info
        canon_sev = _PYRO_SEV_MAP.get(native_sev.lower(), "Low")
        findings.append(StaticAnalysisFinding(
            detector="pyrometer",
            severity=_normalize_severity("pyrometer", canon_sev),
            # #1030 traceability: keep pyrometer's native label, not the bucket.
            rawSeverity=native_sev,
            file=m.group("file"),
            line=int(m.group("line")),
            description=desc[:500] if desc else "range analysis finding",
            confidence="",
        ))
    return findings


#: A non-relative Solidity import — ``@openzeppelin/…``, ``solmate/…`` — i.e.
#: one that only resolves through a remapping.
_BARE_IMPORT_RE = re.compile(
    r"""^\s*import\s+[^;]*?["'](?P<path>[^"'.][^"']*)["']""",
    re.MULTILINE,
)


def _has_bare_imports(repo: Path, sol_files: list[str]) -> bool:
    """Whether any of *sol_files* imports through a remapping prefix."""
    return bool(_bare_import_examples(repo, sol_files, limit=1))


def _bare_import_examples(
    repo: Path, sol_files: list[str], limit: int = 4,
) -> list[str]:
    """The non-relative import paths in *sol_files*, up to *limit*. (#3515)

    Evidence rather than an assertion: a remappings diagnosis that cannot name
    one prefixed import is provably wrong, and the message that carries the
    examples is checkable by the operator in one grep.
    """
    seen: list[str] = []
    for rel in sol_files:
        try:
            text = (repo / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _BARE_IMPORT_RE.finditer(text):
            path = m.group("path")
            if path not in seen:
                seen.append(path)
            if len(seen) >= limit:
                return seen
    return seen


def _absolutise_remappings(repo: Path, lines: Iterable[str]) -> list[str]:
    """Rewrite ``prefix=target`` remappings so *target* is an absolute path.

    pyrometer resolves a remapping's target relative to **the remappings file's
    own directory**, not the project root, so handing it a file written
    anywhere but the repo root silently pointed every dependency at a path that
    does not exist. Absolute targets make the file's location irrelevant, which
    is what lets it live in a temporary directory instead of being written into
    the target repo. The trailing slash is load-bearing (``@openzeppelin/`` is a
    directory prefix), and both ``Path`` and ``normpath`` strip it. (#3311)
    """
    out: list[str] = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        prefix, target = line.split("=", 1)
        if not target:
            continue
        slash = "/" if target.endswith("/") else ""
        absolute = os.path.normpath(os.path.join(str(repo), target)) + slash
        out.append(f"{prefix}={absolute}")
    return out


def _pyrometer_remappings(repo: Path, workdir: Path) -> Path | None:
    """Write an absolute-path remappings file for pyrometer, or ``None``.

    Prefers the project's own ``remappings.txt``, then ``forge remappings``,
    which resolves foundry.toml's ``remappings`` key and the ``node_modules`` /
    ``lib`` layouts a bare file does not spell out.
    """
    sources: list[str] = []
    existing = repo / "remappings.txt"
    if existing.is_file():
        sources = existing.read_text(encoding="utf-8", errors="replace").splitlines()
    elif which("forge"):
        proc = run(["forge", "remappings"], cwd=repo, timeout=120)
        if proc.returncode == 0:
            sources = (proc.stdout or "").splitlines()
    mapped = _absolutise_remappings(repo, sources)
    if not mapped:
        return None
    path = workdir / "remappings.txt"
    path.write_text("\n".join(mapped) + "\n", encoding="utf-8")
    return path


def run_pyrometer(
    repo: Path,
    sol_files: list[str],
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``pyrometer`` on contracts and parse findings."""
    all_findings: list[StaticAnalysisFinding] = []
    worst = None
    # Ranked before the cap, the way mythril's already is. The 20 slots used to
    # be the first 20 in path-sorted order, so 13 of them were interfaces and
    # mocks while `MochiVault.sol` (375 lines, all the collateral custody and
    # debt math), `UniswapV2CSSR.sol` and `DutchAuctionLiquidator.sol` were
    # never given to the tool at all. (#3588, #3191)
    ranked = prioritise_targets(
        list(sol_files), output_dir=output_dir, repo=repo)
    targets = ranked[:_PYROMETER_TARGET_CAP]
    if not targets:
        # Distinguish "0 sources were collected" from "sources were collected
        # and their imports could not be resolved". Only the second warrants a
        # remappings message. (#3515)
        return _no_target_run(
            "pyrometer", "pyrometer <contracts>",
            "in-scope contracts (0 Solidity sources were collected, so nothing "
            "was analysed; this is UNKNOWN, not clean. Check scope.json inScope "
            "against the paths the sources actually live under)",
        )

    # `pyrometer` takes the source path as its sole positional argument —
    # `pyrometer [OPTIONS] <PATH>`. There is no `analyze` subcommand: passing
    # one made `analyze` bind to <PATH> and the real file land as an extra
    # positional, so every invocation died with "unexpected argument ... found"
    # and the tool contributed nothing while still being counted as a run.
    raw_total = 0
    internal_errors: list[str] = []
    # Per-target outcomes. The loop used to collapse to `_worst_result`, which
    # keeps the FIRST non-zero result and discards every other failure mode:
    # one target's panic masked a second target's 600s timeout, and would mask
    # an OOM kill exactly the same way. One field per outcome is what lets the
    # row say "25 completed, 10 panicked, 2 timed out" instead of one exit code
    # standing in for 37 independent runs. (#3737)
    panicked: list[str] = []
    killed: list[str] = []
    kill_reasons: list[str] = []
    completed: list[str] = []
    with tempfile.TemporaryDirectory(prefix="audit-core-pyrometer-") as tmp:
        remappings = _pyrometer_remappings(repo, Path(tmp))
        # pyrometer has no dependency resolution of its own: an unmapped
        # `@openzeppelin/…` import is looked up beside the importing file and
        # the process *panics* on the miss, taking every target with it. That
        # is a missing input, not a defect in the code under analysis, so say
        # so rather than filing 20 crashed runs as a failed analyzer. (#3311)
        # Name the imports that actually carry a prefix. The diagnosis used to
        # be issued without them, and on a target whose every import is a
        # `./`-relative local path it told the operator to add a remappings.txt
        # — which cannot help, because there is nothing to remap. An operator
        # following it writes an empty file, re-runs, sees the same message and
        # concludes the target is malformed. A skip with a WRONG cause costs
        # more time than a skip with no cause at all. (#3515)
        prefixed = _bare_import_examples(repo, targets)
        if remappings is None and prefixed:
            _log("pyrometer: no remappings for non-relative imports, skipping")
            return StaticAnalysisRun(
                returnCode=None,
                status="skipped",
                error="sources import through remapping prefixes but no "
                      "remappings could be resolved, and pyrometer panics on an "
                      "unresolvable import. The prefixed imports are: "
                      + ", ".join(prefixed)
                      + " (fix: add remappings.txt, or install foundry so "
                      "`forge remappings` can derive them)",
                tool="pyrometer",
                command="pyrometer -r <remappings> <contracts>",
                pathFilters=[],
                findings=[],
            )

        for sol in targets:
            cmd = ["pyrometer"]
            if remappings is not None:
                cmd += ["-r", str(remappings)]
            cmd.append(sol)
            _log(f"pyrometer {sol}")
            # pyrometer does whole-program range analysis and is genuinely slow
            # on a real contract; 120s killed it mid-analysis on every file once
            # the argv bug above was fixed and it actually started working.
            result = run(cmd, cwd=repo, timeout=600)
            worst = _worst_result(worst, result)

            combined = (result.stdout or "") + "\n" + (result.stderr or "")
            safe_name = Path(sol).stem
            save_raw(output_dir, f"pyrometer-{safe_name}", combined)

            raw_total += len(combined.strip())
            if _PYRO_INTERNAL_ERROR_RE.search(combined):
                internal_errors.append(sol)

            # A timeout or a signal death (an OOM kill is the one seen in the
            # wild here) is checked FIRST: `runner.run` stamps it, and a killed
            # child decided nothing whatever partial output it had flushed.
            kill = result_skip_reason(result)
            if kill:
                killed.append(sol)
                if kill not in kill_reasons:
                    kill_reasons.append(kill)
            elif _PYRO_PANIC_RE.search(combined):
                panicked.append(sol)
            elif not getattr(result, "returncode", 0):
                completed.append(sol)

            all_findings.extend(_parse_pyrometer_text(combined))

    _log(
        f"pyrometer: {len(all_findings)} findings across {len(targets)} files "
        f"({len(completed)} completed, {len(panicked)} panicked, "
        f"{len(killed)} killed)"
    )

    row = StaticAnalysisRun(
        **_run_meta(worst, raw_name="pyrometer-*"),
        tool="pyrometer",
        command="pyrometer -r <remappings> <contracts>",
        pathFilters=[],
        findings=all_findings,
        # Successes, not attempts. `phase_closure._row_partial` names pyrometer
        # as the producer that broke that contract — it reported `20 of 20` on
        # the run where it panicked, so a run that reached a verdict on none of
        # its targets claimed FULL coverage and could never be read as partial.
        # (#3416, #3737)
        analysedTargets=len(completed),
        totalTargets=len(sol_files),
    )
    limits: list[str] = []
    # Three independent silences used to stack into one clean-looking row: the
    # tool ran, hit an internal error, produced output the parser could not
    # read, on two thirds of a codebase it was never shown — and the artefact
    # said `status: ok, findings: [], coverageLimitation: ""`. (#3588)
    #
    # A fourth and a fifth were still stacking after that: a Rust panic and a
    # timeout/OOM kill both landed in the "parse failure" bucket below, so a
    # CRASH was reported as a defect in audit-core's parser and a KILL was not
    # reported at all. Name each cause and name the targets it cost, so the
    # reader can see which files pyrometer actually decided. (#3737)
    if panicked:
        row.status = "error"
        limits.append(
            f"pyrometer crashed (Rust panic, upstream) on {len(panicked)} of "
            f"{len(targets)} target(s); nothing was decided about them: "
            + ", ".join(panicked[:5]) + (" …" if len(panicked) > 5 else "")
        )
    if killed:
        row.status = "error"
        limits.append(
            f"{len(killed)} of {len(targets)} target(s) were killed before "
            f"deciding anything ({'; '.join(kill_reasons)}): "
            + ", ".join(killed[:5]) + (" …" if len(killed) > 5 else "")
        )
    if internal_errors:
        row.status = "error"
        internal_note = (
            f"pyrometer reported its own internal error ('This is a bug') on "
            f"{len(internal_errors)} of {len(targets)} target(s) while still "
            f"exiting 0, so absence of findings in those is UNKNOWN, not clean"
        )
        if not row.error:
            row.error = internal_note
        limits.append(internal_note)
    # A crashed or killed run is a parse failure only in the sense that there
    # was nothing to parse. Reporting both reads as two independent problems
    # and sends the reader looking for a parser bug that is not there. (#3645)
    if raw_total and not all_findings and not (
            internal_errors or panicked or killed):
        limits.append(
            f"pyrometer produced {raw_total} byte(s) of output and the parser "
            f"extracted 0 finding(s). That is a parse failure, not a clean run"
        )
    if completed and (panicked or killed):
        limits.append(
            f"pyrometer did complete on {len(completed)} of {len(targets)} "
            f"target(s), so this run is partly decided rather than UNDECIDED"
        )
    if len(targets) < len(sol_files):
        dropped = [f for f in sol_files if f not in set(targets)]
        limits.append(
            f"{len(targets)} of {len(sol_files)} in-scope file(s) were given "
            f"to the tool; {len(dropped)} not analysed (pyrometer target cap). "
            f"Absence of findings in those files is UNKNOWN, not clean: "
            + ", ".join(dropped[:5]) + (" …" if len(dropped) > 5 else "")
        )
    if limits and not row.coverageLimitation:
        row.coverageLimitation = "; ".join(limits)
    return row


# ── slitherin (extra slither detectors) ────────────────────────────────────

#: Pessimistic Security slitherin detector names this used to request.
#:
#: Kept only as documentation of the old behaviour: it is no longer sent to
#: slither. Four of these six names no longer exist upstream —
#: ``pess-readonly-reentrancy`` split into ``pess-balancer-…``/``pess-curve-…``,
#: ``pess-double-entry-token`` gained an ``-alert`` suffix, and
#: ``pess-reentrancy-via-modifier`` / ``pess-msg-value-loop`` were dropped. See
#: :func:`slitherin_detectors` for what runs now.
LEGACY_SLITHERIN_DETECTORS = (
    "pess-reentrancy-via-modifier",
    "pess-msg-value-loop",
    "pess-double-entry-token",
    "pess-unprotected-initialize",
    "pess-arbitrary-call",
    "pess-readonly-reentrancy",
)


def slitherin_detectors() -> tuple[str, ...]:
    """The slitherin detectors installed on this host.

    Enumerated from slither's own registry rather than hardcoded. A hardcoded
    wishlist fails *closed and silently*: slither validates every ``--detect``
    name before it compiles anything, so a single name the installed plugin no
    longer knows aborts the whole invocation with
    ``ValueError: <name> is not a detector``. The run then records zero findings
    and ``analysedTargets: null``, which is indistinguishable from a clean
    codebase. On a real audit that cost the single highest-value automated
    finding on the target (``pess-ecrecover`` on a hand-rolled ``ecrecover``
    quorum check) — and ``pess-ecrecover`` was not even in the wishlist, so
    curating the list by hand had narrowed the run twice over.

    Running the installed set instead also matches the phase-3 contract: run the
    full applicable detector surface, not a hand-picked few. The isolation this
    buys is unchanged — a crash inside one plugin detector still degrades only
    this run, never the builtin slither pass. (#3311)
    """
    return slither_plugin_detectors()


def run_slitherin(
    repo: Path,
    path_filters: list[str],
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run Slitherin detectors via ``slither --detect``."""
    # slitherin is a slither *plugin* (pip ``slitherin``), not a standalone
    # binary, and registers its extra detectors into slither through entry
    # points. slither being on PATH does NOT mean the plugin is installed —
    # and ``slither --detect pess-…`` without it makes slither error on unknown
    # detector names, which was then recorded as a *failed* tool rather than an
    # absent one. Detect the plugin and skip cleanly when it is not installed,
    # matching the graceful-degradation contract every other optional tool
    # follows. (#3xxx)
    if not _slitherin_available():
        _log("slitherin plugin not installed, skipping")
        return StaticAnalysisRun(
            returnCode=None,
            status="skipped",
            error="slitherin plugin not installed (install: pipx inject "
                  "slither-analyzer slitherin, or pip install slitherin)",
            tool="slitherin",
            command="slither --detect <slitherin detectors>",
            pathFilters=path_filters,
            findings=[],
        )
    detectors = slitherin_detectors()
    # The plugin is importable but slither's registry named none of its
    # detectors, so there is no valid --detect list to send. Guessing one is how
    # this failed before: an unknown name aborts slither before it compiles
    # anything, and the empty result reads as a clean codebase. Skip loudly
    # instead. (#3311)
    if not detectors:
        _log("slitherin installed but no pess-* detectors enumerated, skipping")
        return StaticAnalysisRun(
            returnCode=None,
            status="skipped",
            error="slitherin is installed but `slither --list-detectors-json` "
                  "named no pess-* detectors, so no detector list could be "
                  "built. This is UNKNOWN, not clean.",
            tool="slitherin",
            command="slither --detect <slitherin detectors>",
            pathFilters=path_filters,
            findings=[],
        )
    def _slitherin_cmd(names: tuple[str, ...]) -> list[str]:
        cmd = ["slither", ".", "--detect", ",".join(names)]
        cmd += _filter_paths_arg(path_filters, repo)
        cmd += ["--no-fail"]
        cmd += slither_compile_flags(repo)
        return cmd

    cmd = _slitherin_cmd(detectors)
    _log(f"slitherin ({len(detectors)} detectors)")
    result, raw_json = run_slither_json(
        cmd, repo, output_dir=output_dir, raw_name="slitherin",
    )
    findings = _parse_slither_json(raw_json)

    # slither runs every requested detector inside one loop, so an exception in
    # one of them propagates out and discards the results of all the others —
    # the run exits non-zero having reported nothing, which is indistinguishable
    # from a clean codebase. slitherin's ``pess-nft-approve-warning`` does
    # exactly this (``TypeError: 'LibraryCall' object is not subscriptable``).
    # Re-run detector by detector so a crash costs only the detector that
    # crashed, and name the casualties. (#3311)
    crashed: list[str] = []
    if result.returncode not in (0, None) and not findings:
        _log("slitherin aborted as a batch, isolating detectors one at a time")
        for name in detectors:
            one_result, one_json = run_slither_json(
                _slitherin_cmd((name,)),
                repo,
                output_dir=output_dir,
                raw_name=f"slitherin-{name}",
            )
            one_findings = _parse_slither_json(one_json)
            if one_result.returncode not in (0, None) and not one_findings:
                crashed.append(name)
                continue
            findings.extend(one_findings)
            result = one_result
        _log(
            f"slitherin isolation: {len(detectors) - len(crashed)} of "
            f"{len(detectors)} detectors ran, {len(crashed)} crashed"
        )

    meta = _run_meta(result, parsed_ok=bool(findings), raw_name="slitherin")
    # A partial run is not a clean run. Name the detectors that examined
    # nothing, so the zero they contributed is never read as an absence of bugs.
    coverage_limitation = (
        f"{len(crashed)} of {len(detectors)} slitherin detector(s) crashed and "
        f"examined nothing, so their zero findings are UNKNOWN, not clean: "
        f"{', '.join(crashed)}"
    ) if crashed else ""

    _log(f"slitherin: {len(findings)} findings")

    return StaticAnalysisRun(
        **meta,
        tool="slitherin",
        command=" ".join(cmd),
        pathFilters=path_filters,
        findings=findings,
        coverageLimitation=coverage_limitation,
    )


# ── olympix ────────────────────────────────────────────────────────────────


def _parse_olympix_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse olympix JSON output."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings
    if not isinstance(data, dict):
        return findings

    for item in data.get("findings") or []:
        if not isinstance(item, dict):
            continue
        raw_sev = item.get("severity", "")
        findings.append(StaticAnalysisFinding(
            detector=item.get("detector", ""),
            severity=_normalize_severity("olympix", raw_sev),
            rawSeverity=raw_sev,
            file=item.get("file", ""),
            line=item.get("line", 0),
            description=_as_str(item.get("description"))[:500],
            confidence=item.get("confidence", ""),
        ))
    return findings


def run_olympix(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``olympix analyze`` and parse JSON output."""
    json_path = (output_dir or repo) / "olympix.json"
    cmd = ["olympix", "analyze", ".", "--format", "json", "--output", str(json_path)]

    _log("olympix")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "olympix", combined)

    raw = ""
    if json_path.is_file():
        raw = json_path.read_text(errors="replace")
        save_raw(output_dir, "olympix-json", raw)

    findings = _parse_olympix_json(raw)
    _log(f"olympix: {len(findings)} findings")

    return StaticAnalysisRun(
        **_run_meta(result, parsed_ok=bool(findings)),
        tool="olympix",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── Soroban / Rust tool runners ───────────────────────────────────────────


def _parse_cargo_clippy_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse ``cargo clippy --message-format=json`` output (ndjson)."""
    findings: list[StaticAnalysisFinding] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(obj, dict) or obj.get("reason") != "compiler-message":
            continue
        msg = _as_dict(obj.get("message"))
        level = msg.get("level", "")
        if level not in ("warning", "error"):
            continue
        code = msg.get("code")
        detector = code.get("code", "") if isinstance(code, dict) else ""
        spans = [s for s in (msg.get("spans") or []) if isinstance(s, dict)]
        src_file = ""
        src_line = 0
        if spans:
            primary = next((s for s in spans if s.get("is_primary")), spans[0])
            src_file = primary.get("file_name", "")
            src_line = primary.get("line_start", 0)
        # `level` is clippy's native rustc diagnostic label (error / warning):
        # a warning is a lint (Low), an error is High. Keep the native label on
        # rawSeverity for #1030 traceability instead of a pre-mapped bucket.
        findings.append(StaticAnalysisFinding(
            detector=detector or f"clippy-{level}",
            severity=_normalize_severity("cargo-clippy", level),
            rawSeverity=level,
            file=src_file,
            line=src_line,
            description=_as_str(msg.get("message"))[:500],
            confidence="",
        ))
    return findings


def run_cargo_clippy(
    repo: Path,
    *,
    output_dir: Path | None = None,
    manifest_path: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``cargo clippy --message-format=json`` and parse findings."""
    # clippy only emits diagnostics for code it actually (re)compiles, so a warm
    # target/ cache makes a re-run report zero findings. Clean first to force a
    # full check. Best-effort — a failed clean must not abort the analysis.
    clean_cmd = ["cargo", "clean"]
    if manifest_path:
        clean_cmd.append(f"--manifest-path={manifest_path}")
    run(clean_cmd, cwd=repo, timeout=120)

    cmd = ["cargo", "clippy", "--message-format=json", "--", "-W", "clippy::all"]
    if manifest_path:
        cmd.insert(2, f"--manifest-path={manifest_path}")

    _log("cargo clippy")
    result = run(cmd, cwd=repo, timeout=300)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "cargo-clippy", combined)

    findings = _parse_cargo_clippy_json(result.stdout or "")
    _log(f"cargo clippy: {len(findings)} findings")

    return StaticAnalysisRun(
        **_run_meta(result, parsed_ok=bool(findings)),
        tool="cargo-clippy",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


def _parse_cargo_audit_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse ``cargo audit --json`` output."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings
    if not isinstance(data, dict):
        return findings

    vulns = _as_dict(data.get("vulnerabilities"))
    for v in vulns.get("list") or []:
        if not isinstance(v, dict):
            continue
        advisory = _as_dict(v.get("advisory"))
        pkg = _as_dict(v.get("package"))
        raw_sev = _as_str(advisory.get("severity"))
        sev = raw_sev.capitalize() or "Medium"
        findings.append(StaticAnalysisFinding(
            detector=advisory.get("id", ""),
            severity=_normalize_severity("cargo-audit", sev),
            rawSeverity=raw_sev,
            file=f"Cargo.lock ({pkg.get('name', '')} {pkg.get('version', '')})",
            line=0,
            description=_as_str(advisory.get("title"))[:500],
            confidence="",
        ))

    # RUSTSEC also reports non-vulnerability *warnings* (unmaintained / unsound /
    # yanked / notice) under a separate top-level ``warnings`` object keyed by
    # kind; these were dropped entirely. Surface them low-priority.
    warnings = _as_dict(data.get("warnings"))
    for kind, items in warnings.items():
        if not isinstance(items, list):
            continue
        for w in items:
            if not isinstance(w, dict):
                continue
            advisory = _as_dict(w.get("advisory"))
            pkg = _as_dict(w.get("package"))
            wkind = _as_str(w.get("kind")) or (kind if isinstance(kind, str) else "")
            adv_id = _as_str(advisory.get("id"))
            title = _as_str(advisory.get("title")) or f"{wkind or 'advisory'} dependency"
            findings.append(StaticAnalysisFinding(
                detector=adv_id or f"cargo-audit-{wkind or 'warning'}",
                severity=_normalize_severity("cargo-audit", wkind or "low"),
                rawSeverity=wkind,
                file=f"Cargo.lock ({pkg.get('name', '')} {pkg.get('version', '')})",
                line=0,
                description=title[:500],
                confidence="",
            ))

    return findings


def run_cargo_audit(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``cargo audit --json`` and parse findings."""
    cmd = ["cargo", "audit", "--json"]

    _log("cargo audit")
    result = run(cmd, cwd=repo, timeout=120)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "cargo-audit", combined)

    findings = _parse_cargo_audit_json(result.stdout or "")
    _log(f"cargo audit: {len(findings)} findings")

    # cargo audit exits non-zero when it finds advisories (no --no-fail), so a
    # run that parsed into findings is a clean run, not a tool failure.
    return StaticAnalysisRun(
        **_run_meta(result, parsed_ok=bool(findings)),
        tool="cargo-audit",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


def _find_cargo_workspace_root(repo: Path) -> Path:
    """Return the deepest directory under *repo* that contains a workspace Cargo.toml.

    Walks breadth-first (max depth 4) looking for a Cargo.toml that declares
    ``[workspace]``.  Falls back to *repo* if none is found.
    """
    from collections import deque
    queue: deque[tuple[Path, int]] = deque([(repo, 0)])
    best: Path | None = None
    while queue:
        d, depth = queue.popleft()
        ct = d / "Cargo.toml"
        if ct.exists():
            try:
                text = ct.read_text(errors="replace")
                if "[workspace]" in text:
                    best = d
                    # don't recurse deeper than a found workspace
                    continue
            except OSError:
                pass
        if depth < 4:
            try:
                for child in sorted(d.iterdir()):
                    if child.is_dir() and not child.name.startswith("."):
                        queue.append((child, depth + 1))
            except OSError:
                pass
    return best or repo


#: Build manifests that mark a directory as the root of a Solidity project.
#: Ordered most-authoritative first — a ``foundry.toml`` / ``hardhat.config.*``
#: is direct evidence, a bare ``package.json`` only a hint.
_SOL_PROJECT_MANIFESTS: tuple[str, ...] = (
    "foundry.toml", "hardhat.config.js", "hardhat.config.ts",
    "hardhat.config.cjs", "hardhat.config.mjs", "remappings.txt",
    "truffle-config.js", "brownie-config.yaml",
)


def _is_dependency_root(d: Path) -> bool:
    """True when *d* is where a bare import like ``@openzeppelin/..`` resolves.

    A block explorer's "download source" export carries no build manifest at
    all: ``Vault/contracts/*.sol`` beside ``Vault/@openzeppelin/**``, one such
    tree per deployed contract. solc resolves the bare import from the
    directory that HOLDS the scope directory, so that directory is the project
    root and nothing else in the tree says so. Requiring an actual ``.sol``
    under the scope keeps an unrelated ``@types``-style directory from
    promoting a directory to a root. (#3729)
    """
    try:
        children = sorted(d.iterdir())
    except OSError:
        return False
    for child in children:
        if not child.is_dir():
            continue
        if child.name != "node_modules" and not child.name.startswith("@"):
            continue
        try:
            next(iter(child.rglob("*.sol")))
        except (StopIteration, OSError):
            continue
        return True
    return False


def _find_solidity_project_roots(repo: Path) -> list[Path]:
    """EVERY independent Solidity project root under *repo*, shallowest first.

    :func:`_find_solidity_project_root` answers "which ONE directory do the
    analyzers run from", and on a staged multi-project engagement that question
    has no single answer. The reported target holds 16 independent projects
    under ``contracts/``, each with its own ``lib/`` or its own
    ``@openzeppelin/`` copy. The singular helper returned the first of them, so
    every solc-driven analyzer ran with ``cwd`` inside ONE tree: slither's file
    list was the 6 files of ``contracts/Fountain``, and the other 15 trees —
    the whole perps core and the whole liquid-staking system, 106 of 112
    in-scope files — were never compiled. The artefact still read "9 tools, 887
    findings", because the findings a single tree produces are plenty to look
    like coverage. 5% of the target was analysed and nothing said so. (#3729)

    A manifest is authoritative and stops the descent. A dependency-only root
    (:func:`_is_dependency_root`) is a *candidate*: the walk continues below it
    and the candidate is dropped if a manifest turns up underneath, so the
    #3301 wrapper shape (``node_modules/`` at the handed-over root, the real
    ``hardhat.config.js`` one level down in ``code/``) still resolves to
    ``code/`` rather than to the wrapper.

    A repo whose own root is a project root returns ``[repo]`` — the ordinary
    single-project case, byte-identical to the previous behaviour, and a
    monorepo with a root manifest is deliberately NOT split.
    """
    from collections import deque
    skip = {"node_modules", "lib", "out", "artifacts", "cache", "target",
            ".git", "forge-out", "audit-output"}
    manifest_roots: list[Path] = []
    candidates: list[Path] = []
    queue: deque[tuple[Path, int]] = deque([(repo, 0)])
    while queue:
        d, depth = queue.popleft()
        if any((d / m).exists() for m in _SOL_PROJECT_MANIFESTS):
            manifest_roots.append(d)
            continue
        if _is_dependency_root(d):
            candidates.append(d)
        if depth < 3:
            try:
                for child in sorted(d.iterdir()):
                    if child.is_dir() and child.name not in skip \
                            and not child.name.startswith(".") \
                            and not child.name.startswith("@"):
                        queue.append((child, depth + 1))
            except OSError:
                continue
    roots = list(manifest_roots)
    for cand in candidates:
        # A manifest anywhere below the candidate is the better answer, and a
        # candidate below another candidate is the same project seen twice.
        if any(_is_under(r, cand) for r in manifest_roots):
            continue
        if any(other != cand and _is_under(cand, other) for other in candidates):
            continue
        roots.append(cand)
    roots.sort(key=lambda r: (len(r.parts), str(r)))
    return roots


def _is_under(child: Path, parent: Path) -> bool:
    """Whether *child* is *parent* or lies beneath it. Pure."""
    try:
        child.relative_to(parent)
    except ValueError:
        return False
    return True


def _find_solidity_project_root(repo: Path) -> Path:
    """The ONE project root under *repo*, for a caller that can only take one.

    Prefer a manifest root over a dependency-only one, which keeps this
    identical to the breadth-first "shallowest manifest wins" answer it has
    returned since #3301. Callers that can cover several roots should use
    :func:`_find_solidity_project_roots` instead — see there for what the
    single answer costs on a multi-project repo. (#3729)

    The Solidity counterpart of :func:`_find_cargo_workspace_root`, and the fix
    for the same nested-root defect on the EVM side (#3301). Every Solidity
    analyzer ran with ``cwd=repo``; when the engagement hands over a wrapper
    directory whose actual project lives one level down (``code/`` containing
    ``code/src/hardhat.config.js`` — the shape of every Web3Bugs/Code4rena
    snapshot), the tools see no build config and cannot resolve remappings.

    They then fail *silently*: slither emits ``{"success": true, "results": {}}``
    and the run is folded with ``skippedReason: None``, so the artifact records
    a clean semantic scan while mythril/aderyn/pyrometer died on
    ``Source "@openzeppelin/..." not found`` and slither analysed nothing. On
    Tracer this was the difference between 0 and 420 slither results — including
    the ``divide-before-multiply`` class that carries the real bug.

    Breadth-first so the shallowest project root wins, capped at depth 3, and
    vendored/build directories are never descended into. Falls back to *repo*.
    """
    roots = _find_solidity_project_roots(repo)
    for root in roots:
        if any((root / m).exists() for m in _SOL_PROJECT_MANIFESTS):
            return root
    return roots[0] if roots else repo


def _rebase_paths(rel_files: list[str], repo: Path, root: Path) -> list[str]:
    """Re-express *rel_files* (relative to *repo*) as relative to *root*. (#3301)

    A file outside *root* keeps its ``repo``-relative path — the tool will still
    resolve it from *root* only if it happens to lie underneath, so dropping it
    silently would be the very coverage loss this fix exists to close; passing
    it through means at worst the tool reports the path as unreadable, loudly.
    """
    if root == repo:
        return list(rel_files)
    out: list[str] = []
    for f in rel_files:
        try:
            out.append(str((repo / f).resolve().relative_to(root.resolve())))
        except ValueError:
            out.append(f)
    return out


def _root_label(repo: Path, root: Path) -> str:
    """*root* named the way the repo names it — ``.`` for the repo itself."""
    try:
        rel = root.resolve().relative_to(repo.resolve())
    except ValueError:
        return str(root)
    return rel.as_posix() or "."


def _partition_by_root(
    rel_files: list[str], repo: Path, roots: list[Path],
) -> list[tuple[Path, list[str]]]:
    """Split *rel_files* into one bucket per owning project root. (#3729)

    The deepest root that contains a file owns it; a file under no root falls
    back to *repo*, which is where the analyzers ran before roots existed. A
    root with no in-scope file of its own gets no bucket — running nine
    analyzers over a tree the engagement did not scope costs minutes and
    produces only findings the scope filter then drops.

    With a single root this returns exactly one bucket holding every file, so
    the ordinary single-project target keeps the previous behaviour, including
    the empty-file-list case (a bytecode-only engagement still gets its one
    run).
    """
    ordered = sorted(roots, key=lambda r: (-len(r.parts), str(r)))
    buckets: dict[Path, list[str]] = {r: [] for r in roots}
    unowned: list[str] = []
    for rel in rel_files:
        target = (repo / rel).resolve()
        for root in ordered:
            if _is_under(target, root.resolve()):
                buckets[root].append(rel)
                break
        else:
            unowned.append(rel)
    out = [(root, files) for root, files in buckets.items() if files]
    if unowned:
        existing = dict(out)
        if repo in existing:
            existing[repo].extend(unowned)
        else:
            out.append((repo, unowned))
    if not out:
        # Nothing in scope to partition: keep one run from the single root the
        # pass would have used anyway, so an address-only target is unchanged.
        return [(roots[0] if roots else repo, [])]
    return sorted(out, key=lambda item: (len(item[0].parts), str(item[0])))


def _rebase_filters(filters: list[str], repo: Path, root: Path) -> list[str]:
    """Re-express repo-relative ``--filter-paths`` entries against *root*.

    ``anchored_filters`` prefixes each entry with the directory the tool runs
    from (#3576), and the entries come from ``scope.outOfScope``, which is
    repo-relative — so under a nested root the regex read
    ``<repo>/contracts/Fountain/(?:.*/)?contracts/Fountain/lib/…``, with the
    tree named twice, and matched nothing. That merely under-excluded while one
    root ran; once every root runs, an unmatched filter means each tree's
    vendored ``lib/`` and ``@openzeppelin/`` come back as findings. An entry
    that does not point into *root* is kept verbatim: a bare ``test/`` still has
    to apply, and an entry naming a different tree simply never matches. (#3729)
    """
    if root == repo:
        return list(filters)
    try:
        prefix = root.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return list(filters)
    out: list[str] = []
    for f in filters:
        if not f or f.startswith("/"):
            out.append(f)
            continue
        if f.startswith(prefix + "/"):
            rest = f[len(prefix) + 1:]
            if rest:
                out.append(rest)
            continue
        out.append(f)
    return out


def _anchor_run_paths(run: StaticAnalysisRun, repo: Path, root: Path) -> None:
    """Rewrite a run's finding paths from *root*-relative to repo-relative.

    A tool that ran inside ``contracts/Fulcrom_Vault`` reports
    ``contracts/core/Vault.sol``. Every consumer downstream — the scope filter
    in ``_sa_merge.drop_out_of_scope_findings``, the triage queue, the p4 review
    lanes — resolves a finding's ``file`` against the REPO root, so an
    unanchored path names a file that does not exist, and across 16 trees
    several of those paths collide with each other. Anchoring is what makes a
    per-root run mergeable at all. (#3729)

    Existence decides, rather than a prefix test: a tool that already emitted a
    repo-relative or absolute path keeps it.

    The rule itself now lives in :func:`build_roots.anchor_source_path`, because
    the analyzer sweep is not the only per-root fan-out in p3: the bytecode tier
    collects build artefacts once per build root and left its paths unanchored,
    which is this same defect in the one place this function could not reach.
    (#3778)
    """
    from audit_core.build_roots import anchor_source_path

    if root == repo:
        return
    for f in run.findings:
        if f.file:
            f.file = anchor_source_path(f.file, repo, root)


def _row_partial_run(row: StaticAnalysisRun) -> bool:
    """Whether a failed *row* positively claims it reached part of its targets.

    Delegates to :func:`audit_core.phase_closure._row_partial` rather than
    re-deriving ``0 < analysedTargets < totalTargets`` here: the same predicate
    implemented twice is how the two halves drift, and the ledger's reading of
    "partial" and the artefact's reading of it have to be the same reading.
    Imported inside the function because ``phase_closure`` is a top-level
    module the phase packages import from, not the other way round. (#3737)
    """
    from audit_core.phase_closure import _row_partial

    return _row_partial(
        {"analysedTargets": row.analysedTargets, "totalTargets": row.totalTargets}
    )


def _merge_runs_by_root(
    rooted: list[tuple[str, StaticAnalysisRun]], root_count: int,
) -> list[StaticAnalysisRun]:
    """Fold one run per (tool, root) into one run per tool. (#3729)

    ``_sa_merge.merge_runs`` keys ``static-analysis.json``'s rows by ``tool``,
    so handing it 16 rows called ``slither`` would keep the LAST one and discard
    the other 15 — the same silent coverage loss, one layer down. Merging here
    keeps every finding and keeps the honest verdict with it: a tool that
    errored on any root has partial coverage, which is ``error`` (degraded), not
    ``ok``. Which roots failed is named in ``coverageLimitation``, because "8 of
    16 project roots compiled" is the number a reader needs and no other field
    carries it.
    """
    order: list[str] = []
    groups: dict[str, list[tuple[str, StaticAnalysisRun]]] = {}
    for label, row in rooted:
        if row.tool not in groups:
            order.append(row.tool)
            groups[row.tool] = []
        groups[row.tool].append((label, row))

    merged: list[StaticAnalysisRun] = []
    for tool in order:
        rows = groups[tool]
        if root_count <= 1 and len(rows) == 1:
            merged.append(rows[0][1])
            continue
        first = rows[0][1]
        out = StaticAnalysisRun(
            tool=tool,
            command=first.command,
            pathFilters=list(first.pathFilters),
            findings=[f for _, r in rows for f in r.findings],
        )
        codes = [r.returnCode for _, r in rows if r.returnCode]
        out.returnCode = codes[0] if codes else first.returnCode
        statuses = {r.status for _, r in rows}
        out.status = (
            "error" if "error" in statuses
            else "skipped" if statuses == {"skipped"}
            else "ok"
        )
        out.error = "; ".join(
            f"[{label}] {r.error.strip()}" for label, r in rows if r.error.strip()
        )[:2000]
        out.skippedReason = "; ".join(
            f"[{label}] {r.skippedReason.strip()}"
            for label, r in rows if r.skippedReason.strip()
        )[:2000]
        counted = [r.analysedTargets for _, r in rows if r.analysedTargets is not None]
        totals = [r.totalTargets for _, r in rows if r.totalTargets is not None]
        out.analysedTargets = sum(counted) if counted else None
        out.totalTargets = sum(totals) if totals else None
        ok_roots = [label for label, r in rows if r.status == "ok"]
        limits = [
            f"[{label}] {r.coverageLimitation.strip()}"
            for label, r in rows if r.coverageLimitation.strip()
        ]
        note = (
            f"Multi-project repo: this tool ran once per Solidity project root, "
            f"{len(ok_roots)} of {len(rows)} root(s) completed"
        )
        # A root whose run FAILED can still have decided part of its target
        # set: pyrometer and mythril run per file, so one target's crash errors
        # the whole row while the others were analysed to completion. Calling
        # every non-`ok` root UNDECIDED made the merged record contradict its
        # own findings list — "No detector ran over token-bridge" sat in
        # `coverageLimitation` beside two findings anchored in token-bridge
        # files, and a reader asking "was this root covered?" got opposite
        # answers from two fields of one row. Partition instead: a root that
        # produced findings, or that positively claims partial coverage, is
        # PARTLY decided; only a root that produced nothing is UNDECIDED.
        # (#3737)
        undecided = [
            label for label, r in rows
            if r.status != "ok" and not r.findings and not _row_partial_run(r)
        ]
        partial = [
            label for label, r in rows
            if r.status != "ok" and (r.findings or _row_partial_run(r))
        ]
        if undecided:
            note += (
                f". No detector ran over {', '.join(undecided[:8])}, so those "
                f"root(s) are UNDECIDED rather than clean"
            )
        if partial:
            note += (
                f". Partial coverage on {', '.join(partial[:8])}: the run "
                f"errored there but still reached part of the target set, so "
                f"those root(s) are partly decided. See the per-root note for "
                f"what was not reached"
            )
        out.coverageLimitation = ". ".join([note, *limits])[:4000]
        merged.append(out)
    return merged


def run_semgrep_rust(
    repo: Path,
    *,
    output_dir: Path | None = None,
    scope: dict | None = None,
) -> StaticAnalysisRun:
    """Run ``semgrep`` with Rust rules and parse findings."""
    cmd = ["semgrep", "--config", "p/rust", "--json"]
    cmd += _generated_exclude_args(scope)
    cmd += ["."]

    _log("semgrep --config p/rust")
    result = run(cmd, cwd=repo, env=semgrep_env())

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "semgrep-rust", combined)

    findings = _parse_semgrep_json(result.stdout)
    _log(f"semgrep rust: {len(findings)} findings")

    return StaticAnalysisRun(
        **_run_meta(result, parsed_ok=bool(findings)),
        tool="semgrep-rust",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── orchestrator ───────────────────────────────────────────────────────────

#: Tools that can be skipped via --skip-tools
TOOL_NAMES = (
    "slither", "aderyn", "wake", "solhint",
    "mythril", "semgrep", "4naly3er", "c4udit",
    "pyrometer", "slitherin", "olympix",
    "cargo-clippy", "cargo-audit", "semgrep-rust",
)


def _scope_addresses(scope: dict) -> list[str]:
    """Extract on-chain addresses from scope.json chains[] structure."""
    addresses: list[str] = []
    for chain in scope.get("chains", []):
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            addresses.extend(v for v in addrs.values() if isinstance(v, str) and v)
        elif isinstance(addrs, list):
            addresses.extend(a for a in addrs if isinstance(a, str) and a)
    return addresses


#: Directories that hold *generated* output rather than in-scope source. Our
#: own ``audit-output`` tree is included: `forge-doc` mirrors every source file
#: into it, and those copies would otherwise be re-scanned as source.
_GENERATED_DIRS = frozenset({
    "audit-output", "forge-doc", ".git", "cache", "out", "artifacts",
    "typechain", "typechain-types", "coverage", "broadcast",
    # p5's scribble_arm writes an *instrumented copy* of the target here
    # (`scribble/contracts/<Contract>.sol`); re-scanning it double-counts every
    # finding against a file that is not the audited source. (#3306)
    "scribble",
})


def _path_matches(rel: str, entry: str) -> bool:
    """Whether repo-relative *rel* is covered by scope *entry*.

    Two entry shapes, both long supported:

    * a **path** (contains ``/``) — anchored at the repo root, matching the
      file itself or anything beneath it as a directory;
    * a **bare token** (no ``/``) — e.g. ``Vault``, matched against any whole
      path segment or the file stem.

    Anchoring matters: the old bare ``entry in rel`` substring test let a
    *path* entry match an unrelated deeper path that merely contained it, which
    is how `forge-doc`'s generated copy of `contracts/Admin.sol` matched the
    scope entry naming the original and got re-scanned as source.
    """
    rel = rel.replace("\\", "/").strip("/")
    entry = str(entry).replace("\\", "/").strip("/")
    if not entry:
        return False
    if "/" in entry:
        return rel == entry or rel.startswith(entry + "/")
    segments = rel.split("/")
    stem = segments[-1].rsplit(".", 1)[0] if segments else ""
    return entry in segments or entry == stem


def _in_scope_sol_files(repo: Path, scope: dict) -> list[str]:
    """Return list of in-scope .sol file paths relative to repo."""
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])

    sol_files: list[str] = []
    for p in repo.rglob("*.sol"):
        rel = str(p.relative_to(repo))
        rel_parts = p.relative_to(repo).parts
        parts = set(rel_parts)
        # Skip tests by whole path *segment*: a substring test (`"lib/" in rel`)
        # wrongly dropped legitimate sources like `src/mylib/…` whose name
        # merely contains "lib/".
        if "test" in parts:
            continue
        # `lib/` and `node_modules/` are dependency-root *conventions*, so they
        # only mean "vendored" at the repo root. Matching them at any depth
        # silently dropped the target's own sources whenever it kept libraries
        # in `contracts/lib/` — a common Solidity layout. On Connext NXTP that
        # removed 3 of the 6 in-scope files, and because those 3 are imported by
        # the other 3, wake's staged project then failed to compile at all and
        # the whole pass recorded zero findings. (#3306)
        if rel_parts and rel_parts[0] in {"lib", "node_modules"}:
            continue
        # Skip our own output tree and the build/doc dirs. `forge-doc` copies
        # each source under `audit-output/p1_fingerprinting/forge-doc/book/…`,
        # and because the in-scope test below was a bare substring match those
        # copies matched their own originals — so every analyzer re-scanned the
        # generated duplicates as if they were in-scope source (pyrometer was
        # handed `audit-output/…/book/contracts/Admin.sol`). Findings were
        # double-counted and anchored to paths that do not exist in the repo.
        if _GENERATED_DIRS & parts:
            continue
        if out_scope and any(_path_matches(rel, o) for o in out_scope):
            continue
        if in_scope and not any(_path_matches(rel, s) for s in in_scope):
            continue
        sol_files.append(rel)

    return sorted(sol_files)


def _build_notes(threat_model: dict, attack_surface: dict) -> str:
    """Build notes string from threat model and attack surface context."""
    parts: list[str] = []

    risk_clusters = threat_model.get("riskClusters", [])
    if risk_clusters:
        names = [rc.get("name", "") for rc in risk_clusters if rc.get("name")]
        if names:
            parts.append(f"Risk clusters: {', '.join(names)}")

    bug_classes = threat_model.get("topBugClasses", [])
    if bug_classes:
        def _bc_name(bc: object) -> str:
            if isinstance(bc, dict):
                return bc.get("name") or bc.get("bugClass") or str(bc)
            return str(bc)
        names = [_bc_name(bc) for bc in bug_classes]
        parts.append(f"Top bug classes: {', '.join(names)}")

    dep_types = [
        d.get("type", "") for d in attack_surface.get("dependencies", [])
        if d.get("type")
    ]
    if dep_types:
        parts.append(f"Dependency types: {', '.join(sorted(set(dep_types)))}")

    return "; ".join(parts)


def run_semgrep_custom(
    repo: Path,
    rules_path: Path,
    *,
    output_dir: Path | None = None,
    scope: dict | None = None,
) -> StaticAnalysisRun:
    """Run ``semgrep`` with a custom rules file and parse findings."""
    cmd = ["semgrep", "--config", str(rules_path), "--json"]
    cmd += _generated_exclude_args(scope)
    cmd += ["."]

    _log(f"semgrep --config {rules_path.name}")
    result = run(cmd, cwd=repo, env=semgrep_env())

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "semgrep-custom", combined)

    findings = _parse_semgrep_json(result.stdout)
    _log(f"semgrep custom: {len(findings)} findings")

    return StaticAnalysisRun(
        **_run_meta(result, parsed_ok=bool(findings)),
        tool="semgrep-custom",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── reentrancy lock scope analysis ────────────────────────────────────────

_RE_CONTRACT = re.compile(
    r"\bcontract\s+(\w+)\s+(?:is\s+[^{]+)?\{",
)

# The qualifier tail is "everything between the parameter list and the body's
# opening brace that is not a statement terminator". The previous
# ``((?:(?:\w+(?:\s*\([^)]*\))?|returns\s*\([^)]*\))\s*)*)`` alternation had two
# defects. Its nested ``(\w+\s*)*`` quantifier is ambiguous (``\s*`` matches
# empty, so an identifier can be split into arbitrarily many ``\w+`` pieces) and
# backtracked exponentially whenever the trailing ``\{`` could not match — i.e.
# on any bodyless ``function …;`` declaration, so an ordinary ``interface`` /
# ``abstract contract`` hung Phase 3.1 for minutes (#2559). And its
# modifier-argument group ``\([^)]*\)`` could not span an inner ``)``, so the
# textbook ``onlyRole(keccak256("PAY"))`` signature failed to match at all and
# hid the function from the reentrancy-lock analysis (#2592).
#
# ``[^;{}]*`` fixes both: it cannot cross the ``;`` that ends a declaration (so
# a bodyless one fails after a linear number of one-character give-backs), and
# it spans any nesting depth inside a modifier argument. Parameterized
# modifiers / overrides (``onlyRole(ADMIN)``, ``override(IA, IB)``) still match.
_RE_FUNC_SIG = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^;{}]*)\{",
)

# The assignment operator must not swallow the first ``=`` of an equality: the
# ``=(?!=)`` lookahead stops ``require(owner == msg.sender)`` from registering
# ``owner`` as a state write (which would raise a phantom-Critical reentrancy on
# a read-only guard sitting next to a transfer).
_RE_STATE_WRITE = re.compile(
    r"\b(\w+)\s*(?:\[[^\]]*\])?\s*(?:=(?!=)|\+=|-=|\*=|/=)",
)

_RE_LOCK_OZ_STORAGE = re.compile(
    r"\b(?:ReentrancyGuard|nonReentrant|_locked|reentrancyGuardEntered)\b",
)

_RE_LOCK_MANUAL = re.compile(
    r"\b_status\s*!=\s*_ENTERED\b",
)

_RE_LOCK_TSTORE = re.compile(
    r"\b(?:tstore|tload)\b", re.IGNORECASE,
)

_RE_NON_REENTRANT_MOD = re.compile(
    r"\bnonReentrant\b",
)

_RE_DELEGATECALL = re.compile(
    r"\.delegatecall\b",
)

# Common non-state identifiers to exclude from write detection
_NON_STATE_VARS = frozenset({
    "memory", "calldata", "storage", "uint256", "uint128", "uint64",
    "uint32", "uint16", "uint8", "int256", "int128", "int64", "int32",
    "int16", "int8", "address", "bool", "bytes32", "bytes", "string",
    "i", "j", "k", "n", "len", "length", "result", "success",
    "data", "ret", "temp", "tmp", "err",
})


def _strip_comments(src: str) -> str:
    """Blank out comments — and string literals — in Solidity source.

    Was a bare ``//[^\\n]*|/\\*.*?\\*/`` substitution over raw source, which is
    not string-literal aware: a ``//`` inside a literal (``"https://api…"``)
    truncated the rest of that line, so the function's closing brace vanished,
    the contract block came out unbalanced and whole contracts silently dropped
    out of the reentrancy-lock analysis. Delegate to the module-wide
    ``strip_noncode``, which skips over literals (and blanks them) and is
    length-preserving, so every byte offset stays exact. (#2589)"""
    return strip_noncode(src)


def _extract_contract_blocks(src: str) -> list[tuple[str, str]]:
    """Return [(contractName, contractBodyIncludingBraces), ...]."""
    results: list[tuple[str, str]] = []
    for m in _RE_CONTRACT.finditer(src):
        name = m.group(1)
        start = m.end() - 1
        depth = 0
        for i in range(start, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    results.append((name, src[start : i + 1]))
                    break
    return results


def _extract_function_body(src: str, func_start_end: int) -> str:
    """Extract function body from the opening { to matching }."""
    depth = 0
    for i in range(func_start_end, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[func_start_end : i + 1]
    return ""


#: A single parenthesised group with no nesting of its own — applied repeatedly
#: it flattens an arbitrarily nested argument list from the inside out.
_RE_PAREN_GROUP = re.compile(r"\([^()]*\)")


def _flatten_parens(text: str) -> str:
    """Blank out every parenthesised group, innermost first."""
    prev = ""
    while text != prev:
        prev = text
        text = _RE_PAREN_GROUP.sub(" ", text)
    return text


def _qualifier_tokens(qualifiers: str) -> set[str]:
    """Return the bare keyword tokens of a function's qualifier tail.

    Visibility and mutability are keyword *tokens*, not substrings. Testing
    ``"view" in qualifiers.lower()`` dropped any function whose modifier or
    return parameter merely contained the word — ``onlyReviewer``,
    ``returns (uint256 reviewCount)`` — out of the whole reentrancy analysis,
    and the same substring test for ``internal``/``private`` silently skipped
    external functions. Argument groups (``onlyRole(...)``) and the
    ``returns (...)`` clause are flattened away first so an identifier inside
    them can never be read as a qualifier keyword. (#2706)"""
    return set(re.findall(r"\w+", _flatten_parens(qualifiers)))


#: Statement heads that introduce something other than a state variable.
_DECL_NON_STATE_HEADS = frozenset({
    "function", "modifier", "constructor", "receive", "fallback",
    "event", "error", "struct", "enum", "using", "import", "pragma", "type",
    "contract", "interface", "library", "abstract",
})


def _contract_level_statements(contract_body: str) -> list[str]:
    """Split a contract body into its contract-level (depth-1) statements.

    Nested blocks — function/modifier bodies, structs, enums — are dropped
    entirely, and a block's opening brace also terminates the statement in
    front of it, so a ``function f() external { … }`` header cannot swallow the
    declaration that follows it. (#2591)"""
    statements: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in contract_body:
        if ch == "{":
            depth += 1
            if depth <= 2:
                statements.append("".join(buf))
                buf = []
        elif ch == "}":
            depth -= 1
            if depth <= 1:
                statements.append("".join(buf))
                buf = []
        elif depth == 1:
            if ch == ";":
                statements.append("".join(buf))
                buf = []
            else:
                buf.append(ch)
    statements.append("".join(buf))
    return [s for s in (x.strip() for x in statements) if s]


def _declared_state_vars(contract_body: str) -> set[str]:
    """Collect the names of the state variables declared at contract level.

    Only a declaration at the contract's own brace depth is a storage slot;
    anything inside a function or modifier body is a local. Parenthesised
    groups are flattened first so the ``=>`` of ``mapping(address => uint256)``
    is not mistaken for an initialiser. (#2591)"""
    names: set[str] = set()
    for stmt in _contract_level_statements(contract_body):
        head = _flatten_parens(stmt).split("=", 1)[0]
        tokens = re.findall(r"[A-Za-z_]\w*", head)
        # A state variable declaration is at least a type and a name.
        if len(tokens) < 2 or tokens[0] in _DECL_NON_STATE_HEADS:
            continue
        names.add(tokens[-1])
    return names


#: The root of a member/index access chain (``positions[id].amount`` → ``positions``).
_RE_MEMBER_ROOT = re.compile(
    r"(\w+)(?:\s*\[[^\[\]]*\]|\s*\.\s*\w+)+\s*$",
)


def _write_root(body: str, start: int, end: int) -> str:
    """Resolve the write target at ``body[start:end]`` back to its root name.

    A write to a struct field or a mapping entry (``positions[id].amount = x``)
    touches the storage slot the access chain *starts* at, but the write regex
    only sees the trailing member. Walk back over the ``.member`` / ``[index]``
    accessors so the recorded slot is the state variable rather than a field
    name that resolves to nothing. (#2591)"""
    m = _RE_MEMBER_ROOT.search(body[max(0, start - 200):end])
    return m.group(1) if m else body[start:end]


def _is_local_declaration(body: str, start: int) -> bool:
    """True when the identifier at *start* is the name of a local declaration.

    A declaration (``uint256 amtOut = quote(…)``, ``bool ok = …``) is preceded
    by its type token, so the previous non-space character is part of an
    identifier; an assignment to an existing variable is preceded by a
    statement boundary (``;`` / ``{`` / ``}`` / ``)``) instead. Catches the
    local that happens to share a name with a state variable. (#2591)"""
    i = start - 1
    while i >= 0 and body[i].isspace():
        i -= 1
    if i < 0:
        return False
    return body[i].isalnum() or body[i] in "_]"


def _parse_functions(
    contract_body: str,
    state_vars: set[str] | None = None,
) -> list[dict]:
    """Parse functions in a contract body.

    Returns list of dicts with keys:
    name, qualifiers, body, guarded (bool), state_writes (set of var names).

    *state_vars* is the set of names that resolve to storage slots; it defaults
    to the ones this contract declares, but a caller with the whole source unit
    should pass the union so a slot inherited from a base contract still
    resolves. (#2591)
    """
    if state_vars is None:
        state_vars = _declared_state_vars(contract_body)

    functions: list[dict] = []
    for m in _RE_FUNC_SIG.finditer(contract_body):
        name = m.group(1)
        qualifiers = m.group(3)
        body = _extract_function_body(contract_body, m.end() - 1)
        if not body:
            continue

        # Determine visibility — skip pure/view since they don't write state
        quals = _qualifier_tokens(qualifiers)
        if "view" in quals or "pure" in quals:
            continue

        # Check reentrancy guard
        guarded = "nonReentrant" in quals
        if not guarded:
            guarded = bool(
                _RE_NON_REENTRANT_MOD.search(body)
                or _RE_LOCK_MANUAL.search(body)
                or _RE_LOCK_TSTORE.search(body)
            )

        # Detect state variable writes. Recording *every* assignment meant a
        # local (`uint256 amtOut = quote(amtIn);`) counted as a storage write,
        # so a stateless router that merely forwards a token transfer earned a
        # critical unguarded-external-call and a high cross-function-reentrancy
        # finding. Only a write that resolves to a declared state variable is a
        # reentrancy-relevant effect. (#2591)
        writes: set[str] = set()
        for wm in _RE_STATE_WRITE.finditer(body):
            if _is_local_declaration(body, wm.start(1)):
                continue
            var = _write_root(body, wm.start(1), wm.end(1))
            if var in _NON_STATE_VARS or var[0].isupper():
                continue
            if var in state_vars:
                writes.add(var)

        # Only include external/public state-mutating functions
        is_external = "external" in quals or "public" in quals
        is_internal = "internal" in quals or "private" in quals
        if is_internal:
            continue

        functions.append({
            "name": name,
            "qualifiers": qualifiers,
            "body": body,
            "guarded": guarded,
            "state_writes": writes,
            "is_external": is_external,
        })

    return functions


def _detect_lock_type(contract_body: str) -> str:
    """Detect the reentrancy lock type used in a contract."""
    if _RE_LOCK_TSTORE.search(contract_body):
        return "transient-storage-lock (TSTORE/TLOAD)"
    if _RE_LOCK_MANUAL.search(contract_body):
        return "OpenZeppelin ReentrancyGuard (manual _status check)"
    if re.search(r"\bReentrancyGuard\b", contract_body):
        return "OpenZeppelin ReentrancyGuard (storage)"
    if _RE_NON_REENTRANT_MOD.search(contract_body):
        return "nonReentrant modifier"
    if re.search(r"\b_locked\b", contract_body):
        return "bool lock (_locked)"
    return "none"


def _detect_lock_scope(contracts: list[tuple[str, str]]) -> str:
    """Determine if lock is per-contract or shared."""
    if len(contracts) <= 1:
        return "per-contract"
    # Check if multiple contracts share a lock via inheritance or common base
    lock_contracts = [
        name for name, body in contracts
        if _RE_LOCK_OZ_STORAGE.search(body)
        or _RE_LOCK_MANUAL.search(body)
        or _RE_LOCK_TSTORE.search(body)
    ]
    if len(lock_contracts) > 1:
        # Check for delegatecall which implies shared state
        for _, body in contracts:
            if _RE_DELEGATECALL.search(body):
                return "shared-via-delegatecall"
        return "per-contract (separate locks)"
    return "per-contract"


def _find_shared_state_conflicts(
    all_functions: list[dict],
) -> list[SharedStateConflict]:
    """Cross-reference guarded vs unguarded functions writing the same slots."""
    # Key slots by (contract, var): a bare var name would merge same-named but
    # distinct storage (`balances`, `owner`) across unrelated contracts into a
    # false cross-function-reentrancy conflict. Only same-contract writers of the
    # same slot are a real shared-state conflict. (#1031)
    slot_map: dict[tuple[str, str], dict[str, list[str]]] = {}
    for fn in all_functions:
        for var in fn["state_writes"]:
            entry = slot_map.setdefault((fn["contract"], var),
                                        {"guarded": [], "unguarded": []})
            key = "guarded" if fn["guarded"] else "unguarded"
            sig = f"{fn['contract']}.{fn['name']}()"
            if sig not in entry[key]:
                entry[key].append(sig)

    conflicts: list[SharedStateConflict] = []
    for (_contract, slot), writers in sorted(slot_map.items()):
        if writers["guarded"] and writers["unguarded"]:
            ug = writers["unguarded"]
            # A slot written both guarded and unguarded in the same contract is a
            # genuine cross-function reentrancy exposure — always high.
            risk = "high"
            note_parts = [
                f"{fn} modifies {slot} without reentrancy guard"
                for fn in ug
            ]
            conflicts.append(SharedStateConflict(
                slot=slot,
                guardedWriters=writers["guarded"],
                unguardedWriters=writers["unguarded"],
                risk=risk,
                note=". ".join(note_parts)
                + ". Cross-function reentrancy via callback in unguarded path",
            ))

    return conflicts


def _find_cross_contract_gaps(
    contract_functions: dict[str, list[dict]],
) -> list[CrossContractGap]:
    """Check if multiple contracts write the same state without shared locks."""
    # Build slot → {contract → guarded?}
    slot_contracts: dict[str, dict[str, bool]] = {}
    for contract_name, functions in contract_functions.items():
        for fn in functions:
            for var in fn["state_writes"]:
                entry = slot_contracts.setdefault(var, {})
                # If any function in the contract that writes this slot is guarded
                if contract_name not in entry:
                    entry[contract_name] = fn["guarded"]
                elif fn["guarded"]:
                    entry[contract_name] = True

    gaps: list[CrossContractGap] = []
    seen: set[tuple[str, str, str]] = set()
    for slot, contracts in sorted(slot_contracts.items()):
        contract_names = sorted(contracts.keys())
        if len(contract_names) < 2:
            continue
        for i, ca in enumerate(contract_names):
            for cb in contract_names[i + 1 :]:
                key = (ca, cb, slot)
                if key in seen:
                    continue
                seen.add(key)
                both_guarded = contracts[ca] and contracts[cb]
                if not both_guarded:
                    gaps.append(CrossContractGap(
                        contractA=ca,
                        contractB=cb,
                        sharedState=slot,
                        lockShared=False,
                        risk="high",
                        note=f"{ca} and {cb} both write {slot} but "
                        f"{'use separate' if contracts[ca] or contracts[cb] else 'lack'} "
                        f"reentrancy locks",
                    ))

    return gaps


# ── new behavioral checks ────────────────────────────────────────────────

_RE_EXTERNAL_CALL = re.compile(
    r"\.call\s*[\({]|\.delegatecall\s*\(|\.staticcall\s*\(|"
    r"\.transfer\s*\(|\.send\s*\(|"
    # interface-cast external call: IPool(addr).swap( — the ")" before the dot
    # hides it from the plain-receiver patterns, yet it is the most common
    # external-call / reentrancy vector. (#1012)
    # The cast argument admits one level of nesting: it is very often itself a
    # call, and a flat ``[^()]*`` cannot cross the parens of ``asset()`` /
    # ``factory.getPool(a,b)``, so ``IERC20(asset()).balanceOf(x)`` and
    # ``IPool(factory.getPool(a,b)).swap(...)`` matched neither this alt nor
    # the plain-receiver one and the call was invisible. (#3701)
    r"\b[A-Z]\w*\s*\((?:[^()]|\([^()]*\))*\)\s*\.\s*\w+\s*\(|"
    # SafeERC20 helpers dispatch an external token call (token.safeTransfer…)
    r"\.\s*(?:safeTransfer|safeTransferFrom|safeApprove|"
    r"safeIncreaseAllowance|safeDecreaseAllowance)\s*\(",
)

_RE_TRY_CATCH = re.compile(
    r"\btry\b[^;]*\{",
)

_RE_UPGRADEABLE = re.compile(
    r"\b(?:UUPSUpgradeable|TransparentUpgradeableProxy|Initializable|"
    r"initializer|reinitializer|"
    r"upgradeTo|upgradeToAndCall|_authorizeUpgrade|"
    r"ERC1967Upgrade|StorageSlot\.getAddressSlot|"
    r"_implementation\b)",
)


def _detect_tstore_try_catch(
    contract_name: str,
    contract_body: str,
    functions: list[dict],
) -> list[LockVulnerability]:
    """Detect TSTORE-based lock with try/catch in guarded functions.

    When a TSTORE lock guards a function that uses try/catch around an
    external call, a controlled revert inside the try block can lead to
    lock bypass because the caller continues execution after catch while
    the callee's transient storage changes are reverted.
    """
    if not _RE_LOCK_TSTORE.search(contract_body):
        return []

    vulns: list[LockVulnerability] = []
    for fn in functions:
        if not fn["guarded"]:
            continue
        body = fn["body"]
        # Solidity try/catch always involves an external call, so the
        # try keyword alone is sufficient to detect this pattern.
        if _RE_TRY_CATCH.search(body):
            vulns.append(LockVulnerability(
                pattern="TSTORE-try-catch-bypass",
                contract=contract_name,
                function=f"{fn['name']}()",
                risk="high",
                note=f"{contract_name}.{fn['name']}() uses TSTORE lock with "
                f"try/catch around external call. A callback within the try block "
                f"may bypass transient storage lock via controlled revert",
            ))
    return vulns


def _detect_upgradeable_lock_risk(
    contracts: list[tuple[str, str]],
    all_sources: str,
) -> list[LockVulnerability]:
    """Detect storage-based reentrancy locks in upgradeable contracts.

    If the contract is upgradeable (proxy pattern) and uses a storage-based
    lock (bool, _status), a new implementation can omit the lock entirely.
    TSTORE locks are safe since transient storage resets each transaction.
    """
    vulns: list[LockVulnerability] = []
    for cname, cbody in contracts:
        # Test upgradeability per-contract: one UUPS/Initializable contract in
        # the repo must not flag every storage-locked contract as at risk. (#1013)
        if not _RE_UPGRADEABLE.search(cbody):
            continue
        lock = _detect_lock_type(cbody)
        if lock == "none":
            continue
        # TSTORE is per-transaction, safe across upgrades
        if "TSTORE" in lock:
            continue
        vulns.append(LockVulnerability(
            pattern="upgradeable-storage-lock",
            contract=cname,
            function="",
            risk="medium",
            note=f"{cname} uses {lock} but contract is upgradeable, so a "
            f"new implementation may omit or bypass the lock",
        ))
    return vulns


def _detect_unguarded_external_calls(
    all_functions: list[dict],
) -> list[LockVulnerability]:
    """Detect unguarded state-writing functions that also make external calls.

    These are the highest-risk reentrancy vectors: the external call is
    the entry point for reentrancy, and the state write is the exploitable
    effect.
    """
    vulns: list[LockVulnerability] = []
    for fn in all_functions:
        if fn["guarded"]:
            continue
        if not fn["state_writes"]:
            continue
        body = fn["body"]
        if _RE_EXTERNAL_CALL.search(body):
            slots = ", ".join(sorted(fn["state_writes"]))
            vulns.append(LockVulnerability(
                pattern="unguarded-external-call",
                contract=fn["contract"],
                function=f"{fn['name']}()",
                risk="critical",
                note=f"{fn['contract']}.{fn['name']}() makes external call "
                f"without reentrancy guard while writing state ({slots})",
            ))
    return vulns


# ── transient-storage accounting checks (EIP-1153) ────────────────────────

_RE_TSTORE_WRITE = re.compile(
    r"\btstore\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\)", re.IGNORECASE)
_RE_TLOAD = re.compile(r"\btload\s*\(", re.IGNORECASE)
_RE_DECISION = re.compile(r"\brequire\s*\(|\bif\s*\(")
_ZERO_VALUES = frozenset({"0", "0x0", "0x00", "false"})


def _detect_dangling_transient(
    contract_name: str,
    contract_body: str,
) -> list[LockVulnerability]:
    """Detect transient (TSTORE) slots written non-zero but never cleared.

    EIP-1153 transient storage persists for the whole transaction, not just one
    call, so a slot set during one call and not reset leaks into later calls in
    the same transaction. A reentrancy lock that both sets ``tstore(slot, 1)``
    and clears ``tstore(slot, 0)`` is fine; a slot only ever written non-zero is
    dangling.
    """
    if not _RE_TSTORE_WRITE.search(contract_body):
        return []

    nonzero: dict[str, str] = {}
    cleared: set[str] = set()
    for m in _RE_TSTORE_WRITE.finditer(contract_body):
        slot = m.group(1).strip()
        val = m.group(2).strip()
        if val in _ZERO_VALUES:
            cleared.add(slot)
        else:
            nonzero.setdefault(slot, val)

    vulns: list[LockVulnerability] = []
    for slot in sorted(set(nonzero) - cleared):
        vulns.append(LockVulnerability(
            pattern="dangling-transient-state",
            contract=contract_name,
            function="",
            risk="medium",
            note=f"{contract_name} writes transient slot {slot} "
            f"(tstore({slot}, {nonzero[slot]})) but never clears it to zero; "
            "EIP-1153 transient storage survives the whole transaction, so the "
            "value leaks into later calls in the same tx (dangling transient "
            "state)",
        ))
    return vulns


def _detect_transient_accounting(
    contract_name: str,
    functions: list[dict],
) -> list[LockVulnerability]:
    """Detect stale or attacker-mutable transient reads in a function body.

    Two hazards: a ``tload`` performed *after* an external call reads a value a
    re-entrant callback may have overwritten (stale read); a ``tload`` that
    gates a ``require``/``if`` decision in a function that also makes an external
    call lets a nested call mutate the transient value the decision depends on.
    """
    vulns: list[LockVulnerability] = []
    for fn in functions:
        body = fn["body"]
        tloads = list(_RE_TLOAD.finditer(body))
        if not tloads:
            continue
        ext = _RE_EXTERNAL_CALL.search(body)
        if not ext:
            continue
        if any(t.start() > ext.start() for t in tloads):
            vulns.append(LockVulnerability(
                pattern="stale-transient-read",
                contract=contract_name,
                function=f"{fn['name']}()",
                risk="medium",
                note=f"{contract_name}.{fn['name']}() reads a transient value "
                "(tload) after an external call; a re-entrant callback can "
                "overwrite the transient slot earlier in the same tx, so the "
                "read observes stale or attacker-chosen data",
            ))
        elif _RE_DECISION.search(body):
            vulns.append(LockVulnerability(
                pattern="transient-gated-decision",
                contract=contract_name,
                function=f"{fn['name']}()",
                risk="high",
                note=f"{contract_name}.{fn['name']}() gates a require/if "
                "decision on a transient value (tload) while making an external "
                "call; a nested call can mutate the transient slot within the "
                "same tx and flip the accounting/authorization check",
            ))
    return vulns


def scan_reentrancy_lock_scope(
    repo: Path,
    scope: dict,
) -> ReentrancyLockScope:
    """Scan source code for reentrancy lock scope and coverage gaps.

    Identifies lock types, maps guarded vs unguarded functions,
    detects shared-state conflicts, and cross-contract lock gaps.
    """
    _log("starting reentrancy lock scope analysis")

    sol_rels = _in_scope_sol_files(repo, scope)
    if not sol_rels:
        _log("no in-scope .sol files found")
        return ReentrancyLockScope()

    # Parse all contracts and functions
    contract_functions: dict[str, list[dict]] = {}
    all_contracts: list[tuple[str, str]] = []
    lock_types_found: set[str] = set()
    all_sources: list[str] = []

    blocks: list[tuple[str, str, str]] = []  # (file, contract, contract body)

    for rel in sol_rels:
        fpath = repo / rel
        try:
            raw = fpath.read_text(errors="replace")
        except OSError:
            continue

        src = _strip_comments(raw)
        if not src.strip():
            continue

        all_sources.append(src)

        contracts = _extract_contract_blocks(src)
        for cname, cbody in contracts:
            all_contracts.append((cname, cbody))
            blocks.append((rel, cname, cbody))

            lock = _detect_lock_type(cbody)
            if lock != "none":
                lock_types_found.add(lock)

    # Collect the declared storage slots across *every* in-scope contract before
    # parsing a single function: a derived contract writes slots declared in its
    # base, which is a separate contract block (usually in another file), so a
    # per-contract set alone would discard those writes as if they were locals.
    # (#2591)
    state_vars: set[str] = set()
    for _rel, _cname, cbody in blocks:
        state_vars |= _declared_state_vars(cbody)

    for rel, cname, cbody in blocks:
        functions = _parse_functions(cbody, state_vars)
        for fn in functions:
            fn["contract"] = cname
            fn["file"] = rel

        contract_functions.setdefault(cname, []).extend(functions)

    if not contract_functions:
        _log("no contracts found")
        return ReentrancyLockScope()

    # Flatten all functions
    all_functions: list[dict] = []
    for fns in contract_functions.values():
        all_functions.extend(fns)

    # Build guarded/unguarded lists
    guarded: list[str] = []
    unguarded: list[str] = []
    for fn in all_functions:
        sig = f"{fn['name']}()"
        if fn["guarded"]:
            if sig not in guarded:
                guarded.append(sig)
        else:
            if sig not in unguarded:
                unguarded.append(sig)

    # Find shared state conflicts
    conflicts = _find_shared_state_conflicts(all_functions)

    # Find cross-contract gaps
    cross_gaps = _find_cross_contract_gaps(contract_functions)

    # ── new behavioral checks ──────────────────────────────────────
    lock_vulns: list[LockVulnerability] = []

    # TSTORE + try/catch bypass, then transient-storage accounting hazards
    for cname, cbody in all_contracts:
        fns = contract_functions.get(cname, [])
        lock_vulns.extend(_detect_tstore_try_catch(cname, cbody, fns))
        lock_vulns.extend(_detect_dangling_transient(cname, cbody))
        lock_vulns.extend(_detect_transient_accounting(cname, fns))

    # Upgradeable contract + storage-based lock
    combined_src = "\n".join(all_sources)
    lock_vulns.extend(
        _detect_upgradeable_lock_risk(all_contracts, combined_src)
    )

    # Unguarded external calls with state writes
    lock_vulns.extend(_detect_unguarded_external_calls(all_functions))

    # Determine lock type and scope
    if lock_types_found:
        lock_type = " + ".join(sorted(lock_types_found))
    else:
        lock_type = "none detected"

    lock_scope = _detect_lock_scope(all_contracts)

    _log(
        f"done: lock={lock_type}, guarded={len(guarded)}, "
        f"unguarded={len(unguarded)}, conflicts={len(conflicts)}, "
        f"cross-contract gaps={len(cross_gaps)}, "
        f"lock vulns={len(lock_vulns)}"
    )

    return ReentrancyLockScope(
        lockType=lock_type,
        lockScope=lock_scope,
        guarded=sorted(guarded),
        unguarded=sorted(unguarded),
        sharedStateConflicts=conflicts,
        crossContractGaps=cross_gaps,
        lockVulnerabilities=lock_vulns,
    )


# ── Soroban authorization scope analysis ──────────────────────────────────

_RE_RS_PUB_FN = re.compile(
    r"\bpub\s+fn\s+(\w+)\s*\(([^)]*)\)",
)

_RE_RS_REQUIRE_AUTH = re.compile(
    r"(?:require_auth|require_auth_for_args)\b",
)

_RE_RS_STORAGE_WRITE = re.compile(
    r"\b(?:env\.storage\(\)|storage)\s*\.\s*(?:persistent|temporary|instance)\s*\(\)\s*\.\s*set\b",
)

_RE_RS_CROSS_CONTRACT = re.compile(
    r"\bclient\.\w+\(|env\.invoke_contract\b",
)

_RE_RS_ADMIN_SET = re.compile(
    r"\bfn\s+(?:set_admin|transfer_admin|initialize)\b",
)


def _parse_soroban_functions(
    file_path: str,
    src: str,
) -> list[dict]:
    """Parse pub fn signatures in Soroban Rust source.

    Returns list of dicts with keys: name, file, has_auth, has_storage_write,
    has_cross_contract, has_env.
    """
    # Strip test modules
    cleaned = re.sub(
        r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{.*", "", src, flags=re.DOTALL,
    )
    functions: list[dict] = []
    for m in _RE_RS_PUB_FN.finditer(cleaned):
        name = m.group(1)
        params = m.group(2)
        # Find the function body — scan for balanced braces
        start = src.find("{", m.end())
        if start == -1:
            continue
        depth = 0
        end = start
        for i in range(start, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        body = src[start:end]

        has_env = "env" in params.lower() or "Env" in params
        has_auth = bool(_RE_RS_REQUIRE_AUTH.search(body))
        has_storage_write = bool(_RE_RS_STORAGE_WRITE.search(body))
        has_cross_contract = bool(_RE_RS_CROSS_CONTRACT.search(body))

        functions.append({
            "name": name,
            "file": file_path,
            "has_env": has_env,
            "has_auth": has_auth,
            "has_storage_write": has_storage_write,
            "has_cross_contract": has_cross_contract,
        })

    return functions


def scan_soroban_auth_scope(
    repo: Path,
    scope: dict,
) -> SorobanAuthScope:
    """Scan Soroban Rust source for authorization coverage gaps.

    Identifies public functions with and without require_auth,
    storage-writing functions lacking auth, and cross-contract call risks.
    """
    _log("starting Soroban auth scope analysis")

    rs_files = _in_scope_rs_files(repo, scope)
    if not rs_files:
        _log("no in-scope .rs files found")
        return SorobanAuthScope()

    all_functions: list[dict] = []
    for rel in rs_files:
        fpath = repo / rel
        try:
            raw = fpath.read_text(errors="replace")
        except OSError:
            continue
        functions = _parse_soroban_functions(rel, raw)
        all_functions.extend(functions)

    if not all_functions:
        _log("no public functions found")
        return SorobanAuthScope()

    guarded: list[str] = []
    unguarded: list[str] = []
    findings: list[SorobanAuthFinding] = []

    for fn in all_functions:
        sig = f"{fn['name']}()"
        if fn["has_auth"]:
            if sig not in guarded:
                guarded.append(sig)
        else:
            if sig not in unguarded:
                unguarded.append(sig)

        # Storage write without auth
        if fn["has_storage_write"] and not fn["has_auth"] and fn["has_env"]:
            findings.append(SorobanAuthFinding(
                pattern="storage-write-no-auth",
                contract=fn["file"],
                function=sig,
                risk="high",
                note=f"{fn['name']}() writes to storage without require_auth",
            ))

        # Cross-contract call without auth
        if fn["has_cross_contract"] and not fn["has_auth"] and fn["has_env"]:
            findings.append(SorobanAuthFinding(
                pattern="cross-contract-no-auth",
                contract=fn["file"],
                function=sig,
                risk="medium",
                note=f"{fn['name']}() makes cross-contract call without require_auth",
            ))

    _log(
        f"done: guarded={len(guarded)}, unguarded={len(unguarded)}, "
        f"findings={len(findings)}"
    )

    return SorobanAuthScope(
        guarded=sorted(guarded),
        unguarded=sorted(unguarded),
        authFindings=findings,
    )


def run_standard_static_analyzers(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
    *,
    environment: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> StaticAnalysis:
    """Phase 3.1.1 — run standard static analyzers.

    Executes Layer 1–4 tools, parses output, returns a
    :class:`StaticAnalysis` with all runs and findings.
    """
    _log("starting standard static analysis")

    # Framework lives on Environment (detect_framework → environment.json), not
    # the Fingerprint — reading it off the fingerprint always came back empty,
    # so is_soroban was always False and the Rust/Soroban analyzers never ran.
    # Read environment first, then fingerprint, then scope.target.framework;
    # substring match, consistent with the P1 dispatchers. (#1010)
    framework = (
        (environment or {}).get("framework")
        or fingerprint.get("framework")
        or scope.get("target", {}).get("framework")
        or ""
    ).lower()
    is_soroban = "soroban" in framework

    path_filters = _build_filter_paths(scope)
    sol_files = _in_scope_sol_files(repo, scope)
    rs_files = _in_scope_rs_files(repo, scope) if is_soroban else []
    _log(f"in-scope .sol files: {len(sol_files)}, .rs files: {len(rs_files)}")

    runs: list[StaticAnalysisRun] = []
    custom_rule_sets: list[str] = []

    # ── notes from threat model context ─────────────────────────────────
    notes = _build_notes(threat_model, attack_surface)

    # ── Source-only scope analysis (no external tool) ───────────────────
    reentrancy_lock_scope = ReentrancyLockScope()
    soroban_auth_scope = SorobanAuthScope()

    if is_soroban:
        soroban_auth_scope = scan_soroban_auth_scope(repo, scope)
    else:
        reentrancy_lock_scope = scan_reentrancy_lock_scope(repo, scope)

    if skip_tools:
        _log("skip_tools=True, skipping all external tools")
        return StaticAnalysis(
            runs=runs,
            customRuleSets=custom_rule_sets,
            reentrancyLockScope=reentrancy_lock_scope,
            sorobanAuthScope=soroban_auth_scope,
            notes=notes,
            # No scanner ran → an empty finding set is "unknown", not clean. (#1279)
            degraded=True,
        )

    if is_soroban:
        # ── Soroban / Rust tools ────────────────────────────────────────
        cargo_root = _find_cargo_workspace_root(repo)
        if cargo_root != repo:
            _log(f"detected Cargo workspace root: {cargo_root}")
        if which("cargo"):
            runs.append(run_cargo_clippy(cargo_root, output_dir=output_dir))
        else:
            _log("cargo not found, skipping clippy")

        # run_cargo_audit invokes `cargo audit`, which needs `cargo` itself on
        # PATH — the standalone `cargo-audit` binary alone can't satisfy the
        # `cargo <subcommand>` dispatch — so the guard must match the invoked
        # binary, not just the plugin. (runner.run degrades if this is wrong.)
        if which("cargo"):
            runs.append(run_cargo_audit(cargo_root, output_dir=output_dir))
        else:
            _log("cargo not found, skipping audit")

        if which("semgrep"):
            runs.append(run_semgrep_rust(cargo_root, output_dir=output_dir, scope=scope))
            custom_rule_sets.append("p/rust")
        else:
            _log("semgrep not found, skipping")

    else:
        # ── Solidity tools ──────────────────────────────────────────────
        # Run the analyzers from the *project* root, not the handed-over repo
        # root, so they see the build config and can resolve remappings. Mirrors
        # the Soroban branch's ``cargo_root``; see _find_solidity_project_root
        # for why a silent 0-finding run was the alternative. (#3301)
        #
        # Once per root, not once in total. A staged multi-project engagement
        # has one root PER DEPLOYED CONTRACT — 16 of them on the target that
        # reported this — and taking the first meant every analyzer ran inside
        # one tree while the artefact reported "9 tools, 887 findings". 106 of
        # 112 in-scope files were never compiled, and no field said so. (#3729)
        sol_roots = _find_solidity_project_roots(repo) or [repo]
        buckets = _partition_by_root(sol_files, repo, sol_roots)
        for sol_root, bucket_files in buckets:
            if sol_root != repo:
                _log(
                    f"detected Solidity project root: {sol_root} "
                    f"({len(bucket_files)} in-scope .sol)"
                )
        if len(buckets) > 1:
            _log(
                f"multi-project repo: {len(buckets)} Solidity project roots, "
                f"running every analyzer once per root"
            )
        # The per-root raw logs overwrite each other under one `raw/` name, so
        # the roster of what was actually analysed is written where a reader
        # looking at those logs will find it.
        save_raw(output_dir, "solidity-project-roots", "\n".join(
            f"{_root_label(repo, r)}\t{len(files)} in-scope .sol"
            for r, files in buckets
        ) or "(none)")

        rooted_runs: list[tuple[str, StaticAnalysisRun]] = []
        for index, (sol_root, bucket_files) in enumerate(buckets):
            label = _root_label(repo, sol_root)
            first_root = index == 0
            # ``sol_files`` are relative to *repo*; the file-list tools run with
            # cwd=sol_root, so rebase them or every path argument misses.
            sol_files_rooted = _rebase_paths(bucket_files, repo, sol_root)
            root_filters = _rebase_filters(path_filters, repo, sol_root)
            root_runs: list[StaticAnalysisRun] = []

            # Layer 1: general-purpose
            if which("slither"):
                root_runs.append(run_slither(
                    sol_root, root_filters, output_dir=output_dir, scope=scope))
            elif first_root:
                _log("slither not found, skipping")

            if which("aderyn"):
                root_runs.append(run_aderyn(
                    sol_root, sol_files_rooted, output_dir=output_dir))
            elif first_root:
                _log("aderyn not found, skipping")

            if which("wake"):
                root_runs.append(run_wake(
                    sol_root, sol_files_rooted, output_dir=output_dir))
            elif first_root:
                _log("wake not found, skipping")

            if which("solhint"):
                root_runs.append(run_solhint(
                    sol_root, sol_files_rooted, output_dir=output_dir))
            elif first_root:
                _log("solhint not found, skipping")

            # Layer 3: research / specialized
            #
            # mythril is NOT run here. It is symbolic execution — minutes per
            # contract against seconds for everything above, and self-capped at
            # 10 targets because it cannot cover a codebase — so bundling it
            # made this whole pass as slow as its slowest member and pushed it
            # past the MCP foreground limit, delaying the fast analyzers triage
            # actually keys off. It is its own registered p3 pass now:
            # `mythril_analysis` / `audit-core mythril-analysis`, folding into
            # the same static-analysis.json. Still ledger-tracked, so it cannot
            # silently sit out — only deliberately deferred. (#3334)

            # Layer 2: competition / specialised
            if which("4naly3er"):
                root_runs.append(run_4naly3er(
                    sol_root, sol_files_rooted, output_dir=output_dir))
            elif first_root:
                _log("4naly3er not found, skipping")

            if which("c4udit"):
                root_runs.append(run_c4udit(
                    sol_root, sol_files_rooted, output_dir=output_dir))
            elif first_root:
                _log("c4udit not found, skipping")

            if which("pyrometer"):
                root_runs.append(run_pyrometer(
                    sol_root, sol_files_rooted, output_dir=output_dir))
            elif first_root:
                _log("pyrometer not found, skipping")

            # Slitherin runs as a slither plugin — need slither present
            if which("slither"):
                root_runs.append(run_slitherin(
                    sol_root, root_filters, output_dir=output_dir))

            # AI-native analyzers
            if which("olympix"):
                root_runs.append(run_olympix(sol_root, output_dir=output_dir))
            elif first_root:
                _log("olympix not found, skipping")

            # Layer 4: meta-frameworks
            if which("semgrep"):
                root_runs.append(run_semgrep(
                    sol_root, output_dir=output_dir, scope=scope))
                if "p/smart-contracts" not in custom_rule_sets:
                    custom_rule_sets.append("p/smart-contracts")
            elif first_root:
                _log("semgrep not found, skipping")

            for row in root_runs:
                # Anchor before merging: a finding the tool reported as
                # `src/Vault.sol` names a different file in each of 16 trees.
                _anchor_run_paths(row, repo, sol_root)
                rooted_runs.append((label, row))

        runs.extend(_merge_runs_by_root(rooted_runs, len(buckets)))
    # ── normalize wrapped-tool lints into the code-hygiene class (#1592) ──
    # Route the already-produced Slither / Solhint / SMTChecker hygiene lints
    # (dead-code, unused-*, events-*, deprecated-standards, assert targets, style
    # / naming) into one LOW-severity code-hygiene view (taxonomy class 34),
    # deduped against the raw tool output. Never re-runs a detector.
    from audit_core.phases.p3_automated_triage.code_hygiene_scan import (
        normalize_run as normalize_code_hygiene_run,
    )
    hygiene_run = normalize_code_hygiene_run(runs)
    # The hygiene normalizer emits a lowercase "low" severity, which violates
    # this module's canonical Title-case invariant (#1030). Re-normalize the
    # appended findings so every severity this module returns is canonical,
    # regardless of the upstream label. (Root-cause fix belongs in
    # code_hygiene_scan.py, but this keeps our output correct either way.)
    for f in hygiene_run.findings:
        canon = _normalize_severity(hygiene_run.tool, f.severity)
        if canon:
            f.severity = canon
    if hygiene_run.findings:
        runs.append(hygiene_run)

    # Every roster analyzer that left no row gets one, naming the binary that
    # was not on PATH. Appended AFTER the code-hygiene normalizer so it does
    # not read a skip row as tool output. (#3742)
    roster = _EXPECTED_SOROBAN_ANALYZERS if is_soroban else _EXPECTED_SOLIDITY_ANALYZERS
    runs.extend(_missing_analyzer_runs(roster, runs))

    total = sum(len(r.findings) for r in runs)
    analyzers_run = sum(
        1 for r in runs if r.status == "ok" and r.tool in {t for t, _ in roster}
    )
    _log(
        f"total: {len(runs)} rows, {total} findings, "
        f"{analyzers_run} of {len(roster)} expected analyzers"
    )

    notes, degraded = _coverage_verdict(runs, notes, roster)
    degraded_tools = _degraded_tools(runs)

    result = StaticAnalysis(
        runs=runs,
        customRuleSets=custom_rule_sets,
        reentrancyLockScope=reentrancy_lock_scope,
        sorobanAuthScope=soroban_auth_scope,
        notes=notes,
        degraded=degraded,
        degradedTools=degraded_tools,
        analyzersExpected=len(roster),
        analyzersRun=analyzers_run,
    )

    # ── save summary ────────────────────────────────────────────────────
    # "Tools run: N" counted `len(runs)`, which after the skip rows above (and
    # after any merge) is a row count, not a run count. The pass that reported
    # this had the honest number — "Tools run: 2" — buried in raw/ while the
    # artefact read as complete; state it both ways so neither can be read as
    # the other. (#3742)
    summary_lines = [
        "=== Phase 3.1.1: Standard Static Analyzers ===",
        "",
        f"Analyzers run: {analyzers_run} of {len(roster)} expected",
        f"Rows written: {len(runs)}",
        f"Total findings: {total}",
    ]
    for r in runs:
        summary_lines.append(f"  {r.tool}: {len(r.findings)} findings")
    summary_lines.append("")
    save_raw(output_dir, "phase-3.1.1-summary", "\n".join(summary_lines))

    return result
