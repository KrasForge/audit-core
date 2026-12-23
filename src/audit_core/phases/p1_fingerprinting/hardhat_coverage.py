"""
Phase 1.5.2 — Hardhat Coverage

Runs ``npx hardhat coverage`` to measure line, branch, function, and
statement coverage for Hardhat-based projects.  Cross-references results
with attack-surface and actor data (reusing the same classification and
cross-referencing logic as 1.5.1).

→ updates attack-surface.json  testCoverage section
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from audit_core.confinement import git_guard
from audit_core.models import CoverageAnalysis
from audit_core.phases.p1_fingerprinting.forge_coverage import (
    _is_zero_coverage,
    check_adversarial_tests,
    classify_low_branch,
    classify_zero_coverage,
    find_untested_critical_paths,
    find_untested_privileged_functions,
)
from audit_core.runner import (
    SANDBOX_REFUSED_RC,
    invalidate_build_info,
    log,
    sandboxed_argv,
    save_raw,
    which,
)
from audit_core.untrusted import untrusted_build_gate

PHASE = "1.5.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── hardhat coverage parsing ───────────────────────────────────────────────

# ``npx hardhat coverage`` terminal output (Istanbul table):
#
# -------------|---------|----------|---------|---------|-------------------
# File         | % Stmts | % Branch | % Funcs | % Lines | Uncovered Line #s
# -------------|---------|----------|---------|---------|-------------------
# contracts/   |         |          |         |         |
#  Vault.sol   |   85.71 |    41.67 |     100 |   83.33 | 45,67
#  Token.sol   |     100 |      100 |     100 |     100 |
# -------------|---------|----------|---------|---------|-------------------
# All files    |   92.31 |    66.67 |     100 |   91.67 |
# -------------|---------|----------|---------|---------|-------------------

_HH_TABLE_LINE = re.compile(
    r"^\s*(\S+\.sol)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|",
    re.MULTILINE,
)

# Columns: file | stmts% | branch% | funcs% | lines%

_HH_DIR_PREFIX = re.compile(
    r"^\s*(\S+/)\s*\|\s*\|\s*\|\s*\|\s*\|",
    re.MULTILINE,
)


def parse_hardhat_coverage(output: str) -> list[dict]:
    """Parse ``npx hardhat coverage`` Istanbul table into per-file records.

    Each record: ``{"file": ..., "line": ..., "statement": ...,
    "branch": ..., "function": ...}``.
    """
    records: list[dict] = []

    # Directory rows set the prefix for the files beneath them. Istanbul either
    # prints the full relative dir on one row (" contracts/utils/") or nests the
    # segments by indentation depth (" contracts/" then "  libraries/"). Track a
    # stack keyed by each row's indentation so a file under contracts/libraries/
    # keeps *both* parents instead of only the closest one — the single-prefix
    # scan dropped the grandparent and turned it into libraries/Foo.sol. (#1830)
    dir_stack: list[tuple[int, str]] = []  # (indent, full_prefix)

    for line in output.splitlines():
        indent = len(line) - len(line.lstrip())

        dm = _HH_DIR_PREFIX.search(line)
        if dm:
            segment = dm.group(1).strip()
            # Drop sibling / deeper directories that are no longer in scope.
            while dir_stack and dir_stack[-1][0] >= indent:
                dir_stack.pop()
            parent = dir_stack[-1][1] if dir_stack else ""
            # A row may already carry the full path (contracts/utils/) or just
            # the child segment (utils/) — only concatenate in the latter case so
            # the parent is never doubled.
            full = segment if (parent and segment.startswith(parent)) else parent + segment
            dir_stack.append((indent, full))
            continue

        m = _HH_TABLE_LINE.search(line)
        if not m:
            continue
        filename = m.group(1).strip()
        try:
            stmts = float(m.group(2))
            branch = float(m.group(3))
            funcs = float(m.group(4))
            lines = float(m.group(5))
        except ValueError:
            # The ``[\d.]+`` cell pattern also matches a lone "." or "1.2.3" on
            # garbled / adversarial reporter output that still fits the row
            # shape. stdout comes verbatim from the untrusted target, and the
            # unguarded float() raised ValueError straight out of
            # run_hardhat_coverage — one bad row killed the whole of Phase
            # 1.5.2. Skip the row and keep the valid ones, matching
            # parse_forge_coverage's contract. (#2895)
            continue

        # Prefix = the deepest directory row shallower than this file row.
        prefix = ""
        for d_indent, d_full in reversed(dir_stack):
            if d_indent < indent:
                prefix = d_full
                break

        full_path = prefix + filename if prefix else filename

        records.append({
            "file": full_path,
            "line": lines,
            "statement": stmts,
            "branch": branch,
            "function": funcs,
        })

    return records


# ── JSON coverage report parsing ──────────────────────────────────────────

def _as_map(value: object) -> dict:
    """Return *value* if it is a ``dict``, else an empty dict.

    The Istanbul JSON is read from the (untrusted) target repo, so a per-file
    ``s`` / ``b`` / ``f`` entry may be missing, ``null``, or the wrong type;
    coercing to ``{}`` keeps the counting logic from raising. (#1830)
    """
    return value if isinstance(value, dict) else {}


def _relativize(filepath: str, repo: Path | None) -> str:
    """Map an Istanbul coverage key onto a repo-relative path.

    ``coverage/coverage-final.json`` keys are ABSOLUTE filesystem paths, but
    every consumer of these records holds repo-relative ones —
    ``attackSurface[].target``, ``lifecycle[].files`` and
    ``asyncBoundaries[].files`` all come from ``_FileScan.path``. Storing the
    key verbatim meant the exact-match cross-reference in
    ``find_untested_critical_paths`` never fired, so a zero-coverage,
    high-priority, lifecycle-critical contract reported *no* untested critical
    path; it also wrote the auditor's absolute filesystem path into
    attack-surface.json (and thence the client report), and made the artifact's
    path shape flip depending on whether the JSON or the terminal-table
    fallback produced the records. Both the repo root as given and its resolved
    form are tried, so a symlinked working directory still matches. A key that
    genuinely lies outside the repo is handed back untouched rather than
    guessed at. (#2898)
    """
    if repo is None:
        return filepath
    try:
        path = Path(filepath)
        if not path.is_absolute():
            return filepath
        roots = [repo, repo.resolve()]
        for probe in (path, path.resolve()):
            for root in roots:
                if probe.is_relative_to(root):
                    return str(probe.relative_to(root))
    except (OSError, ValueError):
        # A key that is not a usable path on this platform (embedded NUL, a
        # name too long to resolve) must degrade to the raw string, never
        # abort the phase. (#2898)
        return filepath
    return filepath


def parse_hardhat_coverage_json(
    coverage_path: Path,
    repo: Path | None = None,
) -> list[dict]:
    """Parse ``coverage/coverage-final.json`` as fallback.

    The JSON format has per-file entries with statement/branch/function maps.
    *repo*, when given, is the target repo root that absolute Istanbul keys are
    made relative to so they match the rest of the pipeline. (#2898)
    """
    try:
        data = json.loads(coverage_path.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []

    records: list[dict] = []
    # A valid-JSON document of the wrong shape (a list, a scalar, …) has no
    # per-file entries; degrade to zero records instead of raising
    # AttributeError on ``data.items()``. (#1830)
    if not isinstance(data, dict):
        return records

    for filepath, info in data.items():
        # Skip a per-file entry that is not itself an object (untrusted repo
        # JSON): ``info.get(...)`` would raise on a list/scalar. (#1830)
        if not isinstance(info, dict):
            continue
        s_map = _as_map(info.get("s"))
        b_map = _as_map(info.get("b"))
        f_map = _as_map(info.get("f"))

        s_total = len(s_map)
        s_hit = sum(1 for v in s_map.values() if isinstance(v, (int, float)) and v > 0) if s_total else 0
        b_total = sum(len(v) for v in b_map.values() if isinstance(v, list)) if b_map else 0
        b_hit = sum(
            1 for v in b_map.values() if isinstance(v, list)
            for c in v if isinstance(c, (int, float)) and c > 0
        ) if b_total else 0
        f_total = len(f_map)
        f_hit = sum(1 for v in f_map.values() if isinstance(v, (int, float)) and v > 0) if f_total else 0

        s_pct = round(s_hit / s_total * 100, 2) if s_total else 0.0
        # A branchless file is N/A (sentinel -1), not 0% branch coverage, so it
        # is excluded from low-branch flagging rather than dragging the file
        # down. (#925)
        b_pct = round(b_hit / b_total * 100, 2) if b_total else -1.0
        f_pct = round(f_hit / f_total * 100, 2) if f_total else 0.0
        l_pct = s_pct  # Istanbul treats lines ≈ statements

        records.append({
            "file": _relativize(filepath, repo),
            "line": l_pct,
            "statement": s_pct,
            "branch": b_pct,
            "function": f_pct,
        })

    return records


# ── untrusted-suite execution (scrubbed env) ────────────────────────────────

# Running coverage loads ``hardhat.config.js`` and executes the target's test
# suite — i.e. arbitrary JS from the (untrusted) repo. To stop a malicious config
# from exfiltrating the auditor's secrets (RPC URLs, API keys, seed mnemonics,
# private keys, cloud creds) the child is handed *only* this allowlist of
# operational, non-secret variables instead of the whole ``os.environ``. (#1830)
_ENV_ALLOWLIST: tuple[str, ...] = (
    # POSIX essentials
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "PWD",
    "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "TERM",
    "TMPDIR", "TMP", "TEMP",
    # Node / npm resolution and cache (no secrets live here)
    "NODE_PATH", "NODE_OPTIONS", "NVM_DIR", "NVM_BIN",
    "NPM_CONFIG_PREFIX", "NPM_CONFIG_CACHE",
    # Windows essentials
    "SystemRoot", "SystemDrive", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "ComSpec", "PATHEXT", "windir",
)


def _scrubbed_env() -> dict[str, str]:
    """Minimal, secret-free environment for the untrusted hardhat run.

    Only :data:`_ENV_ALLOWLIST` variables are passed through; everything else in
    the inherited environment is withheld so ``hardhat.config.js`` / the test
    suite cannot read it. This *replaces* the environment rather than adding to
    it, which is why the coverage run is spawned locally below. (#1830)
    """
    return {k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}


def _run_hardhat_coverage(repo: Path, timeout: int) -> subprocess.CompletedProcess:
    """Spawn ``npx --no-install hardhat coverage``, isolated and scrubbed.

    ``--no-install`` refuses to fetch ``hardhat`` (or anything else) from the
    network, so only code already vendored in the repo runs; the scrubbed
    environment keeps the auditor's secrets out of that code's reach. Mirrors
    ``runner.run``'s graceful-degradation contract — return code 124 on timeout
    and 127 on a missing / non-executable binary — so a hostile or broken config
    degrades to zero coverage records rather than aborting the phase. (#1830)

    Spawning locally used to mean opting out of the sandbox as well as the
    child-env merge; a secret-free environment still leaves the target's suite
    the run of the filesystem. :func:`sandboxed_argv` restores the boundary
    without giving up the replaced environment. (#3332)
    """
    cmd, _backend = sandboxed_argv(
        ["npx", "--no-install", "hardhat", "coverage"], repo
    )
    if _backend.startswith("refused"):
        return subprocess.CompletedProcess(
            cmd, returncode=SANDBOX_REFUSED_RC, stdout="",
            stderr=f"[{PHASE}] hardhat coverage {_backend}",
        )
    try:
        with git_guard(["npx"], repo, confined=_backend != "none"):
            return subprocess.run(
                cmd,
                cwd=repo,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=_scrubbed_env(),
            )
    except subprocess.TimeoutExpired as exc:
        def _text(v: object) -> str:
            if v is None:
                return ""
            return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)

        stderr = _text(exc.stderr)
        note = f"[{PHASE}] `npx hardhat coverage` timed out after {timeout}s"
        return subprocess.CompletedProcess(
            cmd, returncode=124, stdout=_text(exc.stdout),
            stderr=(stderr + "\n" + note) if stderr else note,
        )
    except OSError as exc:
        note = f"[{PHASE}] `npx` could not be executed: {exc}"
        return subprocess.CompletedProcess(
            cmd, returncode=127, stdout="", stderr=note,
        )


# ── orchestrator ────────────────────────────────────────────────────────────


def _mtime(path: Path) -> int | None:
    """Modification time of *path* in ns, or ``None`` when unavailable.

    Used to tell a ``coverage-final.json`` this run actually wrote from one the
    target committed to git (or one an earlier run left behind); an unreadable
    path degrades to ``None``, never raises. (#3065)
    """
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None


#: What a Hardhat/Truffle suite is written in. Solidity is included because a
#: Foundry-style `.t.sol` under `test/` is still a test this project brought.
_HARDHAT_TEST_SUFFIXES = (".js", ".ts", ".mjs", ".cjs", ".sol")


def hardhat_test_files(repo: Path) -> list[str]:
    """Repo-relative test files a Hardhat run has to work with. (#3468)

    The sibling of :func:`forge_coverage.forge_test_files`: the Hardhat suite
    lives in JS/TS, so counting `.sol` alone would call every Hardhat project
    untested.
    """
    root = Path(repo)
    seen: list[str] = []
    for base in (root / "test", root / "tests"):
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in _HARDHAT_TEST_SUFFIXES:
                continue
            try:
                rel = path.relative_to(root).as_posix()
            except ValueError:
                continue
            if "node_modules" in rel or "audit-core" in rel:
                continue
            if rel not in seen:
                seen.append(rel)
    return seen


def is_hardhat_project(repo: Path) -> bool:
    return any(repo.glob("hardhat.config.*"))


def run_hardhat_coverage(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    attack_surface: dict,
    actors: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> CoverageAnalysis:
    """Phase 1.5.2 — run hardhat coverage and analyze results.

    Returns a populated CoverageAnalysis.
    """
    _log("starting hardhat coverage analysis")

    records: list[dict] = []
    # Why coverage data is missing / partial, when it is. Without it an empty
    # result reads as "nothing untested" — the "empty ≠ clean" trap. Stated up
    # front in the raw analysis text below. (#3065)
    degraded: str | None = None

    # `hardhat coverage` compiles and runs the target's own suite, so it takes
    # the same untrusted-code gate as the Phase-1 build. This runner never
    # asked, which is the other half of how the gate was bypassable. (#3332)
    gate = untrusted_build_gate()
    # With no config, Hardhat walks to the filesystem root and then prompts to
    # create a project. On a Foundry target that cost minutes to learn nothing.
    has_config = is_hardhat_project(repo)

    if not skip_tools and has_config and which("npx") and gate.allowed:
        _log("running npx --no-install hardhat coverage (scrubbed env)")
        json_path = repo / "coverage" / "coverage-final.json"
        # Snapshot the report's mtime *before* the run so a coverage-final.json
        # the (untrusted) target ships in git — or one a previous run left
        # behind — can be told apart from one this run wrote. (#3065)
        pre_mtime = _mtime(json_path)
        result = _run_hardhat_coverage(repo, timeout=900)
        # Whatever the outcome, the build cache is now describing INSTRUMENTED
        # sources: solidity-coverage rewrites every `.sol` in place, compiles,
        # and restores the originals, so `artifacts/` survives with source maps
        # for text that is no longer on disk -- and NEWER than the sources, so
        # every mtime freshness check reads it as maximally current. p1 runs
        # coverage and p3 runs slither, so on the ordinary pipeline order
        # slither died with `InvalidCompilation: ... falls outside the cached
        # source` and contributed 0 findings while 73 other detectors reported
        # normally. Invalidated unconditionally: a run that failed part-way
        # through instrumentation leaves the same wrong artifacts. (#3474)
        dropped = invalidate_build_info(repo)
        if dropped:
            _log(
                f"dropped {', '.join(dropped)}: the build cache now describes "
                f"coverage-instrumented sources, so the next slither run must "
                f"recompile"
            )
        save_raw(output_dir, "hardhat-coverage-stdout", result.stdout)
        if result.stderr:
            save_raw(output_dir, "hardhat-coverage-stderr", result.stderr)

        if result.returncode == 0:
            # Primary: JSON coverage report
            if json_path.exists():
                # Pass ``repo`` so the absolute Istanbul keys land as
                # repo-relative paths the cross-reference can match. (#2898)
                records = parse_hardhat_coverage_json(json_path, repo)
                _log(f"parsed {len(records)} records from coverage-final.json")

            # Fallback: terminal table (regex-based)
            if not records:
                records = parse_hardhat_coverage(result.stdout)
                _log(f"parsed {len(records)} contract coverage records from terminal (fallback)")

            # Save lcov.info if generated
            lcov_path = repo / "coverage" / "lcov.info"
            if lcov_path.exists():
                lcov_content = lcov_path.read_text(errors="replace")
                save_raw(output_dir, "hardhat-coverage-lcov", lcov_content)
                _log("saved lcov.info")
        else:
            _log(f"hardhat coverage failed (exit {result.returncode})")

            # The JSON fallback used to fire on *any* non-zero exit and on the
            # mere existence of coverage/coverage-final.json — so an unusable
            # npx (127) or a killed run (124) still passed off a report the
            # target committed to git (or a stale one from an earlier run) as
            # this run's measured coverage, i.e. "no coverage gaps" straight out
            # of a file the untrusted target controls. A tool that could not run
            # must no-op, so those two codes read no report at all; any other
            # non-zero exit (a failing test in the target suite is routine on an
            # audit snapshot) may still use the report — but only the one this
            # run actually wrote. (#3065)
            post_mtime = _mtime(json_path)
            wrote_report = post_mtime is not None and post_mtime != pre_mtime
            if result.returncode in (124, 127):
                degraded = (
                    f"hardhat coverage could not run (exit {result.returncode}); "
                    "any coverage-final.json on disk is not this run's and was "
                    "not read"
                )
                _log(degraded)
            elif wrote_report:
                records = parse_hardhat_coverage_json(json_path, repo)
                _log(f"parsed {len(records)} records from coverage-final.json (fallback)")
                degraded = (
                    f"hardhat coverage exited {result.returncode} (failing tests "
                    "in the target suite); coverage read from the "
                    "coverage-final.json this run still wrote"
                )
            else:
                degraded = (
                    f"hardhat coverage failed (exit {result.returncode}) and "
                    "wrote no coverage report this run"
                )
                _log(degraded)
    elif skip_tools:
        degraded = "hardhat coverage not run (--skip-tools)"
        _log("skipping npx (--skip-tools)")
    elif not has_config:
        degraded = f"no hardhat.config.* in {repo.name}: not a Hardhat project"
        _log(degraded)
    elif not which("npx"):
        degraded = "npx not found on PATH"
        _log("npx not found on PATH")
    else:
        # npx is installed and not skipped — the gate is why nothing ran, and
        # reporting a missing binary would send the operator to install a tool
        # they already have. (#3332)
        degraded = gate.reason
        _log(gate.reason)

    # The mirror of #3468: solidity-coverage on a project with no test file
    # also exits 0 and reports every contract at 0%. Same rule -- a run that
    # collected no test measured nothing, however well-formed its report is.
    # Both halves required, for the reasons the forge sibling documents.
    test_files = hardhat_test_files(repo)
    all_zero = bool(records) and all(_is_zero_coverage(r) for r in records)
    if all_zero and not test_files and not degraded:
        degraded = (
            f"no test file under test/ or tests/: hardhat coverage "
            f"instrumented {len(records)} contract(s) and ran no test, so "
            f"every 0% it reported is UNMEASURED, not measured zero"
        )
        _log(degraded)
        records = []

    # Classify (reuse forge_coverage classifiers)
    zero_cov = classify_zero_coverage(records)
    low_branch = classify_low_branch(records)
    _log(f"zero coverage: {len(zero_cov)} files")
    _log(f"low branch coverage: {len(low_branch)} files")

    # Cross-reference (reuse forge_coverage cross-ref functions)
    untested_critical = find_untested_critical_paths(
        zero_cov, low_branch, attack_surface,
    )
    _log(f"untested critical paths: {len(untested_critical)}")

    untested_privileged = find_untested_privileged_functions(
        zero_cov, low_branch, actors,
    )
    _log(f"untested privileged functions: {len(untested_privileged)}")

    adversarial = check_adversarial_tests(fingerprint)
    _log(f"adversarial tests exist: {adversarial}")

    cov_result = CoverageAnalysis(
        zeroCoverage=zero_cov,
        lowBranchCoverage=low_branch,
        untestedCriticalPaths=untested_critical,
        untestedPrivilegedFunctions=untested_privileged,
        adversarialTestsExist=adversarial,
        source="hardhat",
        degraded=degraded or "",
    )

    # Save raw summary. An empty result whose cause is a tool that could not run
    # must not read as a clean bill of health, so the degradation is stated up
    # front — the same "empty ≠ clean" contract the forge sibling carries. (#3065)
    notes: list[str] = []
    if degraded:
        notes.append(f"NOTE: {degraded}.")
    if not records:
        notes.append(
            "NOTE: no coverage data parsed. Coverage is UNKNOWN here, not clean.",
        )

    lines = [
        "=== Phase 1.5.2: Hardhat Coverage Analysis ===",
        "",
        *([*notes, ""] if notes else []),
        f"Contracts scanned: {len(records)}",
        f"Zero coverage: {len(zero_cov)}",
        f"Low branch coverage (<50%): {len(low_branch)}",
        f"Untested critical paths: {len(untested_critical)}",
        f"Untested privileged functions: {len(untested_privileged)}",
        f"Adversarial tests exist: {adversarial}",
        "",
        "--- Zero Coverage ---",
        *([f"  {f}" for f in zero_cov] or ["  (none)"]),
        "",
        "--- Low Branch Coverage ---",
        *([
            f"  {e.contract}: statement={e.statement}%, branch={e.branch}%"
            for e in low_branch
        ] or ["  (none)"]),
        "",
        "--- Untested Critical Paths ---",
        *([f"  {p}" for p in untested_critical] or ["  (none)"]),
        "",
        "--- Untested Privileged Functions ---",
        *([f"  {f}" for f in untested_privileged] or ["  (none)"]),
        "",
        "--- Per-File Coverage ---",
        *([
            f"  {r['file']}: line={r['line']}% stmt={r['statement']}% "
            f"branch={r['branch']}% func={r['function']}%"
            for r in records
        ] or ["  (none: hardhat not available or failed)"]),
    ]
    save_raw(output_dir, "hardhat-coverage-analysis", "\n".join(lines))

    _log("done")
    return cov_result
