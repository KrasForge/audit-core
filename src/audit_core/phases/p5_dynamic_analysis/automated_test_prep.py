"""
Phase 5A — Automated Test Prep

Runs three unattended modules:
  5A.1 — Existing Test Suite Execution  (forge test / npx hardhat test / ape test
                                         / cargo test for Soroban)
  5A.2 — Automated Invariant Discovery  (trace2inv / invcon-plus / invsol
                                         / kani for Soroban)
  5A.3 — Differential Test Scaffold Gen (ERC-4626 preview-vs-execution stubs
                                         / SEP-41 token differential for Soroban)

Pass ``fingerprint={"framework": "soroban"}`` to activate Soroban paths.
→ writes ``test-prep.json``
"""

from __future__ import annotations

import json
import os
import re
import textwrap
from pathlib import Path

from audit_core.models import (
    DifferentialScaffold,
    DiscoveredInvariant,
    ExistingSuiteResults,
    SuitePrep,
)
from audit_core.phases.p1_fingerprinting.forge_coverage import (
    parse_forge_coverage,
    records_to_test_coverage,
)
from audit_core.runner import (
    FORK_ENV,
    exposed_credentials,
    log,
    run,
    save_raw,
    which,
)
from audit_core.untrusted import untrusted_build_gate

PHASE = "5A"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── 5A.1  Existing Test Suite Execution ──────────────────────────────────


def _detect_framework(repo: Path, scope: dict) -> str:
    """Detect the test framework from scope.json or filesystem heuristics.

    Returns ``"soroban"`` when a ``Cargo.toml`` containing ``soroban-sdk``
    is found; ``"cargo"`` for generic Rust crates without soroban-sdk.
    """
    # `.get("framework", "")` returns None when the key is present but null
    # (``{"framework": null}``) — guard with ``or ""`` so ``.lower()`` never
    # hits ``None``. (#1793)
    framework = ((scope.get("target") or {}).get("framework") or "").lower()
    if framework:
        return framework

    # The same probe scope_recon runs, not a second copy of it: this one used to
    # repeat the root-only lookup, so a nested project layout (the contest
    # snapshot `repo/contracts/hardhat.config.ts`) degraded p5 exactly the way
    # it degraded p0 — and it degraded p5 *again* when scope.json had already
    # been fixed by hand, because the fallback disagreed with the artefact.
    # (#3406)
    from audit_core.phases.p0_scoping.scope_recon import (
        detect_framework as _scope_framework,
    )

    if detected := _scope_framework(repo):
        return detected
    cargo_toml = repo / "Cargo.toml"
    if cargo_toml.exists():
        try:
            content = cargo_toml.read_text(errors="replace")
        except OSError:
            content = ""
        if "soroban-sdk" in content:
            return "soroban"
        return "cargo"
    return ""


def _forge_gas(t: dict) -> int:
    """Gas for a forge test result, read from the tagged ``kind`` enum.

    forge nests gas under ``kind`` — ``{"Unit": {"gas": N}}``,
    ``{"Standard": N}``, ``{"Fuzz": {"mean_gas": N, …}}`` — not a top-level
    ``gas`` field. Falls back to a top-level ``gas`` for older shapes. (#1109)
    """
    kind = t.get("kind")
    if isinstance(kind, dict):
        for v in kind.values():
            if isinstance(v, dict):
                for key in ("gas", "mean_gas", "median_gas"):
                    g = v.get(key)
                    if isinstance(g, (int, float)) and g > 0:
                        return int(g)
            elif isinstance(v, (int, float)) and v > 0:
                return int(v)
    g = t.get("gas", 0)
    return int(g) if isinstance(g, (int, float)) and g > 0 else 0


def parse_forge_test_json(raw: str) -> ExistingSuiteResults:
    """Parse ``forge test --json`` output into *ExistingSuiteResults*."""
    results = ExistingSuiteResults(framework="foundry")
    if not raw or not raw.strip():
        return results

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return results

    gas_entries: dict[str, int] = {}

    # forge --json is single-nested: {"path:Contract": {"test_results": {...},
    # "duration": …, "warnings": […]}}. The previous double loop consumed the
    # suite id in the outer loop and then iterated the suite's OWN fields
    # (test_results/duration/warnings) — so test_results was never found and
    # totalTests stayed 0. (#1109)
    for _suite_id, suite in data.items():
        if not isinstance(suite, dict):
            continue
        test_results = suite.get("test_results") or {}
        if isinstance(test_results, dict):
            # forge maps "testName()" → result; a list is also tolerated.
            items = [
                {**v, "test": v.get("test") or v.get("name") or k}
                for k, v in test_results.items() if isinstance(v, dict)
            ]
        elif isinstance(test_results, list):
            items = [t for t in test_results if isinstance(t, dict)]
        else:
            items = []
        for t in items:
            results.totalTests += 1
            status = t.get("status", "")
            name = t.get("test", "") or t.get("name", "")
            if status == "Success":
                results.passed += 1
            elif status == "Failure":
                results.failed += 1
                if name:
                    results.failedTests.append(name)
            elif status == "Skipped":
                results.skipped += 1

            gas = _forge_gas(t)
            if name and gas > 0:
                gas_entries[name] = gas

    if gas_entries:
        results.gasReport = gas_entries

    return results


def _json_object_in(raw: str) -> dict | None:
    """The first complete top-level JSON object in *raw*, else ``None``. (#2282)

    ``npx hardhat test --reporter json`` prefixes stdout with compile output
    ("Compiled 3 Solidity files successfully (evm target: paris)."), which broke
    ``json.loads`` outright. The #1123 compile-failed guard only fires on a
    non-zero exit, so a fully passing suite was recorded as
    ``totalTests=0, passed=0, failed=0, status="ok"`` — an empty baseline 5B
    then inherited. Scan for the first ``{`` and take the brace-balanced span,
    ignoring braces inside string literals.
    """
    start = raw.find("{")
    while start != -1:
        depth = 0
        in_str = False
        escaped = False
        for i in range(start, len(raw)):
            c = raw[i]
            if in_str:
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == '"':
                    in_str = False
                continue
            if c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(raw[start:i + 1])
                    except json.JSONDecodeError:
                        break
                    return obj if isinstance(obj, dict) else None
        start = raw.find("{", start + 1)
    return None


def parse_hardhat_test_json(raw: str) -> ExistingSuiteResults:
    """Parse Hardhat mocha JSON reporter output.

    Tolerates the compile preamble hardhat writes before the JSON body. (#2282)
    """
    results = ExistingSuiteResults(framework="hardhat")
    if not raw or not raw.strip():
        return results

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = _json_object_in(raw)
        if data is None:
            return results
    if not isinstance(data, dict):
        return results

    stats = data.get("stats") or {}
    results.totalTests = stats.get("tests", 0)
    results.passed = stats.get("passes", 0)
    results.failed = stats.get("failures", 0)
    results.skipped = stats.get("pending", 0)

    for failure in data.get("failures") or []:
        title = failure.get("fullTitle", "") or failure.get("title", "")
        if title:
            results.failedTests.append(title)

    return results


#: Hardhat rejecting the JSON reporter outright. `--reporter` is not a `test`
#: task param on Hardhat < ~2.11, so the command dies with HH305 before running
#: a single test — and the JSON parser then sees no tests, which #1123's
#: non-zero-exit-with-no-tests rule stamps "compile-failed". A healthy 445-test
#: suite is reported as a codebase that does not compile. (#3333)
_HARDHAT_NO_REPORTER_RE = re.compile(
    r"HH305|[Uu]nrecognized param\s+--reporter", re.IGNORECASE
)

#: mocha's default (spec) reporter epilogue: "445 passing (25s)", "1 failing",
#: "2 pending". Each is optional and they appear on separate lines.
_MOCHA_PASSING_RE = re.compile(r"^\s*(\d+)\s+passing\b", re.MULTILINE)
_MOCHA_FAILING_RE = re.compile(r"^\s*(\d+)\s+failing\b", re.MULTILINE)
_MOCHA_PENDING_RE = re.compile(r"^\s*(\d+)\s+pending\b", re.MULTILINE)


def parse_hardhat_spec_output(raw: str) -> ExistingSuiteResults:
    """Parse mocha's default (spec) reporter epilogue. (#3333)

    The fallback for a Hardhat too old to accept ``--reporter json``. Only the
    tallies are recoverable this way — mocha's spec output interleaves failure
    text with the tree, so ``failedTests`` stays empty rather than being filled
    with guesses.
    """
    results = ExistingSuiteResults(framework="hardhat")
    if not raw or not raw.strip():
        return results

    def _count(pattern: re.Pattern) -> int:
        m = pattern.search(raw)
        return int(m.group(1)) if m else 0

    results.passed = _count(_MOCHA_PASSING_RE)
    results.failed = _count(_MOCHA_FAILING_RE)
    results.skipped = _count(_MOCHA_PENDING_RE)
    results.totalTests = results.passed + results.failed + results.skipped
    return results


def parse_ape_test_json(raw: str) -> ExistingSuiteResults:
    """Parse ``ape test`` output (line-based, not JSON)."""
    results = ExistingSuiteResults(framework="ape")
    if not raw or not raw.strip():
        return results

    # pytest/ape lists outcomes in an arbitrary order (failures come first on
    # a failing run, e.g. "1 failed, 4 passed, 2 skipped"), so match each
    # keyword independently rather than assuming passed appears first.
    def _count(keyword: str) -> int:
        m = re.search(rf"(\d+)\s+{keyword}", raw)
        return int(m.group(1)) if m else 0

    results.passed = _count("passed")
    results.failed = _count("failed")
    results.skipped = _count("skipped")
    # pytest/ape reports collection and fixture failures under `error(s)` — a
    # test module that failed to import never ran at all. Those were neither
    # counted nor surfaced, and because totalTests was > 0 the #1123 non-zero
    # exit guard did not fire either: `1 passed, 3 errors` was recorded as a
    # clean run with zero failures while three quarters of the suite never
    # executed. Count them as failures (they are not passes) and flag the run.
    # (#2283)
    errors = _count("errors") or _count("error")
    results.failed += errors
    results.totalTests = results.passed + results.failed + results.skipped
    if errors:
        results.status = "errored"
        results.skippedReason = (
            f"{errors} pytest collection/fixture error(s). Those tests never "
            "executed, so the suite result is incomplete"
        )
        results.failedTests.append(f"<{errors} collection/fixture error(s)>")

    # Collect FAILED lines
    for line in raw.splitlines():
        if line.strip().startswith("FAILED"):
            results.failedTests.append(line.strip())

    return results


def parse_cargo_test_output(raw: str) -> ExistingSuiteResults:
    """Parse ``cargo test`` text output into *ExistingSuiteResults*.

    Handles the standard cargo test output format::

        test token::tests::test_transfer ... ok
        test token::tests::test_auth ... FAILED
        test result: FAILED. 1 passed; 1 failed; 0 ignored; ...
    """
    results = ExistingSuiteResults(framework="soroban")
    if not raw or not raw.strip():
        return results

    # Parse individual test lines
    test_re = re.compile(r"^test (.+?) \.\.\.\s+(ok|FAILED|ignored)$", re.MULTILINE)
    for m in test_re.finditer(raw):
        name, status = m.group(1).strip(), m.group(2)
        results.totalTests += 1
        if status == "ok":
            results.passed += 1
        elif status == "FAILED":
            results.failed += 1
            results.failedTests.append(name)
        else:
            results.skipped += 1

    # Fall back to summary line when individual lines aren't present
    if results.totalTests == 0:
        summary = re.search(
            r"test result:.*?(\d+) passed.*?(\d+) failed.*?(\d+) ignored",
            raw,
        )
        if summary:
            results.passed = int(summary.group(1))
            results.failed = int(summary.group(2))
            results.skipped = int(summary.group(3))
            results.totalTests = results.passed + results.failed + results.skipped

    return results


# ── 5A.1  Coverage collection (feeds the 5B coverage-gap aggregation) ─────

# Istanbul / solidity-coverage (`hardhat coverage`) summary row, e.g.
#   " contracts/Vault.sol |  85.71 |  66.67 |  50.00 |  85.71 |  42,43 |"
# columns: File | % Stmts | % Branch | % Funcs | % Lines | Uncovered Lines.
# Separator/header rows never match — their metric cells carry no digits.
_ISTANBUL_ROW = re.compile(
    r"^\s*([^|]+?)\s*\|"
    r"\s*([\d.]+)\s*\|"   # % statements
    r"\s*([\d.]+)\s*\|"   # % branches
    r"\s*([\d.]+)\s*\|"   # % functions
    r"\s*([\d.]+)\s*\|",  # % lines
    re.MULTILINE,
)


def parse_hardhat_coverage(raw: str) -> dict:
    """Reduce ``hardhat coverage`` (solidity-coverage) table output to a summary.

    Returns overall line/statement/branch/function percentages (from the
    ``All files`` row) plus the per-file paths at 0% line coverage under
    ``zeroCoverage``.  Empty dict when the table cannot be parsed.
    """
    overall: dict = {}
    zero_cov: list[str] = []
    for m in _ISTANBUL_ROW.finditer(raw):
        name = m.group(1).strip()
        stmt, branch, func, line = (float(m.group(i)) for i in (2, 3, 4, 5))
        if name.lower().startswith("all files"):
            overall = {
                "line": line, "statement": stmt,
                "branch": branch, "function": func,
            }
        elif name.endswith(".sol") and line == 0.0:
            zero_cov.append(name)
    if not overall and not zero_cov:
        return {}
    overall["zeroCoverage"] = zero_cov
    return overall


def _rel(path: Path, repo: Path) -> str:
    """*path* relative to *repo*, ``""`` for the repo root itself."""
    try:
        rel = Path(path).relative_to(repo).as_posix()
    except ValueError:
        return str(path)
    return "" if rel == "." else rel


def suite_roots(repo: Path, framework: str) -> list[Path]:
    """Every directory *framework*'s suite can be driven from, shallowest first.

    5A.1 detected the framework with the nested-aware `find_project_root`
    (#3406) and then ran the suite tool with ``cwd=repo`` regardless. On a
    per-chain monorepo — `repo/ether/hardhat.config.ts`, `repo/tron/…`, nothing
    at the top — that is `npx hardhat test` in a directory holding no Hardhat
    config, so the tool dies with ``HHE3: No Hardhat config file found``, exits
    1, parses to zero tests, and the #1123 guard stamps the result
    ``compile-failed``. A 122-test suite that passes in 10s was recorded as a
    codebase that does not compile, and 5B's mutation lane was about to take
    that as its baseline — where a red/absent baseline makes every mutant a
    false SURVIVOR and the mutation score fiction. (#3801)

    The resolution is deliberately NOT a fourth private copy: it is
    `environment_setup._build_roots` (#3708), the same function
    `hardhat_coverage` and `coverage_analysis` already import, so a root-
    discovery rule that improves in one module cannot leave this one behind.
    Frameworks with no EVM build config (ape, cargo, soroban) keep running at
    the repo root, which is where their own manifests are resolved from.
    """
    if framework not in ("foundry", "hardhat"):
        return [repo]
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _build_roots,
    )

    return _build_roots(repo, framework) or [repo]


def _collect_coverage(
    repo: Path,
    framework: str,
    *,
    output_dir: Path | None = None,
) -> dict:
    """5A.1 — run the framework's coverage tool, reduce it to a summary dict.

    doc 5A.1 mandates a coverage report whose zero-coverage entries feed the 5B
    coverage-gap aggregation; without this ``ExistingSuiteResults.coverage``
    stayed ``{}`` and that feed was always empty. Foundry uses
    ``forge coverage --report summary`` and Hardhat ``npx hardhat coverage``.

    Gated on tool availability: when the coverage tool (or a supported
    framework) is unavailable this degrades to a flagged, empty dict
    (``{"collected": False}``) carrying no numeric coverage — so 5B can tell
    "no data" from a genuine 0% — and never crashes. (#1122)

    Measuring coverage means *executing the target's suite*, so it takes the
    same untrusted-code gate as running it outright. (#3332)
    """
    gate = untrusted_build_gate()
    if not gate.allowed:
        return {
            "tool": f"{framework or 'unknown'} coverage",
            "collected": False,
            "skippedReason": gate.reason,
        }

    if framework == "foundry" and which("forge"):
        cmd = ["forge", "coverage", "--report", "summary"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=repo, sandbox=gate.sandbox, env_passthrough=FORK_ENV)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "forge-coverage", combined)
        records = parse_forge_coverage(result.stdout or "")
        if not records:
            # `records_to_test_coverage([])` defaults every percentage to 0.0, so
            # a coverage run that produced no parseable table was indistinguishable
            # from a genuine 0% — exactly the distinction #1122 exists to preserve.
            # 5B's `_baseline_coverage_pct` then read 0.0 (not None) and the report
            # claimed the existing suite had 0% coverage rather than that coverage
            # could not be measured. (#2245)
            _log("forge coverage produced no parseable summary table")
            return {
                "tool": "forge coverage",
                "collected": False,
                "skippedReason": (
                    f"forge coverage exited {result.returncode} with no parseable "
                    "summary table, so coverage is unmeasured, not 0%"
                ),
            }
        cov = records_to_test_coverage(records)[0]
        return {
            "tool": "forge coverage",
            "collected": True,
            "line": cov.linePercent,
            "statement": cov.statementPercent,
            "branch": cov.branchPercent,
            "function": cov.functionPercent,
            "zeroCoverage": cov.zeroCoverage,
            "lowBranchCoverage": cov.lowBranchCoverage,
        }

    if framework == "hardhat" and which("npx"):
        cmd = ["npx", "hardhat", "coverage"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=repo, sandbox=gate.sandbox, env_passthrough=FORK_ENV)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "hardhat-coverage", combined)
        summary = parse_hardhat_coverage(combined)
        summary.update({"tool": "hardhat coverage", "collected": True})
        return summary

    _log(f"coverage tool unavailable for framework {framework or '(none)'}")
    return {"tool": f"{framework or 'unknown'} coverage", "collected": False}


#: Frameworks audit-core knows how to run, mapped to the binary each needs.
#: `scope_recon.detect_framework` can also emit truffle/brownie/…, which have no
#: runner here — those used to fall through to a default-``ok`` empty result.
#: (#2244)
_SUPPORTED_SUITE_FRAMEWORKS = {
    "foundry": "forge",
    "hardhat": "npx",
    "ape": "ape",
    "soroban": "cargo",
    "cargo": "cargo",
}
#: `runner.run` reports a killed-on-timeout process with the conventional 124.
_TIMEOUT_RC = 124
#: Budget for the project's own suite. The bare 600s default killed large
#: protocols' suites mid-run (12+ minutes is normal for a big Foundry repo) and
#: the truncated output then parsed to zero tests. (#2327)
_SUITE_TIMEOUT = 1800


def _not_run(framework: str, reason: str) -> ExistingSuiteResults:
    """An explicitly *not executed* suite result. (#2244)

    Zero counts with ``status="ok"`` read downstream as a passing empty suite;
    ``not-run`` plus a reason says the baseline was never established.
    """
    return ExistingSuiteResults(
        framework=framework, status="not-run", skippedReason=reason)


def run_existing_test_suite(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ExistingSuiteResults:
    """5A.1 — Run the project's own test suite, return structured results.

    After the suite runs, the framework's coverage tool is invoked and the
    reduced report attached to ``results.coverage`` (doc 5A.1) — its
    zero-coverage entries feed the 5B coverage-gap aggregation. Coverage
    collection gates on tool availability and degrades to a flagged, empty
    dict when unavailable. (#1122)
    """
    framework = _detect_framework(repo, scope)
    _log(f"detected framework: {framework or '(none)'}")

    # Every not-run path used to return the default `status="ok"` with zero
    # counts, empty coverage and no reason — indistinguishable from a genuinely
    # passing empty suite. 5B's `_finalise_agg` then copied
    # `existingSuitePassed=0, existingSuiteFailed=0` into test-workspace.json and
    # downstream phases read a clean baseline that was never established. (#2244)
    if skip_tools:
        return _not_run(framework, "skipped (--skip-tools)")
    if not framework:
        return _not_run(
            framework,
            "no supported test framework detected, so the project's own suite "
            "was not run and 0 passed / 0 failed is unknown, not clean",
        )
    if framework not in _SUPPORTED_SUITE_FRAMEWORKS:
        return _not_run(
            framework,
            f"framework '{framework}' has no audit-core suite runner, so the "
            "project's own suite was not run",
        )

    # Running the target's own suite is running the target's own code, exactly
    # what Phase 1 gates before building. This phase never asked, so advancing
    # one phase silently bypassed that gate. Ask the same question, the same
    # way, and isolate the answer. (#3332)
    gate = untrusted_build_gate()
    if not gate.allowed:
        return _not_run(framework, gate.reason)

    # WHERE the suite tool is invoked, not just which one. See `suite_roots`:
    # the framework string was already nested-aware and the working directory
    # was not. (#3801)
    roots = suite_roots(repo, framework)
    run_root = roots[0]
    if run_root != repo:
        _log(f"suite root: {_rel(run_root, repo)} (no {framework} config at "
             f"the repo root)")
    if len(roots) > 1:
        _log(f"{len(roots)} {framework} roots found "
             f"({', '.join(_rel(r, repo) or '.' for r in roots)}); driving "
             f"{_rel(run_root, repo) or '.'} - the others were NOT run")

    results: ExistingSuiteResults | None = None
    if framework == "foundry" and which("forge"):
        cmd = ["forge", "test", "--json"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=run_root, timeout=_SUITE_TIMEOUT, sandbox=gate.sandbox,
                     env_passthrough=FORK_ENV)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "forge-test", combined)
        results = parse_forge_test_json(result.stdout or "")

    elif framework == "hardhat" and which("npx"):
        cmd = ["npx", "hardhat", "test", "--reporter", "json"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=run_root, timeout=_SUITE_TIMEOUT, sandbox=gate.sandbox,
                     env_passthrough=FORK_ENV)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        # Hardhat < ~2.11 has no `--reporter` param on the `test` task and dies
        # with HH305 before running anything. Retry with the default reporter
        # rather than letting "0 tests parsed" become "compile-failed". (#3333)
        if _HARDHAT_NO_REPORTER_RE.search(combined):
            cmd = ["npx", "hardhat", "test"]
            _log("hardhat rejected --reporter json (HH305); retrying: "
                 f"{' '.join(cmd)}")
            result = run(cmd, cwd=run_root, timeout=_SUITE_TIMEOUT,
                         sandbox=gate.sandbox, env_passthrough=FORK_ENV)
            combined = (result.stdout or "") + "\n" + (result.stderr or "")
            save_raw(output_dir, "hardhat-test", combined)
            results = parse_hardhat_spec_output(combined)
        else:
            save_raw(output_dir, "hardhat-test", combined)
            results = parse_hardhat_test_json(result.stdout or "")

    elif framework == "ape" and which("ape"):
        cmd = ["ape", "test", "-q"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=run_root, timeout=_SUITE_TIMEOUT, sandbox=gate.sandbox,
                     env_passthrough=FORK_ENV)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "ape-test", combined)
        results = parse_ape_test_json(combined)

    elif framework in ("soroban", "cargo") and which("cargo"):
        # Plain `cargo test` already prints the per-test "test <name> ... ok"
        # lines the parser expects. `--test-output immediate` is NOT a libtest
        # flag: it aborts the harness (exit 101) with zero test lines, so even a
        # fully passing suite parsed to 0 tests and got stamped "compile-failed"
        # (false negative into 5B/5C). (#1793)
        cmd = ["cargo", "test", "--all"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=run_root, timeout=_SUITE_TIMEOUT, sandbox=gate.sandbox,
                     env_passthrough=FORK_ENV)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "cargo-test", combined)
        results = parse_cargo_test_output(combined)

    if results is None:
        _log(f"framework {framework} detected but tool not on PATH")
        return _not_run(
            framework,
            f"{_SUPPORTED_SUITE_FRAMEWORKS[framework]} not found on PATH, so the "
            "project's own suite was not run",
        )

    # A non-zero exit with zero parsed tests means the build/test tool errored —
    # a compile failure (or hardhat's "Compiled…" preamble breaking json.loads) —
    # rather than a clean run. Without this, 0 tests = 0 failed reads as a passing
    # baseline: a false all-clear into 5B/5C. A non-zero exit *with* parsed tests
    # is just a normal failing run (captured in `failed`), so it stays "ok".
    # `result` is bound here: reaching this point means one branch above ran. (#1123)
    if result.returncode == _TIMEOUT_RC:
        # `runner.run` converts a timeout into rc 124. A suite that compiled
        # fine and simply exceeded its budget was reported as a *compilation*
        # failure, so 5B/5C and the report described a healthy suite as one that
        # does not compile. (#2327)
        results.status = "timeout"
        results.skippedReason = (
            f"the suite exceeded its {_SUITE_TIMEOUT}s budget and was killed; "
            "partial output is not a verdict (raise the timeout to complete it)"
        )
        _log(f"suite tool timed out after {_SUITE_TIMEOUT}s, status timeout")
    elif result.returncode != 0 and results.totalTests == 0:
        results.status = "compile-failed"
        results.skippedReason = (
            f"the suite tool exited {result.returncode} and produced no parseable "
            "tests; 0 failed is not a clean baseline"
        )
        _log(f"suite tool exited {result.returncode} with no parsed tests, status compile-failed")

    # A suite whose fork setup could not reach a chain did not *fail* — it never
    # ran. Those errors surface in `before all`/`setUp` and get tallied as
    # ordinary failures, so a healthy suite is measured as broken and 5B/5C
    # inherit a baseline that understates it by an order of magnitude. Same
    # "empty ≠ clean" discipline, applied to "failed ≠ broken". (#3333)
    fork_reason = _fork_setup_failure(combined, results)
    if fork_reason:
        results.status = "degraded"
        results.skippedReason = fork_reason
        _log(fork_reason)

    # What the target's own test code was actually handed. Names only.
    results.credentialsExposed = exposed_credentials(FORK_ENV)
    if results.credentialsExposed:
        _log(f"fork credentials exposed to the target's suite: "
             f"{', '.join(results.credentialsExposed)}")

    # Coverage report (doc 5A.1): zero-coverage entries feed 5B's gap agg.
    results.projectRoot = _rel(run_root, repo)
    results.candidateRoots = [_rel(r, repo) or "." for r in roots]
    results.coverage = _collect_coverage(
        run_root, framework, output_dir=output_dir)
    return results


#: A fork/RPC endpoint that could not be reached, rather than an assertion that
#: failed. Deliberately narrow — these are connection-level errors from the
#: harness's own setup, not anything a contract under test can produce. (#3333)
_FORK_FAILURE_RE = re.compile(
    r"getaddrinfo\s+E(?:NOTFOUND|AI_AGAIN)"
    r"|ECONNREFUSED"
    r"|could not (?:instantiate |connect to )?fork"
    r"|failed to get latest block"
    r"|invalid (?:JSON-RPC response|url)"
    r"|missing (?:rpc|fork) url"
    r"|/v2/undefined"
    r"|\bENOTFOUND\b",
    re.IGNORECASE,
)

#: The setup hooks a fork is established in. A connection error inside one of
#: these aborts every test in the suite without executing any of them.
#: The quotes around mocha's hook name are tolerated rather than required: the
#: JSON reporter escapes them (``\"before all\" hook``), so a pattern anchored
#: on a bare ``"`` matched the human-readable output and never the machine
#: -readable one this phase actually parses.
_SETUP_HOOK_RE = re.compile(
    r"before\s+(?:all|each)\W{0,3}hook|setUp\(\)|beforeAll", re.IGNORECASE
)


def _fork_setup_failure(combined: str, results: ExistingSuiteResults) -> str:
    """Why the tally is unknown when the suite's fork setup never connected.

    Returns "" when this looks like a genuine test run — an ordinary failing
    assertion must stay a failure, or this becomes a way to explain away real
    regressions.
    """
    if not results.failed:
        return ""
    if not _FORK_FAILURE_RE.search(combined):
        return ""
    if not _SETUP_HOOK_RE.search(combined):
        return ""
    missing = [n for n in FORK_ENV if not os.environ.get(n)]
    hint = (
        f" No fork endpoint was available to the suite (none of {', '.join(FORK_ENV)} "
        f"set); declare one so the harness can reach a chain."
        if len(missing) == len(FORK_ENV)
        else " The configured fork endpoint did not answer."
    )
    return (
        f"{results.failed} test(s) aborted in the suite's own fork setup, not on "
        f"an assertion. Their pass/fail state is UNKNOWN, not failing, and this "
        f"tally understates the suite.{hint}"
    )


# ── 5A.2  Automated Invariant Discovery ─────────────────────────────────


def _coerce_invariant_items(data: object, key: str) -> list:
    """Return the list of raw invariant items from parsed JSON.

    Tolerates a top-level that is a list, a ``{key: [...]}`` wrapper, or a
    scalar/``null``/malformed shape — a tool emitting ``null`` or a bare scalar
    would otherwise hit ``data.get(...)`` and raise ``AttributeError`` (outside
    the ``json.loads`` try/except), crashing 5A.2. Also coerces a non-list value
    under ``key`` to ``[]`` so iteration never fails. (#1793)
    """
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = data.get(key, [])
    else:
        items = []
    return items if isinstance(items, list) else []


def parse_trace2inv_output(raw: str) -> list[DiscoveredInvariant]:
    """Parse trace2inv JSON output into discovered invariants."""
    if not raw or not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []

    items = _coerce_invariant_items(data, "invariants")
    result = []
    for item in items:
        if not isinstance(item, dict):
            continue
        result.append(
            DiscoveredInvariant(
                source="trace2inv",
                property=item.get("property", "") or item.get("invariant", ""),
                confidence=item.get("confidence", "medium"),
                category=item.get("category", ""),
            )
        )
    return result


def parse_invcon_plus_output(raw: str) -> list[DiscoveredInvariant]:
    """Parse invcon-plus JSON output into discovered invariants."""
    if not raw or not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []

    items = _coerce_invariant_items(data, "invariants")
    result = []
    for item in items:
        if not isinstance(item, dict):
            continue
        verified = item.get("verified", False)
        result.append(
            DiscoveredInvariant(
                source="invcon-plus",
                property=item.get("property", "") or item.get("invariant", ""),
                confidence="high" if verified else "medium",
                category=item.get("category", ""),
            )
        )
    return result


def parse_invsol_output(raw: str) -> list[DiscoveredInvariant]:
    """Parse invsol JSON output into discovered invariants."""
    if not raw or not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []

    items = _coerce_invariant_items(data, "invariants")
    result = []
    for item in items:
        if not isinstance(item, dict):
            continue
        result.append(
            DiscoveredInvariant(
                source="invsol",
                property=item.get("property", "") or item.get("invariant", ""),
                confidence=item.get("confidence", "low"),
                category=item.get("category", ""),
            )
        )
    return result


def _scope_deployment_target(scope: dict) -> tuple[str, str]:
    """Return ``(address, rpc_url)`` for post-deploy inference from scope.json.

    Deployed contract addresses live under ``scope.chains[].addresses`` and the
    RPC endpoint under ``scope.chains[].rpcUrl`` — the same source the boa
    scaffold (``_scope_boa_addresses``) and ``provenance_check`` read. They are
    NOT on ``TargetRepo`` (which has no address/rpcUrl fields). Returns the first
    chain entry carrying at least one address; ``rpc_url`` is empty when that
    chain declares no ``rpcUrl``. Returns ``("", "")`` for source-only scopes.
    """
    for chain in scope.get("chains", []) or []:
        if not isinstance(chain, dict):
            continue
        rpc_url = chain.get("rpcUrl", "") or ""
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            candidates = list(addrs.values())
        elif isinstance(addrs, list):
            candidates = addrs
        else:
            candidates = []
        for addr in candidates:
            if isinstance(addr, str) and addr:
                return addr, rpc_url
    return "", ""


def run_invariant_discovery(
    repo: Path,
    fingerprint: dict,
    scope: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> list[DiscoveredInvariant]:
    """5A.2 — Run invariant-discovery tools, return candidate invariants."""
    all_invariants: list[DiscoveredInvariant] = []

    if skip_tools:
        return all_invariants

    # Determine if post-deployment (address available) or pre-deployment.
    # The deployed address + RPC live on scope.chains[] (same source as the boa
    # scaffold and provenance_check), NOT on TargetRepo — which carries no
    # address/rpcUrl, so the old `target.address`/`target.rpcUrl` gate was always
    # False and trace2inv/invcon-plus never ran. (#1114)
    target = scope.get("target") or {}
    src_dir = target.get("srcDir", "") or "src"
    address, rpc_url = _scope_deployment_target(scope)

    # Post-deployment tools: trace2inv needs a live RPC; invcon-plus needs only
    # the deployed address. Both stay skipped for source-only (no-address) scopes.
    if address:
        if rpc_url and which("trace2inv"):
            cmd = ["trace2inv", "--contract", address, "--rpc", rpc_url, "--json"]
            _log(f"running: trace2inv for {address}")
            result = run(cmd, cwd=repo, timeout=300)
            save_raw(output_dir, "trace2inv", result.stdout or "")
            all_invariants.extend(parse_trace2inv_output(result.stdout or ""))
            _log(f"trace2inv: {len(all_invariants)} invariants")

        if which("invcon-plus"):
            cmd = ["invcon-plus", "--contract", address, "--json"]
            _log(f"running: invcon-plus for {address}")
            result = run(cmd, cwd=repo, timeout=300)
            save_raw(output_dir, "invcon-plus", result.stdout or "")
            invs = parse_invcon_plus_output(result.stdout or "")
            all_invariants.extend(invs)
            _log(f"invcon-plus: {len(invs)} invariants")

    # Pre-deployment tools (source only)
    if which("invsol"):
        src_path = repo / src_dir
        if src_path.is_dir():
            cmd = ["invsol", "--src", str(src_path), "--json"]
            _log(f"running: invsol on {src_dir}")
            result = run(cmd, cwd=repo, timeout=300)
            save_raw(output_dir, "invsol", result.stdout or "")
            invs = parse_invsol_output(result.stdout or "")
            all_invariants.extend(invs)
            _log(f"invsol: {len(invs)} invariants")

    # Soroban: Kani model checker (source-level formal verification).
    # framework lives on scope.target / the filesystem, not the fingerprint —
    # reading it off the fingerprint kept is_soroban False so Kani never ran. (#1111)
    is_soroban = _detect_framework(repo, scope) == "soroban"
    if is_soroban and which("kani"):
        cmd = ["kani", "--output-format", "json"]
        _log("running: kani on Rust source")
        result = run(cmd, cwd=repo, timeout=300)
        save_raw(output_dir, "kani", result.stdout or "")
        try:
            kani_data = json.loads(result.stdout or "")
            # scalar/null/malformed top-level tolerated (AttributeError from a
            # bare `.get` isn't covered by the except below). (#1793)
            items = _coerce_invariant_items(kani_data, "results")
            for item in items:
                if not isinstance(item, dict):
                    continue
                all_invariants.append(DiscoveredInvariant(
                    source="kani",
                    property=item.get("property", "") or item.get("description", ""),
                    confidence=("high" if str(item.get("status") or "").upper()
                                == "SATISFIED" else "medium"),
                    category=item.get("category", "formal"),
                ))
        except (json.JSONDecodeError, TypeError):
            pass
        _log(f"kani: {len(all_invariants)} total invariants now")

    return all_invariants


# ── 5A.3  Differential Test Scaffold Generation ─────────────────────────

_ERC4626_SCAFFOLD = textwrap.dedent("""\
    // SPDX-License-Identifier: MIT
    // Auto-generated: ERC-4626 preview vs execution differential tests
    pragma solidity ^0.8.0;

    import "forge-std/Test.sol";

    interface IERC4626 {{
        function deposit(uint256 assets, address receiver) external returns (uint256 shares);
        function mint(uint256 shares, address receiver) external returns (uint256 assets);
        function withdraw(uint256 assets, address receiver, address owner) external returns (uint256 shares);
        function redeem(uint256 shares, address receiver, address owner) external returns (uint256 assets);
        function previewDeposit(uint256 assets) external view returns (uint256);
        function previewMint(uint256 shares) external view returns (uint256);
        function previewWithdraw(uint256 assets) external view returns (uint256);
        function previewRedeem(uint256 shares) external view returns (uint256);
        function balanceOf(address account) external view returns (uint256);
    }}

    interface IERC20 {{
        function balanceOf(address account) external view returns (uint256);
        function approve(address spender, uint256 amount) external returns (bool);
    }}

    contract DiffPreviewVsExecution_{target_name} is Test {{
        // TODO(auditor): wire these before running. Left at address(0) every
        // test below reverts on the extcodesize check of the first high-level
        // call, so the whole differential lane produces reverts instead of a
        // rounding-direction check. Either set the two addresses to a fork's
        // real deployment (and run with --fork-url), or deploy the vault and
        // its asset in setUp() and assign them here. (#2279)
        IERC4626 vault = IERC4626({vault_address});
        IERC20 token = IERC20({token_address});

        function setUp() public {{
            // TODO(auditor): fund and approve this test contract, e.g.
            //   deal(address(token), address(this), 1_000_000e18);
            //   token.approve(address(vault), type(uint256).max);
            require(
                address(vault) != address(0) && address(token) != address(0),
                "DiffPreviewVsExecution: wire vault/token addresses first (see TODO)"
            );
            require(
                token.balanceOf(address(this)) > 0,
                "DiffPreviewVsExecution: fund this contract with the vault asset"
            );
        }}

        function test_diff_previewDeposit(uint256 assets) public {{
            assets = bound(assets, 1, token.balanceOf(address(this)));
            uint256 preview = vault.previewDeposit(assets);
            token.approve(address(vault), assets);
            uint256 actual = vault.deposit(assets, address(this));
            // ERC-4626 previewDeposit rounds DOWN: deposit must mint no fewer
            // shares than previewed, so actual >= preview.
            assertGe(actual, preview, "previewDeposit must round down (actual >= preview)");
        }}

        function test_diff_previewMint(uint256 shares) public {{
            shares = bound(shares, 1, 1e24);
            uint256 preview = vault.previewMint(shares);
            token.approve(address(vault), preview);
            // previewMint returns the assets needed; mint returns assets pulled.
            uint256 actual = vault.mint(shares, address(this));
            // ERC-4626 previewMint rounds UP: mint must consume no more assets
            // than previewed, so actual <= preview.
            assertLe(actual, preview, "previewMint must round up (actual <= preview)");
        }}

        function test_diff_previewRedeem(uint256 shares) public {{
            shares = bound(shares, 1, vault.balanceOf(address(this)));
            uint256 preview = vault.previewRedeem(shares);
            uint256 actual = vault.redeem(shares, address(this), address(this));
            // ERC-4626 previewRedeem rounds DOWN: redeem must return no fewer
            // assets than previewed, so actual >= preview.
            assertGe(actual, preview, "previewRedeem must round down (actual >= preview)");
        }}

        function test_diff_previewWithdraw(uint256 assets) public {{
            assets = bound(assets, 1, 1e24);
            uint256 preview = vault.previewWithdraw(assets);
            // previewWithdraw returns the shares needed; withdraw returns shares burned.
            uint256 actual = vault.withdraw(assets, address(this), address(this));
            // ERC-4626 previewWithdraw rounds UP: withdraw must burn no more
            // shares than previewed, so actual <= preview.
            assertLe(actual, preview, "previewWithdraw must round up (actual <= preview)");
        }}
    }}
""")

# ── SEP-41 Soroban token differential scaffold ───────────────────────────

_SEP41_SCAFFOLD = textwrap.dedent("""\
    // Auto-generated: SEP-41 token differential tests for {crate_name}
    // Run with: cargo test
    #[cfg(test)]
    mod sep41_diff_tests_{safe_name} {{
        use super::*;
        use soroban_sdk::{{testutils::{{Address as _, Ledger}}, Address, Env}};

        /// Verify transfer(from, to, amount) is consistent with balance changes.
        #[test]
        fn test_transfer_balance_invariant() {{
            let env = Env::default();
            env.mock_all_auths();
            let from = Address::generate(&env);
            let to = Address::generate(&env);
            // TODO: initialise contract and fund `from` with tokens
            let amount: i128 = 1_000_000;
            // let client = {crate_name}Client::new(&env, &contract_id);
            // let before_from = client.balance(&from);
            // let before_to = client.balance(&to);
            // client.transfer(&from, &to, &amount);
            // assert_eq!(client.balance(&from), before_from - amount);
            // assert_eq!(client.balance(&to), before_to + amount);
        }}

        /// Verify approve + transfer_from respects allowance.
        #[test]
        fn test_approve_transfer_from_invariant() {{
            let env = Env::default();
            env.mock_all_auths();
            let owner = Address::generate(&env);
            let spender = Address::generate(&env);
            let amount: i128 = 500_000;
            let expiry: u32 = 100;
            // let client = {crate_name}Client::new(&env, &contract_id);
            // client.approve(&owner, &spender, &amount, &expiry);
            // assert_eq!(client.allowance(&owner, &spender), amount);
            // client.transfer_from(&spender, &owner, &spender, &(amount / 2));
            // assert_eq!(client.allowance(&owner, &spender), amount / 2);
        }}

        /// Verify total_supply == sum of all balances after mint + burn ops.
        #[test]
        fn test_total_supply_conservation() {{
            let env = Env::default();
            env.mock_all_auths();
            // let client = {crate_name}Client::new(&env, &contract_id);
            // let supply_before = client.total_supply();
            // let mint_amount: i128 = 1_000;
            // client.mint(&admin, &mint_amount);
            // assert_eq!(client.total_supply(), supply_before + mint_amount);
        }}
    }}
""")


def _is_sep41(fingerprint: dict) -> bool:
    """Return True if the fingerprint indicates an SEP-41 / Soroban token."""
    return any(
        s in (fingerprint.get("ercsDetected") or [])
        for s in ("SEP-41", "SEP41", "sep-41", "sep41")
    )


def _extract_erc4626_targets(
    fingerprint: dict, attack_surface: dict | None = None,
) -> list[str]:
    """ERC-4626 contract names from the fingerprint + attack surface.

    The per-contract list lives on ``attack-surface.json`` under
    ``attackSurface``, not on ``fingerprint.json`` — the wrong-artefact read
    #1119 fixed for ``semi_automated_testing`` and never applied here, so the
    per-contract branch never fired and the scaffold was always named after
    ``fingerprint["category"]`` or the literal "Vault". The legacy
    ``fingerprint["topRiskContracts"]`` read is kept as a fallback so a caller
    that has not threaded the artefact through is no worse off. (#2281)
    """
    ercs = fingerprint.get("ercsDetected") or []
    targets: list[str] = []

    # Check at top level
    if "ERC-4626" in ercs or "ERC4626" in ercs:
        category = fingerprint.get("category", "")
        targets.append(category or "Vault")

    # Check per-contract
    per_contract = (attack_surface or {}).get("attackSurface")
    if not isinstance(per_contract, list) or not per_contract:
        per_contract = fingerprint.get("topRiskContracts") or []
    for contract in per_contract:
        if isinstance(contract, dict):
            name = contract.get("name", "") or contract.get("contract", "")
            contract_ercs = contract.get("ercsDetected") or []
            if ("ERC-4626" in contract_ercs or "ERC4626" in contract_ercs) and name:
                if name not in targets:
                    targets.append(name)

    return targets


def _extract_vendored_diffs(provenance: dict) -> list[dict]:
    """Extract vendored deps that differ from reference."""
    diffs: list[dict] = []
    for dep in provenance.get("vendoredDeps") or []:
        if not isinstance(dep, dict):
            continue
        if dep.get("modified", False) or dep.get("diffAvailable", False):
            diffs.append(dep)
    return diffs


def generate_erc4626_scaffold(
    target_name: str,
    vault_address: str = "address(0)",
    token_address: str = "address(0)",
) -> str:
    """Generate a Solidity differential test scaffold for an ERC-4626 vault."""
    safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", target_name)
    return _ERC4626_SCAFFOLD.format(
        target_name=safe_name,
        vault_address=vault_address,
        token_address=token_address,
    )


# ── Titanoboa fork-state scaffold for address-only targets ────────────────

_BOA_FORK_SCAFFOLD = textwrap.dedent("""\
    # Auto-generated: Titanoboa fork-state test scaffold
    # Prerequisites: pip install titanoboa
    # Usage: FORK_URL=https://mainnet.infura.io/v3/KEY python {filename}
    import os
    import boa

    # Fork the network at the latest block.
    # NB: `boa.fork(url)`, NOT `boa.set_network_env(url)`. The latter puts boa in
    # LIVE-network mode, where a property test that calls a state-changing method
    # attempts a real transaction (raising for the missing EOA, or broadcasting
    # one if an account is configured) instead of simulating against forked
    # state. (#2280)
    FORK_URL = os.environ.get("FORK_URL", "")
    if not FORK_URL:
        raise EnvironmentError("Set FORK_URL to an RPC endpoint (e.g. Infura/Alchemy)")

    boa.fork(FORK_URL)

    # Load each in-scope contract directly from Etherscan (requires ETHERSCAN_API_KEY)
    {contract_lines}

    def test_basics():
        \"\"\"Sanity-check all fetched contracts.\"\"\"
        contracts = [{contract_vars}]
        for c in contracts:
            print(f"  {{type(c).__name__}} @ {{c.address}}")

    if __name__ == "__main__":
        test_basics()
        print("Titanoboa fork scaffold OK")
""")


def _scope_boa_addresses(scope: dict) -> list[dict]:
    """Extract address entries from scope.json chains[] for Boa scaffold."""
    entries: list[dict] = []
    for chain in scope.get("chains", []) or []:
        # A bare-string (non-dict) chains[] entry would raise AttributeError on
        # `.get`, aborting 5A — guard like the sibling _scope_deployment_target. (#1793)
        if not isinstance(chain, dict):
            continue
        chain_id = chain.get("chainId", 0)
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            for name, addr in addrs.items():
                if isinstance(addr, str) and addr:
                    entries.append({"name": name, "address": addr, "chainId": chain_id})
        elif isinstance(addrs, list):
            for addr in addrs:
                if isinstance(addr, str) and addr:
                    entries.append({"name": addr[:8], "address": addr, "chainId": chain_id})
    return entries


def generate_boa_fork_scaffold(entries: list[dict]) -> str:
    """Return Python source for a ``boa.from_etherscan`` fork scaffold."""
    contract_lines = []
    var_names = []
    for e in entries:
        safe_var = re.sub(r"[^a-zA-Z0-9_]", "_", e["name"]) or "contract_0"
        # A list-shaped chains[].addresses names the var `addr[:8]` (e.g.
        # "0xABC123"): all-alphanumeric so re.sub leaves it, but a digit-leading
        # identifier is a SyntaxError ("cannot assign to literal"). Prefix when
        # the first char isn't a letter/underscore. (#1793)
        if not (safe_var[0].isalpha() or safe_var[0] == "_"):
            safe_var = f"c_{safe_var}"
        # Emitted at column 0: the template supplies the 4-space baseline indent
        # for the placeholder, so these top-level statements must start bare. (#1793)
        line = f"{safe_var} = boa.from_etherscan(\"{e['address']}\")"
        contract_lines.append(line)
        var_names.append(safe_var)

    filename = "boa_fork_scaffold.py"
    return _BOA_FORK_SCAFFOLD.format(
        filename=filename,
        contract_lines="\n".join(contract_lines) if contract_lines else "pass  # add addresses",
        contract_vars=", ".join(var_names),
    )


def run_differential_scaffold_generation(
    repo: Path,
    fingerprint: dict,
    provenance: dict,
    *,
    output_dir: Path | None = None,
    scope: dict | None = None,
    attack_surface: dict | None = None,
) -> list[DifferentialScaffold]:
    """5A.3 — Generate differential test scaffolds from fingerprint/provenance.

    *attack_surface* is ``attack-surface.json``, where the per-contract ERC list
    actually lives (#1119); without it the per-contract ERC-4626 branch cannot
    fire. (#2281)

    For Soroban repos with SEP-41 tokens, generates a Rust ``#[test]``
    scaffold covering transfer/approve invariants.  For EVM repos, generates
    ERC-4626 preview-vs-execution Solidity scaffolds.

    For address-only engagements (no local ``.sol`` files), also generates a
    ``boa_fork_scaffold.py`` using ``boa.from_etherscan`` for each in-scope
    address so that analysts can immediately run fork-state property tests.
    """
    scaffolds: list[DifferentialScaffold] = []
    fp = fingerprint or {}
    # framework lives on scope.target / the filesystem, not the fingerprint (#1111)
    is_soroban = _detect_framework(repo, scope or {}) == "soroban"

    # ── Titanoboa fork scaffold for address-only (EVM) engagements ──────
    if not is_soroban and scope:
        has_sol = any(True for _ in repo.rglob("*.sol"))
        boa_entries = _scope_boa_addresses(scope)
        if not has_sol and boa_entries:
            scaffold_code = generate_boa_fork_scaffold(boa_entries)
            scaffold_filename = "boa_fork_scaffold.py"
            if output_dir:
                scaffold_dir = output_dir / "scaffolds"
                scaffold_dir.mkdir(parents=True, exist_ok=True)
                scaffold_path = scaffold_dir / scaffold_filename
                scaffold_path.write_text(scaffold_code)
                _log(f"wrote Titanoboa fork scaffold: {scaffold_filename}")
            else:
                scaffold_path = Path(scaffold_filename)
            scaffolds.append(DifferentialScaffold(
                target=", ".join(e["address"] for e in boa_entries),
                previewFn="boa.from_etherscan (fork-state load)",
                executionFn="property tests against live state",
                scaffoldPath=str(scaffold_path),
            ))

    if is_soroban:
        # SEP-41 differential scaffold (one per detected SEP-41 token)
        if _is_sep41(fp):
            crate_name = fp.get("category", "token") or "token"
            safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", crate_name)
            scaffold_code = _SEP41_SCAFFOLD.format(
                crate_name=crate_name,
                safe_name=safe_name,
            )
            scaffold_filename = f"sep41_diff_{safe_name}.rs"
            if output_dir:
                scaffold_dir = output_dir / "scaffolds"
                scaffold_dir.mkdir(parents=True, exist_ok=True)
                scaffold_path = scaffold_dir / scaffold_filename
                scaffold_path.write_text(scaffold_code)
                _log(f"wrote SEP-41 differential scaffold: {scaffold_filename}")
            else:
                scaffold_path = Path(scaffold_filename)
            scaffolds.append(DifferentialScaffold(
                target=crate_name,
                previewFn="balance/allowance (read)",
                executionFn="transfer/transfer_from/approve",
                scaffoldPath=str(scaffold_path),
            ))

        # Vendored dep diff targets still apply
        for dep in _extract_vendored_diffs(provenance):
            name = dep.get("name", "") or dep.get("package", "")
            scaffolds.append(DifferentialScaffold(
                target=name,
                previewFn=dep.get("originalPath", ""),
                executionFn=dep.get("modifiedPath", ""),
                scaffoldPath="",
            ))
            _log(f"vendored diff target: {name}")

        return scaffolds

    # ERC-4626 preview-vs-execution scaffolds
    erc4626_targets = _extract_erc4626_targets(fingerprint, attack_surface)
    for target_name in erc4626_targets:
        scaffold_code = generate_erc4626_scaffold(target_name)
        scaffold_filename = f"DiffPreviewVsExecution_{re.sub(r'[^a-zA-Z0-9_]', '_', target_name)}.t.sol"

        if output_dir:
            scaffold_dir = output_dir / "scaffolds"
            scaffold_dir.mkdir(parents=True, exist_ok=True)
            scaffold_path = scaffold_dir / scaffold_filename
            scaffold_path.write_text(scaffold_code)
            _log(f"wrote ERC-4626 scaffold: {scaffold_filename}")
        else:
            scaffold_path = Path(scaffold_filename)

        scaffolds.append(
            DifferentialScaffold(
                target=target_name,
                previewFn="previewDeposit/previewMint/previewRedeem/previewWithdraw",
                executionFn="deposit/mint/redeem/withdraw",
                scaffoldPath=str(scaffold_path),
            )
        )

    # Vendored dep diff targets
    vendored = _extract_vendored_diffs(provenance)
    for dep in vendored:
        name = dep.get("name", "") or dep.get("package", "")
        original = dep.get("originalPath", "")
        modified = dep.get("modifiedPath", "")
        scaffolds.append(
            DifferentialScaffold(
                target=name,
                previewFn=original,
                executionFn=modified,
                scaffoldPath="",
            )
        )
        _log(f"vendored diff target: {name}")

    return scaffolds


# ── Orchestrator ─────────────────────────────────────────────────────────


def run_automated_test_prep(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    provenance: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    attack_surface: dict | None = None,
) -> SuitePrep:
    """Phase 5A orchestrator — run all automated test prep modules.

    *attack_surface* is ``attack-surface.json``; its per-contract ERC list is
    where the ERC-4626 scaffold targets actually live (#1119/#2281).
    """
    _log("starting automated test prep")

    # 5A.1
    _log("── 5A.1 Existing Test Suite Execution ──")
    suite_results = run_existing_test_suite(
        repo, scope, output_dir=output_dir, skip_tools=skip_tools
    )
    _log(
        f"suite: {suite_results.passed} passed, {suite_results.failed} failed, "
        f"{suite_results.skipped} skipped"
    )

    # 5A.2
    _log("── 5A.2 Automated Invariant Discovery ──")
    invariants = run_invariant_discovery(
        repo, fingerprint, scope, output_dir=output_dir, skip_tools=skip_tools
    )
    _log(f"discovered {len(invariants)} candidate invariants")

    # 5A.3
    _log("── 5A.3 Differential Test Scaffold Generation ──")
    scaffolds = run_differential_scaffold_generation(
        repo, fingerprint, provenance, output_dir=output_dir, scope=scope,
        attack_surface=attack_surface,
    )
    _log(f"generated {len(scaffolds)} differential scaffolds")

    prep = SuitePrep(
        existingSuiteResults=suite_results,
        discoveredInvariants=invariants,
        differentialScaffolds=scaffolds,
    )

    if output_dir:
        save_raw(output_dir, "test-prep-summary", json.dumps(prep.to_dict(), indent=2))

    _log("automated test prep complete")
    return prep
