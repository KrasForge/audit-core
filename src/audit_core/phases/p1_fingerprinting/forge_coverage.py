"""
Phase 1.5.1 — forge coverage

Runs ``forge coverage`` to measure line, branch, function, and statement
coverage.  Cross-references results with attack-surface and actor data to
identify untested critical paths and privileged functions.

→ updates attack-surface.json  testCoverage section
"""

from __future__ import annotations

import contextlib
import os
import re
from dataclasses import asdict
from pathlib import Path

from audit_core.models import CoverageAnalysis, CoverageBranchEntry, SuiteCoverage
from audit_core.runner import (
    SANDBOX_VAR,
    foundry_test_dir,
    invalidate_build_info,
    log,
    run,
    save_raw,
    which,
)
from audit_core.untrusted import BuildGate, untrusted_build_gate

PHASE = "1.5.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── untrusted-code sandbox: scrubbed subprocess environment ─────────────────

# ``forge coverage`` compiles and RUNS the target repo's Foundry test suite,
# and a hostile suite can execute arbitrary commands via ``vm.ffi`` when
# ``ffi=true``. ``runner.run`` hands every child the full parent environment
# (``{**os.environ, ...}``), which by later phases holds secrets — RPC URLs,
# Etherscan keys, deployer mnemonics. We therefore run forge under a minimal
# allowlist of system-essential variables only, so untrusted build/test code
# sees nothing sensitive. (#1827)
_ENV_ALLOWLIST = frozenset({
    # process / toolchain discovery
    "PATH", "PATHEXT", "HOME", "TMPDIR", "TMP", "TEMP",
    # user / session identity (harmless; some tools read them)
    "USER", "LOGNAME", "SHELL", "TERM", "TZ",
    # locale
    "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE",
    # XDG base dirs (foundry / solc caches live here or under HOME)
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
    # Windows essentials
    "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "USERPROFILE",
    # Egress reachability. forge's svm must fetch the pragma-matching solc from
    # binaries.soliditylang.org on first compile; in a container whose only
    # egress is a proxy with a custom CA (this repository's own documented
    # environment) scrubbing these made every compile — and therefore every
    # coverage run — fail, with the empty result reading as "no coverage gaps".
    # They locate a proxy/trust store rather than authenticate to a service, so
    # they do not widen the #1827 secret-scrubbing boundary in any meaningful
    # way. (#3152)
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "all_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
})


@contextlib.contextmanager
def _scrubbed_environ(gate: BuildGate | None = None):
    """Temporarily restrict ``os.environ`` to :data:`_ENV_ALLOWLIST`.

    Wrapped around the ``forge coverage`` invocations so the untrusted repo's
    build/test code (which can shell out via ``vm.ffi``) never sees the parent
    environment's secrets. Narrowing ``os.environ`` for the duration of the run
    is belt-and-braces for the runner's own child-env allowlist (#2878); the
    full environment is restored on exit, including if the run raises. (#1827)

    When *gate* resolved to an isolated run this also raises the runner's
    sandbox policy for the duration, so the coverage run — which compiles and
    executes the target's whole suite — is confined rather than merely
    secret-free. (#3332)
    """
    saved = dict(os.environ)
    try:
        for key in list(os.environ):
            if key not in _ENV_ALLOWLIST:
                del os.environ[key]
        if gate is not None and gate.isolated:
            os.environ[SANDBOX_VAR] = "require"
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


# ── forge coverage parsing ──────────────────────────────────────────────────

# Example line from ``forge coverage --report summary``:
# | src/Vault.sol | 85.71% (6/7) | 66.67% (4/6) | 50.00% (3/6) | 100.00% (2/2) |
_COV_LINE = re.compile(
    r"\|\s*(\S+\.sol)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
)

# Columns: file | lines% | stmts% | branch% | funcs%

# Denominators of the ``(hit/total)`` cell counts, in column order. Used to spot
# a branchless file — forge renders its branch cell as ``0.00% (0/0)`` — so the
# summary/fallback path can emit the same ``-1`` sentinel the LCOV path uses
# instead of a literal ``0%``. (#1827)
_COV_FRACTION = re.compile(r"\(\s*\d+\s*/\s*(\d+)\s*\)")


def parse_forge_coverage(output: str) -> list[dict]:
    """Parse ``forge coverage --report summary`` into per-file records.

    Each record: ``{"file": ..., "line": ..., "statement": ...,
    "branch": ..., "function": ...}``.
    """
    records: list[dict] = []
    for m in _COV_LINE.finditer(output):
        try:
            line = float(m.group(2))
            statement = float(m.group(3))
            branch = float(m.group(4))
            function = float(m.group(5))
        except ValueError:
            # The ``[\d.]+`` cell pattern can match a lone "." or "1.2.3" on
            # garbled / adversarial output that still fits the row shape;
            # float() would then raise and abort the phase — skip the row. (#1827)
            continue
        # A branchless file forge renders as ``0.00% (0/0)``; treat it as N/A
        # with the same ``-1`` sentinel the LCOV path uses (see
        # parse_lcov_to_records) so it isn't misclassified as low branch
        # coverage. Only apply when all four cell fractions parsed cleanly, so
        # the branch denominator (column index 2) is unambiguous. (#1827)
        denoms = [int(d) for d in _COV_FRACTION.findall(m.group(0))]
        if len(denoms) == 4 and denoms[2] == 0:
            branch = -1.0
        records.append({
            "file": m.group(1),
            "line": line,
            "statement": statement,
            "branch": branch,
            "function": function,
        })
    return records


# ── LCOV-based coverage parsing ─────────────────────────────────────────────

_LCOV_SF = re.compile(r"^SF:(.+)$", re.MULTILINE)


def _extract_lcov_int(block: str, pattern: str) -> int:
    """Extract an integer from an LCOV summary record (e.g. LF:42).

    An absent counter reads as 0, which is the same thing the caller does with
    an explicit ``LF:0`` — both mean "nothing instrumentable here", and both now
    become the -1 N/A percentage rather than a literal 0%. (#3156)
    """
    m = re.search(pattern, block, re.MULTILINE)
    return int(m.group(1)) if m else 0


def parse_lcov_to_records(raw: str) -> list[dict]:
    """Parse LCOV tracefile into per-file coverage records.

    Returns list of ``{"file", "line", "statement", "branch", "function"}``
    with percentage values, matching the format of ``parse_forge_coverage``.
    """
    records: list[dict] = []
    # Normalise line endings before splitting. The counter patterns anchor with
    # ``$`` under re.MULTILINE, so on a CRLF tracefile — Windows, a checkout with
    # ``core.autocrlf=true``, or a report pulled from the target's CI artifacts —
    # the stray ``\r`` sat between the digits and the ``$`` and LF/LH/FNF/FNH/
    # BRF/BRH all failed to match. ``SF:`` survived (it is ``.strip()``ed below),
    # so file names parsed fine and every file silently came back 0% — i.e. the
    # whole codebase was reported as zero coverage. (#3154)
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    blocks = raw.split("end_of_record")

    for block in blocks:
        sf_match = _LCOV_SF.search(block)
        if not sf_match:
            continue
        source_file = sf_match.group(1).strip()

        # Line coverage from LF (found) / LH (hit)
        lf = _extract_lcov_int(block, r"^LF:(\d+)$")
        lh = _extract_lcov_int(block, r"^LH:(\d+)$")

        # Function coverage from FNF / FNH
        fnf = _extract_lcov_int(block, r"^FNF:(\d+)$")
        fnh = _extract_lcov_int(block, r"^FNH:(\d+)$")

        # Branch coverage from BRF / BRH
        brf = _extract_lcov_int(block, r"^BRF:(\d+)$")
        brh = _extract_lcov_int(block, r"^BRH:(\d+)$")

        # A file with nothing instrumentable is N/A, not 0% — same -1 sentinel
        # the branchless case has carried since #925. ``LF:0``/``FNF:0`` is what
        # forge emits for an interface or a pure-constants library, and a run
        # killed by the 600 s timeout leaves a truncated final block with ``SF:``
        # and no counters at all; both were reported as completely untested
        # production code and, when the attack surface ranked them high, as
        # "untested critical paths". (#3156)
        line_pct = round(lh / lf * 100, 2) if lf else -1.0
        func_pct = round(fnh / fnf * 100, 2) if fnf else -1.0
        branch_pct = round(brh / brf * 100, 2) if brf else -1.0
        # Statement ≈ line for LCOV (no separate statement counter)
        stmt_pct = line_pct

        records.append({
            "file": source_file,
            "line": line_pct,
            "statement": stmt_pct,
            "branch": branch_pct,
            "function": func_pct,
            # raw counts for weighted aggregation
            "lf": lf, "lh": lh, "brf": brf, "brh": brh, "fnf": fnf, "fnh": fnh,
        })

    return records


#: Explicit "this file has something to cover" signals a producer may carry:
#: the boolean flags the Istanbul-JSON readers set, and the LCOV found-counts.
_COVERABLE_FLAGS = ("hasLines", "hasBranch")
_COVERABLE_COUNTS = ("lf", "fnf", "brf")


def _positive(value: object) -> bool:
    try:
        return float(value) > 0  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False


def _metric(value: object) -> float:
    """A coverage percentage as a float, with anything unreadable as N/A."""
    if value is None:
        return -1.0
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return -1.0


def has_coverable_code(r: dict) -> bool:
    """Whether *r* describes a file a test could cover at all. (#3706)

    "0 of 0" and "0 of N" are different claims and only the second is a test
    gap, but a percentage alone cannot tell them apart: an `interface` and a
    contract nobody tested both read 0.0. Every producer therefore carries the
    denominator in one of three forms, and this is the one place that asks for
    it — the explicit ``hasLines`` / ``hasBranch`` flags, the LCOV ``lf`` /
    ``fnf`` / ``brf`` found-counts, or the ``-1`` N/A sentinel on the
    percentages themselves. Absent all three the record is assumed coverable,
    which keeps a parser that reports only percentages (the Istanbul terminal
    table) reporting genuine gaps.
    """
    signals = [bool(r[flag]) for flag in _COVERABLE_FLAGS if flag in r]
    signals += [_positive(r[count]) for count in _COVERABLE_COUNTS if count in r]
    if signals:
        return any(signals)
    # `_metric`, not `r.get(key) or -1.0`: 0.0 is falsy, so the `or` form turns
    # every genuine 0%-covered file into the N/A sentinel and silently suppresses
    # exactly the gaps this predicate exists to preserve. The repo's own
    # terminal-table fixture caught it.
    return any(
        _metric(r.get(key)) >= 0.0
        for key in ("line", "statement", "function", "branch")
    )


def _is_zero_coverage(r: dict) -> bool:
    """Whether *r* is instrumentable code of which none was executed.

    ``-1`` is the N/A sentinel (nothing to cover), so it must not read as "0%
    covered" — but a record is still zero-coverage when only one of the two
    metrics is N/A and the other is a genuine 0% (a file with functions but no
    instrumentable lines, say). A record where BOTH are N/A has nothing to
    report and is neither covered nor uncovered. (#3156)

    The sentinel is only ONE of the three ways a producer says "nothing to
    cover" (see :func:`has_coverable_code`), and reading only that one is how
    three pure-`interface` files were reported as zero-coverage — and then
    cross-referenced into seven ``untestedCriticalPaths`` lifecycle entries —
    on a target measured at 100% line/branch/function. Those strings are review
    targets: p2 review planning reads them straight into the lane queue, so the
    consequence is bug-hunting lanes dispatched at test gaps that do not exist.
    (#3706)
    """
    if not has_coverable_code(r):
        return False
    measured = [v for v in (r["line"], r["function"]) if v >= 0.0]
    return bool(measured) and all(v == 0.0 for v in measured)


def measurable_records(records: list[dict]) -> list[dict]:
    """The records that have something to cover, for an all-zero judgement.

    The "the runner executed no test" check (#3468) asks whether EVERY file
    came back at zero. Once an uncoverable file stops counting as zero, it must
    stop counting in that quantifier too, or a repo of interfaces plus genuinely
    untested contracts would no longer trip the check. (#3706)
    """
    return [r for r in records if has_coverable_code(r)]


def records_to_test_coverage(
    records: list[dict],
) -> tuple[SuiteCoverage, list[str], list[str]]:
    """Convert per-file coverage records to a SuiteCoverage dataclass.

    Returns ``(SuiteCoverage, zeroCoverage, lowBranchCoverage)`` matching
    the shape expected by ``test_scan.py``.
    """
    cov = SuiteCoverage()
    zero_cov: list[str] = []
    low_branch: list[str] = []

    if not records:
        return cov, zero_cov, low_branch

    have_counts = all("lf" in r for r in records)
    tot = {"lf": 0, "lh": 0, "brf": 0, "brh": 0, "fnf": 0, "fnh": 0}

    for r in records:
        if have_counts:
            for k in tot:
                tot[k] += r[k]
        if _is_zero_coverage(r):
            zero_cov.append(r["file"])
        # low-branch only for files that actually have branches (brf > 0); a
        # branchless file (branch sentinel -1) is N/A, not low. (#925)
        has_branches = r.get("brf", 1 if r["branch"] >= 0 else 0) > 0
        if has_branches and 0.0 <= r["branch"] < 50.0:
            low_branch.append(r["file"])

    if have_counts:
        # Weighted aggregation by raw counts (matches forge's own Total). A zero
        # denominator means the whole target has nothing of that kind to cover —
        # every record already carries the -1 N/A sentinel for it — so the
        # aggregate says N/A too rather than the literal "0% covered", which
        # contradicted the per-file records and made a branchless repo look
        # wholly untested to the p5 consumer and the dashboards. (#3158)
        cov.linePercent = round(tot["lh"] / tot["lf"] * 100, 2) if tot["lf"] else -1.0
        cov.statementPercent = cov.linePercent
        cov.branchPercent = round(tot["brh"] / tot["brf"] * 100, 2) if tot["brf"] else -1.0
        cov.functionPercent = (
            round(tot["fnh"] / tot["fnf"] * 100, 2) if tot["fnf"] else -1.0
        )
    else:
        # No raw counts — unweighted average over the files where the metric
        # applies; N/A (sentinel < 0) files are excluded, and an aggregate with
        # nothing left to average is itself N/A, not 0%. (#925, #3158)
        def _avg(key: str) -> float:
            vals = [r[key] for r in records if r[key] >= 0]
            return round(sum(vals) / len(vals), 2) if vals else -1.0
        cov.linePercent = _avg("line")
        cov.statementPercent = _avg("statement")
        cov.branchPercent = _avg("branch")
        cov.functionPercent = _avg("function")

    cov.zeroCoverage = zero_cov
    cov.lowBranchCoverage = low_branch

    return cov, zero_cov, low_branch


# ── production-path filtering ──────────────────────────────────────────────
#
# forge reports coverage for the repo's own ``test/`` and ``script/`` files, and
# solidity-coverage (the hardhat sibling reuses these classifiers) reports mocks.
# A deploy script or a mock token at 0% is not a review blind spot: emitting it
# put ``script/Deploy.s.sol`` and ``test/mocks/MockERC20.sol`` into
# ``attack-surface.json.testCoverage.zeroCoverage``, from where p2
# ``review_planning._extract_untested_paths`` pushed them onto the manual-review
# queue and the report listed them as audit blind spots. The identical p3
# classifier already filters these (#1852); the p1 copy did not. (#2845)
_NON_PRODUCTION_DIRS = frozenset({"script", "scripts", "test", "tests"})


def _is_production_path(path: str) -> bool:
    """Whether *path* is a production source file (not a test/mock/script).

    Mirrors ``p3_automated_triage.coverage_analysis._is_production_path``:
    directory names are matched on ``/`` boundaries so ``latest/`` /
    ``greatest/`` / ``attest/`` / ``contest/`` are not mistaken for a ``test/``
    directory, while ``mock`` is matched as a substring of any segment so
    ``mocks/``, ``__mocks__/`` and ``MockToken.sol`` stay excluded. (#2845)
    """
    segs = path.split("/")
    if any(d.lower() in _NON_PRODUCTION_DIRS for d in segs[:-1]):
        return False
    return not any("mock" in s.lower() for s in segs)


# ── coverage classification ────────────────────────────────────────────────


def classify_zero_coverage(records: list[dict]) -> list[str]:
    """Return file paths with 0% line *and* 0% function coverage.

    Test / mock / script files are excluded — they are not production review
    blind spots and would otherwise be reported as untested critical
    paths. (#2845)
    A file with nothing instrumentable (both metrics at the -1 N/A sentinel) is
    excluded too: an interface or a constants library has no coverage to be
    missing. (#3156)
    """
    return [
        r["file"] for r in records
        if _is_zero_coverage(r) and _is_production_path(r["file"])
    ]


def classify_low_branch(
    records: list[dict],
    threshold: float = 50.0,
) -> list[CoverageBranchEntry]:
    """Return files whose branch coverage is below *threshold*
    but not at pure zero (those go to zeroCoverage instead).

    Test / mock / script files are excluded from the blind-spot list. (#2845)
    """
    entries: list[CoverageBranchEntry] = []
    for r in records:
        # branchless files carry a -1 sentinel (N/A) and are not "low". (#925)
        if 0.0 <= r["branch"] < threshold \
                and not _is_zero_coverage(r) \
                and _is_production_path(r["file"]):
            entries.append(CoverageBranchEntry(
                contract=r["file"],
                statement=r["statement"],
                branch=r["branch"],
            ))
    return sorted(entries, key=lambda e: e.branch)


# ── cross-reference with attack surface / actors ───────────────────────────


def find_untested_critical_paths(
    zero_coverage: list[str],
    low_branch: list[CoverageBranchEntry],
    attack_surface: dict,
) -> list[str]:
    """Identify critical paths that lack testing.

    Cross-references zero-coverage and low-branch files with
    attack-surface entries (high-priority items) to flag
    untested critical areas.
    """
    critical: list[str] = []

    uncovered_set = set(zero_coverage)
    low_branch_set = {e.contract for e in low_branch}

    # From attack surface entries. ``or []`` / ``or ""`` throughout: a
    # hand-edited or partially-populated upstream artifact can carry an explicit
    # JSON ``null`` for these keys, which ``get(k, default)`` hands straight back
    # — iterating it aborted Phase 1.5.1 instead of degrading. (#3051)
    for entry in attack_surface.get("attackSurface") or []:
        target = entry.get("target") or ""
        priority = entry.get("priority") or ""
        if priority != "high":
            continue
        if target in uncovered_set:
            critical.append(f"{target} (zero coverage, high-priority target)")
        elif target in low_branch_set:
            critical.append(f"{target} (low branch coverage, high-priority target)")

    # From lifecycle — untested lifecycle transitions. Post-#1766 the source
    # paths live in ``files`` (entryFunctions holds function names); fall back to
    # entryFunctions for the pre-#1766 artifact shape.
    for lc in attack_surface.get("lifecycle") or []:
        state = lc.get("state") or ""
        for fn_path in (lc.get("files") or lc.get("entryFunctions") or []):
            if fn_path in uncovered_set:
                critical.append(f"{state} lifecycle ({fn_path}, zero coverage)")

    # From async boundaries — untested async flows
    for ab in attack_surface.get("asyncBoundaries") or []:
        pattern = ab.get("pattern") or ""
        for bf in ab.get("files") or []:
            if bf in uncovered_set:
                critical.append(f"{pattern} async flow ({bf}, zero coverage)")

    return _unique(critical)


def find_untested_privileged_functions(
    zero_coverage: list[str],
    low_branch: list[CoverageBranchEntry],
    actors: dict,
) -> list[str]:
    """From actors data, find privileged functions with no coverage.

    Actors have ``powers`` lists like ``["setFee", "pause/unpause", "upgrade"]``.
    If the function name appears in a zero-coverage file, flag it.
    """
    at_risk = set(zero_coverage) | {e.contract for e in low_branch}
    if not at_risk:
        return []
    at_risk_bases = {a.rsplit("/", 1)[-1] for a in at_risk}

    # Flag a privileged power only when ITS defining file (annotated in parens,
    # e.g. "setFee (src/Vault.sol)") is in zero/low coverage — not every power
    # whenever ANY file is at risk, which swamped the signal with false
    # positives on fully-covered admin functions. Un-annotated powers can't be
    # mapped and are left unflagged. (#926)
    # ``or []`` rather than ``get(k, [])``: an ``actors.json`` with
    # ``"actors": null`` (or an actor with ``"powers": null``) is a present key
    # holding ``None``, which the default form does not cover. (#3051)
    untested: list[str] = []
    for actor in actors.get("actors") or []:
        for power in actor.get("powers") or []:
            m = re.search(r"\(([^()]*\.(?:sol|rs))\)", power)
            if m and m.group(1).strip().rsplit("/", 1)[-1] in at_risk_bases:
                untested.append(power)
    return _unique(untested)


def check_adversarial_tests(fingerprint: dict) -> bool:
    """Check whether adversarial tests exist from test scan data.

    A fingerprint carrying ``"testScan": null`` (hand-edited or only partially
    populated) is a present key holding ``None``, so ``get("testScan", {})``
    returned ``None`` and the phase died on ``None.get``. The counts get the
    same treatment — ``None > 0`` raises too. (#3051)
    """
    test_scan = fingerprint.get("testScan") or {}
    if test_scan.get("adversarialTestsExist"):
        return True
    if (test_scan.get("invariantTestCount") or 0) > 0:
        return True
    if (test_scan.get("revertTestCount") or 0) > 0:
        return True
    return False


def _pct(value: float) -> str:
    """Render a coverage percentage, showing the -1 N/A sentinel as ``n/a``.

    A file with nothing instrumentable carries -1 rather than 0.0 (#3156); the
    raw analysis text must not print it as ``-1.0%``, which reads like a
    corrupted number instead of "there was nothing to cover here". (#3156)
    """
    return "n/a" if value < 0 else f"{value}%"


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


# ── orchestrator ────────────────────────────────────────────────────────────


def _mtime(path: Path) -> int | None:
    """Modification time of *path* in ns, or ``None`` when unavailable.

    Used to tell an lcov.info this run wrote from one an earlier run left
    behind; an unreadable path degrades to ``None``, never raises. (#2847)
    """
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None


# ── reconciling two producers over one artifact block (#3469) ──────────────


def _as_coverage_dict(value: object) -> dict:
    """A ``testCoverage`` block as a plain dict, whatever shape it arrives in."""
    if isinstance(value, CoverageAnalysis):
        return asdict(value)
    return dict(value) if isinstance(value, dict) else {}


def _rows(block: dict, key: str) -> list:
    value = block.get(key)
    return list(value) if isinstance(value, list) else []


def _branch_key(entry: object) -> str:
    if isinstance(entry, dict):
        return str(entry.get("contract") or "")
    return str(getattr(entry, "contract", "") or "")


def merge_test_coverage(
    existing: object, incoming: CoverageAnalysis, source: str,
) -> dict:
    """Reconcile a new coverage result with whatever is already on disk.

    ``forge_coverage`` and ``hardhat_coverage`` both own the ``testCoverage``
    block of ``attack-surface.json`` and both used to assign it outright, so the
    result was whichever ran last. On a Hardhat project carrying a Foundry
    side-harness that meant forge's no-tests reading (17 zero-coverage
    contracts) silently replaced hardhat's correct one (13, all interfaces), and
    re-running hardhat flipped it back. p2 ``review_planning`` reads
    ``untestedCriticalPaths``, so a whole review allocation could turn on
    ordering. (#3469)

    The rules, in order:

    1. A degraded result never overwrites a real measurement. It is refused and
       the refusal is recorded, so "forge could not measure" does not erase what
       hardhat measured.
    2. A real measurement always replaces a degraded one.
    3. Two real measurements are **intersected**: a file counts as
       zero-coverage only if every producer that could see it says so. Union
       would let a producer that cannot see a file assert it is untested, which
       is the bug in a different costume.
    """
    incoming_block = asdict(incoming)
    incoming_block["source"] = source
    prior = _as_coverage_dict(existing)
    prior_source = str(prior.get("source") or "")

    # Nothing meaningful on disk: an absent block, or one no producer claimed.
    if not prior or not prior_source or prior_source == source:
        return incoming_block

    prior_degraded = bool(str(prior.get("degraded") or "").strip())
    new_degraded = bool(str(incoming_block.get("degraded") or "").strip())

    if new_degraded and not prior_degraded:
        kept = dict(prior)
        kept["reconciliation"] = (
            f"kept the {prior_source} measurement; {source} ran but measured "
            f"nothing ({incoming_block['degraded']})"
        )
        return kept
    if prior_degraded and not new_degraded:
        incoming_block["reconciliation"] = (
            f"replaced a degraded {prior_source} result "
            f"({prior.get('degraded')})"
        )
        return incoming_block
    if prior_degraded and new_degraded:
        incoming_block["reconciliation"] = (
            f"both producers degraded; {prior_source} said "
            f"{prior.get('degraded')!r}"
        )
        return incoming_block

    # Two real measurements. Intersect the "this is untested" claims.
    def _keep(key: str) -> list[str]:
        mine = [str(x) for x in _rows(incoming_block, key)]
        theirs = {str(x) for x in _rows(prior, key)}
        return [x for x in mine if x in theirs]

    prior_branch = {_branch_key(e) for e in _rows(prior, "lowBranchCoverage")}
    merged = dict(incoming_block)
    merged["zeroCoverage"] = _keep("zeroCoverage")
    merged["untestedCriticalPaths"] = _keep("untestedCriticalPaths")
    merged["untestedPrivilegedFunctions"] = _keep("untestedPrivilegedFunctions")
    merged["lowBranchCoverage"] = [
        e for e in _rows(incoming_block, "lowBranchCoverage")
        if _branch_key(e) in prior_branch
    ]
    # A test suite either has adversarial tests or it does not; one producer
    # finding them is enough.
    merged["adversarialTestsExist"] = bool(
        incoming_block.get("adversarialTestsExist")
        or prior.get("adversarialTestsExist")
    )
    merged["source"] = "+".join(sorted({prior_source, source}))
    dropped = len(_rows(incoming_block, "zeroCoverage")) - len(merged["zeroCoverage"])
    merged["reconciliation"] = (
        f"intersected the {prior_source} and {source} measurements: a file is "
        f"reported untested only where both agree"
        + (f". {dropped} {source} zero-coverage claim(s) the {prior_source} run "
           f"contradicted were dropped" if dropped else "")
    )
    return merged


#: A Solidity file `forge test` will collect. Foundry matches on the contract
#: containing `test*` functions rather than the filename, but every real suite
#: uses one of these conventions, and this is a "did the project bring ANY
#: tests" question, not a collection oracle.
_FORGE_TEST_SUFFIXES = (".t.sol", ".test.sol")


def forge_test_files(repo: Path) -> list[str]:
    """Repo-relative Solidity test files `forge coverage` has to work with.

    `forge coverage` on a project with no `.sol` tests exits 0 and writes a
    complete, well-formed LCOV listing every contract at 0%. Nothing in the
    result distinguishes that from a thoroughly-untested project, so the run
    was reported as a measurement: 17 zero-coverage contracts and 13 untested
    critical paths on a target whose real (TypeScript) suite references the
    core contract from 21 test files. Zero tests is UNKNOWN coverage, not zero.
    (#3468)

    Excludes audit-core's own generated harnesses: a scaffold this framework
    wrote is not evidence the project tests itself.
    """
    root = Path(repo)
    try:
        test_root = foundry_test_dir(root)
    except (OSError, ValueError):
        test_root = root / "test"
    seen: list[str] = []
    for base in (test_root, root / "test", root / "tests"):
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.sol")):
            name = path.name.lower()
            if not name.endswith(_FORGE_TEST_SUFFIXES):
                continue
            try:
                rel = path.relative_to(root).as_posix()
            except ValueError:
                continue
            if "audit-core" in rel or "/lib/" in f"/{rel}":
                continue
            if rel not in seen:
                seen.append(rel)
    return seen


def run_forge_coverage(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    attack_surface: dict,
    actors: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> CoverageAnalysis:
    """Phase 1.5.1 — run forge coverage and analyze results.

    Returns a populated CoverageAnalysis.
    """
    _log("starting forge coverage analysis")

    records: list[dict] = []
    # Why coverage data is missing / partial, when it is. Without it an empty
    # result reads as "nothing untested" — the same "empty ≠ clean" trap #2847
    # was about. Recorded in the raw analysis text below.
    degraded: str | None = None

    # `forge coverage` compiles and runs the target's own suite, so it takes the
    # same untrusted-code gate as the Phase-1 build. This runner never asked,
    # which is half of how the gate was bypassable by phase. (#3332)
    gate = untrusted_build_gate()

    if not skip_tools and which("forge") and gate.allowed:
        # Primary: LCOV structured output
        _log("running forge coverage --report lcov")
        lcov_path = repo / "lcov.info"
        # Snapshot the pre-run mtime. ``forge coverage`` exits non-zero whenever
        # ANY test in the target suite fails — extremely common on an audit
        # snapshot — yet still writes a complete lcov.info, so the exit code
        # alone cannot distinguish "no report" from "report + failing tests".
        # Gating the read on ``returncode == 0`` discarded a valid tracefile and
        # left testCoverage empty, i.e. a wholly untested contract was reported
        # as having no coverage gaps. The mtime is what separates this run's
        # tracefile from a stale one left behind by an earlier run, which must
        # never be read as fresh coverage. (#2847)
        pre_mtime = _mtime(lcov_path)
        # forge compiles + runs the untrusted repo suite (which can shell out
        # via vm.ffi), so run it under a scrubbed environment that hides the
        # parent process's secrets. (#1827)
        with _scrubbed_environ(gate):
            lcov_result = run(
                ["forge", "coverage", "--report", "lcov"],
                cwd=repo,
                timeout=600,
            )
        # `forge coverage` does not rewrite sources the way solidity-coverage
        # does, so it cannot produce the "source map falls outside the cached
        # source" failure directly. It is invalidated for the other half of the
        # same problem: a coverage build is compiled under different settings
        # than `forge build`, and `current_build_info_platform` picks the
        # NEWEST build info across frameworks -- so on a Hardhat project
        # carrying a Foundry side-harness (the reported target's exact shape)
        # this run makes `out/build-info` the newest and points slither at a
        # Foundry build of a Hardhat project. (#3474)
        dropped = invalidate_build_info(repo)
        if dropped:
            _log(
                f"dropped {', '.join(dropped)}: a coverage build is not a "
                f"normal build, so the next slither run must recompile"
            )
        # Keep the LCOV run's own output. It used to be discarded entirely, so
        # an environmental failure — no egress to fetch the pragma-matching
        # solc, say — produced an empty coverage section with nothing on disk
        # to explain it. (#3152)
        save_raw(output_dir, "forge-coverage-lcov-stdout", lcov_result.stdout)
        save_raw(output_dir, "forge-coverage-lcov-stderr", lcov_result.stderr)
        post_mtime = _mtime(lcov_path)
        wrote_lcov = post_mtime is not None and post_mtime != pre_mtime
        if post_mtime is not None and (lcov_result.returncode == 0 or wrote_lcov):
            lcov_content = lcov_path.read_text(errors="replace")
            save_raw(output_dir, "forge-coverage-lcov", lcov_content)
            records = parse_lcov_to_records(lcov_content)
            _log(f"parsed {len(records)} contract coverage records from lcov")
            if lcov_result.returncode != 0:
                degraded = (
                    f"forge coverage exited {lcov_result.returncode} (failing "
                    "tests in the target suite); coverage read from the "
                    "lcov.info this run still wrote"
                )
                _log(degraded)

        # Fallback: summary table (regex-based)
        if not records:
            _log("running forge coverage --report summary (fallback)")
            with _scrubbed_environ(gate):
                result = run(
                    ["forge", "coverage", "--report", "summary"],
                    cwd=repo,
                    timeout=600,
                )
            save_raw(output_dir, "forge-coverage-summary", result.stdout)
            if result.stderr:
                save_raw(output_dir, "forge-coverage-summary-stderr", result.stderr)
            # Parse the table whatever the exit code, for the same reason as the
            # LCOV path: a failing test fails the command but the summary is
            # still printed. (#2847)
            records = parse_forge_coverage(result.stdout or "")
            if result.returncode == 0:
                _log(f"parsed {len(records)} records from summary (fallback)")
            else:
                _log(f"forge coverage failed (exit {result.returncode}); "
                     f"parsed {len(records)} records from its summary anyway")
                degraded = (
                    f"forge coverage failed (exit {result.returncode})"
                    if records
                    else f"forge coverage failed (exit {result.returncode}) and "
                         "produced no parseable report"
                )
    elif skip_tools:
        degraded = "forge not run (--skip-tools)"
        _log("skipping forge (--skip-tools)")
    elif not which("forge"):
        degraded = "forge not found on PATH"
        _log("forge not found on PATH")
    else:
        # forge is installed and not skipped — the gate is why nothing ran, and
        # saying "not found on PATH" here would send the operator to install a
        # tool they already have. (#3332)
        degraded = gate.reason
        _log(gate.reason)

    # A run that collected no test cannot have measured anything, however
    # well-formed its report is. The existing "coverage is UNKNOWN" guards below
    # key on `degraded` (the command failed) or on `not records` (nothing
    # parsed), and a no-tests run satisfies neither: forge exits 0 and the LCOV
    # parses cleanly into a full set of records that are all 0%. (#3468)
    #
    # Both halves are required. "No test file where I looked" alone is not
    # enough -- a suite can live somewhere this does not know to look, and if it
    # ran, some record will be non-zero and the measurement is real. "Everything
    # is 0%" alone is not enough either: it is exactly what a genuinely
    # untested project looks like. Together they are the reported shape, and
    # nothing else produces it.
    test_files = forge_test_files(repo)
    all_zero = bool(records) and all(_is_zero_coverage(r) for r in records)
    if all_zero and not test_files and not degraded:
        rel_dir = "test/"
        with contextlib.suppress(OSError, ValueError):
            rel_dir = foundry_test_dir(repo).relative_to(Path(repo)).as_posix() + "/"
        degraded = (
            f"no Solidity test file under {rel_dir}: forge coverage compiled "
            f"{len(records)} contract(s) and ran no test, so every 0% it "
            f"reported is UNMEASURED, not measured zero"
        )
        _log(degraded)
        # Drop the records rather than classify them. A populated
        # `zeroCoverage` is what `find_untested_critical_paths` and p2
        # `review_planning` amplify into "path has no test coverage" across
        # every core contract.
        records = []

    # The tool ran, exited 0 and yielded nothing parseable -- the "Nothing to
    # compile" shape a container repo with no root foundry.toml produces, since
    # each sub-project carries its own. The raw analysis text below has always
    # said "coverage is UNKNOWN here, not clean" for this case, but the sentence
    # stopped at the .txt: `degraded` stayed "", so the block a consumer reads
    # was four empty lists from a producer claiming a real measurement, which is
    # indistinguishable from "forge ran and found nothing untested". It also
    # outranked a genuine hardhat measurement in `merge_coverage_blocks`, which
    # refuses a degraded result but INTERSECTS two real ones -- so an empty
    # non-degraded forge block erased every zero-coverage file hardhat had
    # measured. (#3835)
    if not records and not degraded:
        degraded = (
            "forge coverage ran but produced no parseable coverage data (no "
            "contract was measured), so coverage is UNKNOWN here, not clean"
        )
        _log(degraded)

    # Classify coverage
    zero_cov = classify_zero_coverage(records)
    low_branch = classify_low_branch(records)
    _log(f"zero coverage: {len(zero_cov)} files")
    _log(f"low branch coverage: {len(low_branch)} files")

    # Cross-reference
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

    analysis = CoverageAnalysis(
        zeroCoverage=zero_cov,
        lowBranchCoverage=low_branch,
        untestedCriticalPaths=untested_critical,
        untestedPrivilegedFunctions=untested_privileged,
        adversarialTestsExist=adversarial,
        source="forge",
        # The degradation used to live only in the raw analysis text, so the
        # artifact a consumer reads carried no marker at all. (#3468)
        degraded=degraded or "",
    )

    # Save raw summary. An empty result whose cause is a tool that could not run
    # must not read as a clean bill of health, so the degradation is stated up
    # front. (#2847)
    notes: list[str] = []
    if degraded:
        notes.append(f"NOTE: {degraded}.")
    if not records:
        notes.append(
            "NOTE: no coverage data parsed, so coverage is UNKNOWN here, not clean.",
        )

    lines = [
        "=== Phase 1.5.1: Forge Coverage Analysis ===",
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
            f"  {r['file']}: line={_pct(r['line'])} stmt={_pct(r['statement'])} "
            f"branch={_pct(r['branch'])} func={_pct(r['function'])}"
            for r in records
        ] or ["  (none, forge not available or failed)"]),
    ]
    save_raw(output_dir, "forge-coverage-analysis", "\n".join(lines))

    _log("done")
    return analysis
