"""
Phase 5C — Manual Dynamic Analysis Result Collection

Collects and aggregates test results from auditor-driven testing lanes
(5C.1–5C.9).  The auditor runs tests outside the pipeline; this module
parses their outputs into the ``DynamicAnalysisResults`` model and writes
``test-results.json``.

Supported result formats:
  • Forge test JSON            (``forge test --json``)
  • Echidna JSON               (``echidna … --format json``)
  • Medusa JSON                (``medusa fuzz … --json``)
  • Generic test-results JSON  (pre-formatted to the schema)

→ writes ``test-results.json``
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from shutil import which

from audit_core.artifact_io import write_text
from audit_core.models import (
    DynamicAnalysisResults,
    ProvenProperty,
    SuiteRun,
    Violation,
)
from audit_core.phase_inputs import phase_output_dir
from audit_core.phases.p4_manual_review.automated_review_prep import (
    _resolve_is_soroban,
)
from audit_core.phases.p5_dynamic_analysis import handler_coverage
from audit_core.phases.p5_dynamic_analysis.automated_test_prep import _forge_gas
from audit_core.phases.p5_dynamic_analysis.handler_coverage import LOG_PREFIX
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    run_invariants,
    should_autorun_campaign,
)
from audit_core.runner import log, save_raw

PHASE = "5C"

#: Test-runner binaries whose absence (with `--skip-tools` or an empty result)
#: means an empty test-results.json is degraded, not a clean pass. (#1279)
_TEST_RUNNERS = ("forge", "medusa", "echidna", "halmos")
_SOROBAN_RUNNERS = ("cargo",)

#: Fuzzer statuses meaning the campaign hit its budget without a verdict —
#: neither pass nor fail. Recorded as ``_INCONCLUSIVE`` and kept out of the
#: "tested" set so an unresolved (in-progress) property is not dropped from
#: untested-invariants.json as if it had been verified. (#1805)
_INPROGRESS_STATUSES = frozenset({"fuzzing", "in_progress", "inprogress", "running"})
#: Result value recorded for an in-progress / unresolved run.
_INCONCLUSIVE = "inconclusive"
#: Every run result that is **not a verdict**. A `timeout` (budget exhausted) and
#: an `error` (Medusa ``not_started``, forge ``Skipped``/unknown status) are as
#: undecided as an explicit `inconclusive`, but only the latter was excluded from
#: the "tested" set — so a property the fuzzer never decided was deleted from
#: untested-invariants.json and the report showed 0 untested invariants when
#: several were never checked. (#2240)
#: Result recorded for a generated invariant stub that reverts with the
#: generator's own "not implemented" placeholder.
_UNIMPLEMENTED = "unimplemented"
#: The placeholder `gen_invariants` emits for an invariant it could not encode
#: (`revert("invariant_<id> not implemented")`). It reverts deliberately — an
#: empty body would pass vacuously and be counted as a *tested* invariant — but
#: the revert is not a property violation, and counting it as one reported
#: 17 fabricated "violations" for a target whose real violation count was 0.
#: Classified undecided instead, so the invariant correctly stays listed in
#: untested-invariants.json rather than being reported as a broken property.
_UNIMPLEMENTED_RE = re.compile(
    r"invariant_\S*\s+not implemented|not implemented -", re.IGNORECASE)
_UNDECIDED_RESULTS = frozenset(
    {_INCONCLUSIVE, "timeout", "error", _UNIMPLEMENTED})

#: audit-core's own artefact basenames. Matched EXACTLY (plus the ``-summary``
#: style suffixes below), never as a substring: a substring match dropped every
#: result file whose name merely *contained* one of these words —
#: ``echidna-invariant-run.json``, ``invariants-fuzz.json``,
#: ``medusa-invariant.json`` are the most natural names for an invariant-fuzzing
#: campaign's output, and a solved (broken) property in any of them never
#: produced a Violation. (#2247)
_SKIP_ARTEFACT_STEMS = frozenset({
    "scope", "scope-conflicts", "fingerprint", "structural-fingerprint",
    "threat-model", "invariants", "untested-invariants", "provenance",
    "attack-surface", "attack-trees", "actors", "findings", "test-prep",
    "test-workspace", "test-results", "exploit-scaffolds", "exploit-chains",
    "severity", "severity-calibration", "report", "remediation",
    "package", "package-lock", "tsconfig", "hardhat.config",
    # 5B.2's own generated tool config: structurally indistinguishable from a
    # medusa *result* file to `_detect_format`. (#1810)
    "medusa",
})
#: Artefact stems that also appear with a descriptive suffix (``test-results``
#: is written alongside ``test-results-summary`` via ``save_raw``). Matched as a
#: prefix so the aggregator does not re-ingest its own output. (#1805)
_SKIP_ARTEFACT_PREFIXES = ("test-results", "untested-invariants")
#: audit-core's own raw tool-output dump. 5A persists its runner stdout here
#: (``save_raw(output_dir, "cargo-test", …)``), which 5C then re-parsed as a
#: result file — the project's own unit tests reappeared as 5C SuiteRuns,
#: double-counted against ``test-prep.json.existingSuiteResults``. (#2330)
_RAW_DIR_NAME = "raw"


def _no_test_runner(is_soroban: bool) -> bool:
    """True when none of the expected test-runner binaries are on PATH."""
    runners = _SOROBAN_RUNNERS if is_soroban else _TEST_RUNNERS
    return not any(which(r) for r in runners)


# Valid method values (from doc schema)
_VALID_METHODS = frozenset({
    "unit", "fork", "invariant-fuzz", "stateful-fuzz",
    "differential", "formal", "adversarial",
})


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── Forge test JSON parser ──────────────────────────────────────────────


def _forge_duration_ms(duration: object) -> str:
    """Render a forge per-test ``duration`` as an ``"<n>ms"`` string.

    Forge ``--json`` emits per-test durations as a ``{"secs": S, "nanos": N}``
    object; the old ``f"{duration}ms"`` on that truthy dict produced a bogus
    ``"{'secs': 0, 'nanos': …}ms"`` (#1805). Compute the milliseconds from the
    object; accept a bare number too, and no-op (``""``) on anything else so a
    malformed value never crashes or leaks a dict repr.
    """
    if isinstance(duration, dict):
        secs = duration.get("secs") or 0
        nanos = duration.get("nanos") or 0
        try:
            ms = secs * 1000 + nanos / 1_000_000
        except TypeError:
            return ""
        if ms == int(ms):
            ms = int(ms)
        return f"{ms}ms"
    if isinstance(duration, bool):  # guard: bool is an int subclass
        return ""
    if isinstance(duration, (int, float)):
        return f"{duration}ms"
    if isinstance(duration, str) and duration.strip():
        return f"{duration}ms"
    return ""


def parse_forge_test_results(raw: str) -> list[SuiteRun]:
    """Parse ``forge test --json`` output into *SuiteRun* entries."""
    if not raw or not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []

    runs: list[SuiteRun] = []
    # forge --json is single-nested: {"path:Contract": {"test_results": {...},
    # "duration":…, "warnings":…}}. The previous double loop consumed the suite
    # id and iterated the suite's own fields, so test_results was never found
    # and forge results silently vanished. (#1110)
    for suite_id, suite in data.items():
        if not isinstance(suite, dict):
            continue
        test_results = suite.get("test_results") or {}
        if isinstance(test_results, dict):
            items = [
                {**v, "test": v.get("test") or v.get("name") or k}
                for k, v in test_results.items() if isinstance(v, dict)
            ]
        elif isinstance(test_results, list):
            items = [t for t in test_results if isinstance(t, dict)]
        else:
            items = []
        for t in items:
            name = t.get("test", "") or t.get("name", "")
            status = t.get("status", "")
            result_str = {
                "Success": "pass",
                "Failure": "fail",
            }.get(status, "error")

            method = _infer_method_from_name(name)
            gas = _forge_gas(t)
            duration_str = _forge_duration_ms(t.get("duration"))

            counterexample = ""
            # Logs explain a failure. On a pass they are the test's own chatter,
            # and since the baseline runs with `-vv` every test has some.
            logs = [ln for ln in (t.get("decoded_logs") or [])
                    if LOG_PREFIX not in str(ln)] if result_str != "pass" else []
            ce = t.get("counterexample") or logs or ""
            if ce:
                counterexample = (
                    json.dumps(ce) if isinstance(ce, (dict, list)) else str(ce)
                )

            # A generated stub that reverts "not implemented" is an unencoded
            # invariant, not a broken one. Demote it out of `fail` so it is
            # neither counted as a violation nor treated as tested.
            if result_str == "fail" and _UNIMPLEMENTED_RE.search(
                    f"{t.get('reason') or ''} {counterexample}"):
                result_str = _UNIMPLEMENTED

            runs.append(SuiteRun(
                method=method,
                tool="forge",
                target=suite_id,
                property=name,
                result=result_str,
                counterexample=counterexample,
                duration=duration_str,
                coverage="",
                notes=f"gas={gas}" if gas else "",
                # Preserve a finding id if a finding-targeted harness tagged the
                # test, so a failing run's violation joins back by id (#1270).
                findingId=str(t.get("findingId") or ""),
                ))
    return runs


def forge_failure_reasons(raw: str) -> dict[tuple[str, str], str]:
    """``{(suite id, test name): reason}`` for every forge test that failed.

    :func:`parse_forge_test_results` keeps the counterexample but not forge's
    ``reason`` string, which is the one place a ``setUp() failed`` revert says
    so. The counterexample triage (#3754) reads it; nothing else does, so it is
    recovered here rather than added to ``SuiteRun``. Pure. Never raises.
    """
    try:
        data = json.loads(raw or "")
    except json.JSONDecodeError:
        return {}
    out: dict[tuple[str, str], str] = {}
    if not isinstance(data, dict):
        return out
    for suite_id, suite in data.items():
        if not isinstance(suite, dict):
            continue
        tr = suite.get("test_results") or {}
        items = (
            [{**v, "test": v.get("test") or v.get("name") or k}
             for k, v in tr.items() if isinstance(v, dict)]
            if isinstance(tr, dict) else
            [t for t in tr if isinstance(t, dict)] if isinstance(tr, list) else [])
        for t in items:
            if t.get("status") == "Failure" and t.get("reason"):
                out[(str(suite_id), str(t.get("test") or t.get("name") or ""))] = (
                    str(t["reason"]))
    return out


def _infer_method_from_name(name: str) -> str:
    """Infer the testing method from a test function name."""
    lower = name.lower()
    if "invariant" in lower:
        return "invariant-fuzz"
    if "fuzz" in lower or "stateful" in lower:
        return "stateful-fuzz"
    if "fork" in lower:
        return "fork"
    if "diff" in lower:
        return "differential"
    if "adversarial" in lower or "mock" in lower:
        return "adversarial"
    return "unit"


# ── Echidna JSON parser ────────────────────────────────────────────────


def parse_echidna_results(raw: str) -> tuple[list[SuiteRun], list[Violation]]:
    """Parse Echidna JSON output.

    Echidna ``--format json`` produces an array of property-test results::

        [{"name": "prop_...", "status": "passed|failed|…",
          "counterexample": [...], ...}]

    Returns ``(test_runs, violations)``.
    """
    if not raw or not raw.strip():
        return [], []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return [], []

    if isinstance(data, dict):
        data = data.get("tests") or data.get("results") or []
    if not isinstance(data, list):
        return [], []

    runs: list[SuiteRun] = []
    violations: list[Violation] = []

    for entry in data:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name", "") or entry.get("property", "")
        status = (entry.get("status") or "").lower()
        # Echidna's `--format json` carries the failing call sequence under
        # `transactions` (beside contract/name/status/error). Only
        # `counterexample`/`reproducer` were read, so a solved property shipped a
        # Violation with an empty counterexample — precisely the reproduction
        # sequence a p6 PoC needs. (#2291)
        ce = (
            entry.get("counterexample")
            or entry.get("reproducer")
            or entry.get("transactions")
            or ""
        )
        ce_str = json.dumps(ce) if isinstance(ce, (dict, list)) else str(ce) if ce else ""
        # Carry the originating finding id if a finding-targeted harness tagged
        # the property, so a failed property joins back to its finding by id
        # rather than orphaning as a DYN-* entry (#1270).
        finding_id = str(entry.get("findingId") or "")

        # Echidna's TestState `Solved` means the fuzzer FOUND a counterexample —
        # the property is broken. It must map to `fail` (create a Violation), not
        # pass; recording it clean marked a fuzzer-found bug as "tested clean" and
        # dropped it from untested-invariants.json. (#1805)
        result_str = "pass"
        if status in ("failed", "falsified", "solved"):
            result_str = "fail"
        elif status in ("timeout",):
            result_str = "timeout"
        elif status in _INPROGRESS_STATUSES:
            result_str = _INCONCLUSIVE
        elif status != "passed":
            result_str = "error"

        runs.append(SuiteRun(
            method="invariant-fuzz",
            tool="echidna",
            target="",
            property=name,
            result=result_str,
            counterexample=ce_str,
            findingId=finding_id,
        ))

        if result_str == "fail":
            violations.append(Violation(
                property=name,
                method="invariant-fuzz",
                tool="echidna",
                counterexample=ce_str,
                severity="",
                findingId=finding_id,
            ))

    return runs, violations


# ── Medusa JSON parser ─────────────────────────────────────────────────


def parse_medusa_results(raw: str) -> tuple[list[SuiteRun], list[Violation]]:
    """Parse Medusa JSON output.

    Medusa ``--json`` output contains a ``propertyTests`` and/or
    ``results`` array similar to Echidna.

    Returns ``(test_runs, violations)``.
    """
    if not raw or not raw.strip():
        return [], []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return [], []

    entries: list[dict] = []
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        entries = data.get("propertyTests") or data.get("results") or data.get("tests") or []

    runs: list[SuiteRun] = []
    violations: list[Violation] = []

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name", "") or entry.get("property", "")
        status = (entry.get("status") or "").lower()
        ce = entry.get("counterexample") or entry.get("sequence") or ""
        ce_str = json.dumps(ce) if isinstance(ce, (dict, list)) else str(ce) if ce else ""
        # Carry the originating finding id if a finding-targeted harness tagged
        # the property, so a failed property joins back to its finding by id
        # rather than orphaning as a DYN-* entry (#1270).
        finding_id = str(entry.get("findingId") or "")

        # An in-progress `fuzzing` status is budget-limited, not a verdict: record
        # it inconclusive (not pass) so it is not counted as a verified property
        # and dropped from untested-invariants.json. (#1805)
        result_str = "pass"
        if status in ("failed", "falsified"):
            result_str = "fail"
        elif status in ("timeout",):
            result_str = "timeout"
        elif status in _INPROGRESS_STATUSES:
            result_str = _INCONCLUSIVE
        elif status != "passed":
            result_str = "error"

        runs.append(SuiteRun(
            method="stateful-fuzz",
            tool="medusa",
            target="",
            property=name,
            result=result_str,
            counterexample=ce_str,
            findingId=finding_id,
        ))

        if result_str == "fail":
            violations.append(Violation(
                property=name,
                method="stateful-fuzz",
                tool="medusa",
                counterexample=ce_str,
                severity="",
                findingId=finding_id,
            ))

    return runs, violations


# ── Cargo test text parser ────────────────────────────────────────────

_CARGO_TEST_LINE_RE = re.compile(
    r"^test\s+(\S+)\s+\.\.\.\s*(ok|FAILED|ignored)", re.MULTILINE
)
_CARGO_SUMMARY_RE = re.compile(
    r"test result:\s*(ok|FAILED)\.\s*(\d+)\s+passed;\s*(\d+)\s+failed"
)


def parse_cargo_test_output(raw: str) -> list[SuiteRun]:
    """Parse ``cargo test`` stdout into *SuiteRun* entries.

    Handles individual test lines of the form::

        test some::path::test_name ... ok
        test other::test_fail ... FAILED

    and the trailing summary line::

        test result: ok. 5 passed; 0 failed; 0 ignored
    """
    if not raw or not raw.strip():
        return []

    runs: list[SuiteRun] = []
    for m in _CARGO_TEST_LINE_RE.finditer(raw):
        name, outcome = m.group(1), m.group(2)
        if outcome == "ignored":
            continue
        result_str = "pass" if outcome == "ok" else "fail"
        runs.append(SuiteRun(
            method=_infer_method_from_name(name),
            tool="cargo-test",
            target="",
            property=name,
            result=result_str,
            counterexample="",
        ))
    return runs


# ── Generic pre-formatted JSON parser ──────────────────────────────────


def parse_generic_results(raw: str) -> DynamicAnalysisResults:
    """Parse a pre-formatted ``test-results.json`` into the model.

    Accepts JSON matching the ``test-results.json`` schema directly.
    """
    if not raw or not raw.strip():
        return DynamicAnalysisResults()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return DynamicAnalysisResults()

    if not isinstance(data, dict):
        return DynamicAnalysisResults()

    runs = [
        SuiteRun(**{k: v for k, v in tr.items() if k in SuiteRun.__dataclass_fields__})
        for tr in (data.get("testRuns") or [])
        if isinstance(tr, dict)
    ]
    viols = [
        Violation(**{k: v for k, v in v.items() if k in Violation.__dataclass_fields__})
        for v in (data.get("violations") or [])
        if isinstance(v, dict)
    ]
    proven = [
        ProvenProperty(**{k: v for k, v in p.items() if k in ProvenProperty.__dataclass_fields__})
        for p in (data.get("provenProperties") or [])
        if isinstance(p, dict)
    ]

    return DynamicAnalysisResults(
        testRuns=runs,
        violations=viols,
        provenProperties=proven,
        notes=data.get("notes", ""),
    )


# ── File scanner ────────────────────────────────────────────────────────


_MEDUSA_INDICATORS = ("medusa", "propertytests")
_ECHIDNA_INDICATORS = ("echidna",)
_FORGE_INDICATORS = ("test_results",)


def _has_medusa_sequence(entries: list) -> bool:
    """True if any property-test entry is *structurally* a medusa result.

    Medusa carries its call sequence either as an entry-level ``sequence`` key or
    as a ``counterexample`` object with a ``sequence`` key. Checking the actual
    keys — rather than the substring ``"sequence"`` anywhere in the serialized
    blob — stops an Echidna counterexample that merely *contains* the string
    "sequence" (a call/arg value) from being misrouted to medusa. (#1805)
    """
    for e in entries:
        if not isinstance(e, dict):
            continue
        if "sequence" in e:
            return True
        ce = e.get("counterexample")
        if isinstance(ce, dict) and "sequence" in ce:
            return True
    return False


def _detect_format(data: dict | list) -> str:
    """Heuristic detection of tool output format."""
    # Check top-level keys first for fast matching
    if isinstance(data, dict):
        if "testRuns" in data:
            return "generic"
        if "propertyTests" in data:
            return "medusa"
    # Array of property-test entries → echidna or medusa. Both tools emit a
    # top-level array of {name, status, counterexample}, so disambiguate before
    # defaulting to echidna: medusa's serialized output carries its own
    # indicators, and its counterexamples are call `sequence` objects, which we
    # detect by structural key (not a bare substring) so an echidna
    # counterexample that merely contains "sequence" is not misrouted.
    if isinstance(data, list) and data:
        sample = data[0] if isinstance(data[0], dict) else {}
        if "name" in sample and "status" in sample:
            blob = json.dumps(data)[:2000].lower()
            if any(ind in blob for ind in _MEDUSA_INDICATORS) or _has_medusa_sequence(data):
                return "medusa"
            return "echidna"
    # Also handle {"tests": [...]} wrapper for echidna
    if isinstance(data, dict) and "tests" in data:
        tests = data["tests"]
        if isinstance(tests, list) and tests:
            sample = tests[0] if isinstance(tests[0], dict) else {}
            if "name" in sample and "status" in sample:
                return "echidna"
    # `forge test --json` emits {"<path>:<Suite>": {"test_results": {...}}}. Its
    # indicator is a real structural key, so check it BEFORE the medusa/echidna
    # substring sniff: those were tested first against a 2000-char blob of the
    # whole document, so a forge result whose suite id merely contained
    # "echidna" or "medusa" — an Echidna/Medusa handler contract kept beside the
    # Foundry tests, a routine layout — was handed to the wrong parser, which
    # found no `tests`/`results` key and returned nothing. Every run in the file
    # was silently dropped. (#2248)
    if isinstance(data, dict) and _has_forge_suite(data):
        return "forge"
    raw_str = json.dumps(data)[:2000].lower()
    if any(ind in raw_str for ind in _MEDUSA_INDICATORS):
        return "medusa"
    if any(ind in raw_str for ind in _ECHIDNA_INDICATORS):
        return "echidna"
    if any(ind in raw_str for ind in _FORGE_INDICATORS):
        return "forge"
    return "unknown"


def _has_forge_suite(data: dict) -> bool:
    """True when *data* carries a ``forge test --json`` suite entry. (#2248)

    Structural, not textual: at least one top-level value must be a mapping with
    a ``test_results`` key — the shape ``parse_forge_results`` consumes.
    """
    return any(
        isinstance(v, dict) and "test_results" in v for v in data.values()
    )


def _detect_cargo_text_format(raw: str) -> bool:
    """Return True if *raw* looks like ``cargo test`` stdout output."""
    return bool(_CARGO_TEST_LINE_RE.search(raw) or _CARGO_SUMMARY_RE.search(raw))


def _is_own_artefact(path: Path, root: Path) -> bool:
    """True when *path* is audit-core's own output rather than a tool result.

    Two rules, both deliberately narrow:

    - the file's stem is an audit-core artefact name (exact match, or one of the
      few that carry a descriptive suffix). The previous *substring* match
      dropped any result file whose name merely contained "invariant",
      "findings", "report", "exploit", "severity", "threat" or "scope" — so an
      Echidna run saved as ``echidna-invariant-run.json`` was silently skipped
      and the broken property it found never became a Violation (#2247);
    - the file sits under a ``raw/`` directory, where every audit-core tool dumps
      its own stdout. 5A's ``raw/cargo-test.txt`` was being re-parsed as a result
      file, so the project's own unit tests reappeared as 5C SuiteRuns (#2330).
    """
    try:
        rel = path.relative_to(root)
    except ValueError:
        rel = Path(path.name)
    if _RAW_DIR_NAME in rel.parts[:-1]:
        return True
    stem = path.stem.lower()
    if stem in _SKIP_ARTEFACT_STEMS:
        return True
    return any(stem.startswith(p) for p in _SKIP_ARTEFACT_PREFIXES)


def scan_result_files(directory: Path) -> list[tuple[Path, str]]:
    """Scan a directory for test result files and detect their format.

    Returns ``[(path, format)]`` pairs where format is one of
    ``forge``, ``echidna``, ``medusa``, ``generic``, ``cargo``, ``unknown``.
    """
    results: list[tuple[Path, str]] = []
    if not directory.is_dir():
        return results

    # JSON result files (forge, echidna, medusa, generic)
    for path in sorted(directory.rglob("*.json")):
        if not path.is_file() or _is_own_artefact(path, directory):
            continue
        try:
            data = json.loads(path.read_text(errors="replace"))
        except (json.JSONDecodeError, OSError):
            continue
        fmt = _detect_format(data)
        if fmt != "unknown":
            results.append((path, fmt))

    # Text result files (cargo test stdout)
    for path in sorted(directory.rglob("*.txt")):
        if not path.is_file() or _is_own_artefact(path, directory):
            continue
        try:
            raw = path.read_text(errors="replace")
        except OSError:
            continue
        if _detect_cargo_text_format(raw):
            results.append((path, "cargo"))

    return results


def collect_results_from_file(
    path: Path,
    fmt: str,
) -> tuple[list[SuiteRun], list[Violation], list[ProvenProperty]]:
    """Parse a single result file into model entries."""
    try:
        raw = path.read_text(errors="replace")
    except OSError:
        return [], [], []

    runs: list[SuiteRun] = []
    viols: list[Violation] = []
    proven: list[ProvenProperty] = []

    if fmt == "forge":
        runs = parse_forge_test_results(raw)
        # Extract violations from failed runs, carrying any finding id the run
        # preserved so the violation can join back to its finding by id (#1270).
        for r in runs:
            if r.result == "fail":
                viols.append(Violation(
                    property=r.property,
                    method=r.method,
                    tool=r.tool,
                    counterexample=r.counterexample,
                    severity="",
                    findingId=r.findingId,
                ))
    elif fmt == "echidna":
        runs, viols = parse_echidna_results(raw)
    elif fmt == "medusa":
        runs, viols = parse_medusa_results(raw)
    elif fmt == "generic":
        result = parse_generic_results(raw)
        runs = result.testRuns
        viols = result.violations
        proven = result.provenProperties
    elif fmt == "cargo":
        runs = parse_cargo_test_output(raw)
        for r in runs:
            if r.result == "fail":
                viols.append(Violation(
                    property=r.property,
                    method=r.method,
                    tool=r.tool,
                    counterexample=r.counterexample,
                    severity="",
                    findingId=r.findingId,
                ))

    return runs, viols, proven


# ── Feedback: update findings + untested invariants ─────────────────────


def _mark_dynamically_confirmed(finding: dict, v: Violation) -> None:
    """Tag *finding* (in place) as dynamically reproduced by violation *v*.

    Records the corroborating tool/method/counterexample so a finding whose
    exploit a fuzzer actually broke reflects that, and fills a missing severity
    from the violation. Never downgrades an existing severity.
    """
    finding["dynamicallyConfirmed"] = True
    finding["dynamicConfirmation"] = {
        "tool": v.tool,
        "method": v.method,
        "counterexample": v.counterexample,
    }
    if v.severity and not str(finding.get("severity") or "").strip():
        finding["severity"] = v.severity


def update_findings_with_violations(
    findings: dict,
    violations: list[Violation],
) -> dict:
    """Fold dynamic-analysis violations back into findings.json.

    A tool-derived violation is joined to an existing finding by **id first**
    (``v.findingId == finding["id"]``), then by property→title as a fallback
    when the violation carries no id (or its id matches nothing). A matched
    finding is updated in place — tagged ``dynamicallyConfirmed`` with the
    corroborating tool/method/counterexample — instead of the violation
    orphaning as a fresh ``DYN-*`` entry whose originating finding never learns
    its exploit was reproduced (#1270). Only a violation matching no existing
    finding is appended as a new ``"dynamic"``-source entry (id = its
    ``findingId`` if set, else ``DYN-NNN``).

    ``findings["findings"]`` is the real top-level list key (``ManualFindings``
    has no ``items``).
    """
    # `mcp_server._load_findings` documents and supports a **bare list**
    # findings.json, so that shape is sanctioned inside this codebase — but both
    # entrypoints passed whatever JSON was on disk straight in, and `.get` on a
    # list raised, aborting the whole Phase-5 collection with no artifact
    # written. Normalise instead of crashing. (#2359)
    if isinstance(findings, list):
        findings = {"findings": findings}
    elif not isinstance(findings, dict):
        return {"findings": []}

    raw_items = findings.get("findings")
    # A `findings` value that is present but NOT a list is real content in a
    # shape we do not understand (a hand-edit, a third-party writer). Replacing
    # it with the violation rows would discard the auditor's file, so refuse:
    # the violations are still returned, but the existing mapping is left
    # untouched for a human to reconcile. (#2361)
    if raw_items is not None and not isinstance(raw_items, list) and raw_items:
        # Non-EMPTY: real content in a shape we do not understand. #1805 coerced
        # it to `[]` and then wrote the violation rows over it, which silently
        # destroyed every manual finding. An *empty* non-list carries nothing, so
        # it still degrades to `[]` as #1805 intended. (#2361, #1805)
        _log(
            "findings.json 'findings' is not a list. Refusing to overwrite it "
            "with violation rows; leaving the artifact untouched",
        )
        return findings
    items = raw_items if isinstance(raw_items, list) else []
    by_id = {
        str(it.get("id") or "").strip(): it
        for it in items
        if isinstance(it, dict) and str(it.get("id") or "").strip()
    }
    by_title = {
        key: it
        for it in items
        if isinstance(it, dict)
        and (key := (it.get("property", "") or it.get("title", "")).strip().lower())
    }
    # Seed the DYN-* auto-id counter from the max existing DYN-NNN so a re-run
    # (or the re-ingest of an earlier artefact) does not collide with or leave
    # gaps around ids that already exist. (#1805)
    dyn_max = 0
    for it in items:
        if not isinstance(it, dict):
            continue
        m = re.fullmatch(r"DYN-(\d+)", str(it.get("id") or "").strip())
        if m:
            dyn_max = max(dyn_max, int(m.group(1)))

    for v in violations:
        fid = (v.findingId or "").strip()
        title_key = v.property.strip().lower()

        # Match by id first, then fall back to the property→title join.
        target = by_id.get(fid) if fid else None
        if target is None and title_key:
            target = by_title.get(title_key)

        if target is not None:
            _mark_dynamically_confirmed(target, v)
            continue

        # Orphan: no existing finding matched → append a new dynamic entry.
        if fid:
            new_id = fid
        else:
            dyn_max += 1
            new_id = f"DYN-{dyn_max:03d}"
        entry = {
            "id": new_id,
            "title": v.property,
            "source": "dynamic",
            "method": v.method,
            "tool": v.tool,
            "severity": v.severity or "undetermined",
            "counterexample": v.counterexample,
            "dynamicallyConfirmed": True,
        }
        # A model proposal rides along so the agent sees the duplicate where it
        # would act on it. Written only beside an answer: a keyless run's
        # findings.json is unchanged. (#3773)
        if v.proposedFindingId:
            entry["proposedFindingId"] = v.proposedFindingId
        if v.jev.get("proposedFindingId"):
            entry["jev"] = {"proposedFindingId": v.jev["proposedFindingId"]}
        items.append(entry)
        by_id[new_id] = entry
        if title_key:
            by_title[title_key] = entry

    findings["findings"] = items
    return findings


# ── Typed-decision triage of what failed (#3750, #3754, #3773) ──────────
#
# Every non-stub failure used to arrive downstream as the same thing: a
# violation, High from the harness, with nothing asking whether the TARGET
# broke the property or the harness did. The p5 doc requires that check and no
# code performed it. These two passes put a typed answer beside each failure,
# and beside each orphaned violation the finding it most likely restates. Both
# run only with the model on, and both only ADD: `result`, `severity` and
# `dynamicallyConfirmed` are measured or joined exactly as before.

_TEST_RESULTS = "p5_dynamic_analysis/test-results.json"


def _failure_row(obj: Violation | SuiteRun, reason: str = "") -> dict:
    row = {
        "property": obj.property, "counterexample": obj.counterexample,
        "tool": obj.tool, "method": obj.method,
        "target": getattr(obj, "target", ""),
    }
    if reason:
        row["reason"] = reason
    return row


def triage_failures(
    violations: list[Violation],
    runs: list[SuiteRun],
    *,
    repo: Path | None,
    output_dir: Path | None,
    reasons: dict[tuple[str, str], str] | None = None,
) -> None:
    """Class every violation and every ``fail`` run, in place. (#3750, #3754)

    One counterexample question per failure, all in one concurrent pass. A run
    keeps ``result="fail"`` and a violation keeps its ``severity``: the class is
    written beside them as ``triageClass`` with its decision record, and a
    low-confidence answer lands as ``unknown``. Off: returns at once.
    """
    from audit_core import jev
    from audit_core.phases.p5_dynamic_analysis import jev_p5

    if not jev.enabled():
        return
    reasons = reasons or {}
    targets: list[tuple[Violation | SuiteRun, dict, str]] = []
    for i, v in enumerate(violations):
        targets.append((v, _failure_row(v), f"{_TEST_RESULTS}#violations[{i}]"))
    for i, r in enumerate(runs):
        if r.result == "fail":
            reason = reasons.get((r.target, r.property), "")
            targets.append((r, _failure_row(r, reason), f"{_TEST_RESULTS}#testRuns[{i}]"))
    if not targets:
        return
    qs = jev_p5.triage_questions()
    results = jev_p5.ask_rows(
        [(jev_p5.counterexample_state(repo, row), qs, consumer)
         for _obj, row, consumer in targets],
        output_dir=output_dir)
    for (obj, _row, _c), res in zip(targets, results, strict=True):
        a = res.get(jev_p5.TRIAGE_FIELD) if res else None
        if a is None:
            continue
        obj.triageClass = jev_p5.triage_label(a)
        obj.jev = {**obj.jev, jev_p5.TRIAGE_FIELD: a.record()}


def _join_indexes(items: list) -> tuple[dict[str, dict], dict[str, dict]]:
    by_id = {
        str(it.get("id") or "").strip(): it
        for it in items
        if isinstance(it, dict) and str(it.get("id") or "").strip()
    }
    by_title = {
        key: it
        for it in items
        if isinstance(it, dict)
        and (key := (it.get("property", "") or it.get("title", "")).strip().lower())
    }
    return by_id, by_title


def _joined(v: Violation, by_id: dict, by_title: dict) -> dict | None:
    fid = (v.findingId or "").strip()
    target = by_id.get(fid) if fid else None
    if target is None and v.property.strip():
        target = by_title.get(v.property.strip().lower())
    return target


#: A Choice carries at most 255 labels; one is ``none``.
_MAX_JOIN_CANDIDATES = 254
_NO_FINDING = "none"


def propose_finding_joins(
    findings: dict | list | None,
    violations: list[Violation],
    *,
    output_dir: Path | None,
) -> None:
    """Propose the finding each orphaned violation restates, in place. (#3773)

    A violation joins a finding by id, else by exact title; a reworded title
    misses and becomes a fresh ``DYN-NNN``, a duplicate of the finding it
    confirms. For each violation that misses both, one Choice over the
    in-scope finding ids plus ``none``. A confident non-``none`` answer is
    written as ``proposedFindingId`` with its record. It is a proposal: the
    join itself, ``dynamicallyConfirmed`` and the ``DYN-NNN`` creation are
    unchanged, and the agent or auditor applies it.
    """
    from audit_core import jev
    from audit_core.jev import Choice
    from audit_core.phases.p5_dynamic_analysis import jev_p5

    if not jev.enabled() or not violations:
        return
    if isinstance(findings, list):
        items = findings
    elif isinstance(findings, dict) and isinstance(findings.get("findings"), list):
        items = findings["findings"]
    else:
        return
    by_id, by_title = _join_indexes(items)
    candidates = [
        it for it in items
        if isinstance(it, dict) and str(it.get("id") or "").strip()
    ]
    if not candidates or len(candidates) > _MAX_JOIN_CANDIDATES:
        return
    options = {str(it["id"]).strip(): str(it.get("title") or "")[:200] or None
               for it in candidates}
    options[_NO_FINDING] = "this violation restates none of the findings"
    question = Choice.of(
        "A dynamic test violated the property below. Which existing finding "
        "describes the same bug, if any? Pick by root cause and code location, "
        "not by wording.", options)
    summaries = [
        {k: str(it.get(k) or "")[:600] for k in
         ("id", "title", "rootCause", "locus", "file", "function") if it.get(k)}
        for it in candidates
    ]
    orphans = [(i, v) for i, v in enumerate(violations) if _joined(v, by_id, by_title) is None]
    if not orphans:
        return
    results = jev_p5.ask_rows(
        [({"violation": {**_failure_row(v), "triageClass": v.triageClass}
           if v.triageClass else _failure_row(v),
           "findings": summaries},
          {"proposedFindingId": question},
          f"{_TEST_RESULTS}#violations[{i}]")
         for i, v in orphans],
        output_dir=output_dir)
    for (_i, v), res in zip(orphans, results, strict=True):
        a = res.get("proposedFindingId") if res else None
        if a is None:
            continue
        label = jev.choice_label(a)
        v.jev = {**v.jev, "proposedFindingId": a.record()}
        if label not in ("unknown", _NO_FINDING) and not v.proposedFindingId:
            v.proposedFindingId = label


def update_untested_invariants(
    untested: dict,
    tested_properties: set[str],
    newly_discovered: list[ProvenProperty],
) -> dict:
    """Remove tested invariants, append newly proven properties.

    ``untested`` is the deserialized ``untested-invariants.json`` (its
    top-level list key is ``invariants``, not ``items``).
    """
    # Graceful degradation: coerce a malformed non-list `invariants` to []. (#1805)
    raw_items = untested.get("invariants")
    items = raw_items if isinstance(raw_items, list) else []
    tested_lower = {p.strip().lower() for p in tested_properties}

    def _is_tested(it: dict) -> bool:
        """Did Phase 5 decide this invariant?

        Phase 4's sole producer (``manual_findings.add_untested_invariant``)
        writes the invariant *text* into ``description`` — ``UntestedInvariant``
        has no ``property`` field at all — so the old
        ``property or id`` discriminator fell through to the synthetic
        ``UI-00N`` id, a string a set of tested property names can never
        contain. Every Phase-4-recorded invariant therefore survived in
        untested-invariants.json even after Phase 5 proved it, and the report
        overstated how much was left unchecked. Match the invariant text from
        *either* producer key, and keep ``id`` as its own explicit-id match
        rather than a text fallback. (#2411)
        """
        text = str(it.get("property") or it.get("description") or "").strip().lower()
        iid = str(it.get("id") or "").strip().lower()
        return (bool(text) and text in tested_lower) or (bool(iid) and iid in tested_lower)

    # Remove invariants that were tested
    remaining = [it for it in items if isinstance(it, dict) and not _is_tested(it)]

    # Proven properties used to be appended to `invariants` itself, so a
    # consumer counting `len(untested["invariants"])` — the natural reading of
    # the filename — counted proven properties as untested and inverted the
    # metric. They get their own key; `invariants` is strictly untested. (#2292)
    proven_key = untested.get("provenProperties")
    proven = list(proven_key) if isinstance(proven_key, list) else []
    seen_proven = {
        (str(p.get("property") or "").strip().lower(), str(p.get("tool") or ""))
        for p in proven if isinstance(p, dict)
    }
    for pp in newly_discovered:
        key = (pp.property.strip().lower(), pp.tool)
        if key in seen_proven:
            continue
        seen_proven.add(key)
        proven.append({
            "property": pp.property,
            "tool": pp.tool,
            "scope": pp.scope,
            "status": "proven",
        })

    untested["invariants"] = remaining
    untested["provenProperties"] = proven
    return untested


# ── Carry the 5B semi-automated workspace forward ───────────────────────


def _infer_method_from_tool(tool: str) -> str:
    """Infer the testing method from a 5B fuzz-campaign tool name."""
    t = tool.lower()
    if "echidna" in t:
        return "invariant-fuzz"
    if "halmos" in t or "kontrol" in t:
        return "formal"
    return "stateful-fuzz"


def carry_forward_workspace(
    test_workspace: dict | None,
    scanned_runs: list[SuiteRun],
) -> tuple[list[SuiteRun], str]:
    """Carry the 5B semi-automated workspace forward into the 5C result.

    ``test-workspace.json`` (the ``SuiteWorkspace`` artefact) is the structured
    B→C handoff: it records the 5B fuzz campaigns, generated invariant
    harnesses / handler scaffolds and invariant triage. The orchestrator
    otherwise rebuilds everything from filesystem scans, so a configured
    campaign or a triaged-but-not-yet-executed invariant is silently dropped and
    ``test-results.json`` looks identical whether the workspace is rich or
    ``{}`` (#1262).

    Emit a placeholder :class:`SuiteRun` — result ``"configured"`` /
    ``"generated"`` / ``"pending"``, never a fabricated ``pass``/``fail`` — for
    each campaign, harness scaffold and triaged invariant that the scan did not
    already produce a real run for, so the 5B setup survives into the 5C output.
    Runs whose tool/property the scan already collected are skipped so real
    results are never shadowed. Returns ``(extra_runs, note_fragment)``; a
    missing or empty workspace yields ``([], "")`` — a clean no-op.
    """
    if not test_workspace:
        return [], ""

    scanned_tools = {r.tool.strip().lower() for r in scanned_runs if r.tool}
    scanned_props = {r.property.strip().lower() for r in scanned_runs if r.property}

    extra: list[SuiteRun] = []

    # Fuzz campaigns — carry configured campaigns whose tool the scan has not
    # already produced real runs for.
    n_campaigns = 0
    for c in test_workspace.get("fuzzCampaigns") or []:
        if not isinstance(c, dict):
            continue
        tool = str(c.get("tool") or "").strip()
        if tool and tool.lower() in scanned_tools:
            continue
        targets = [t for t in (c.get("targets") or []) if isinstance(t, str)]
        extra.append(SuiteRun(
            method=_infer_method_from_tool(tool),
            tool=tool,
            target=", ".join(targets),
            result=str(c.get("status") or "configured"),
            notes=f"5B fuzz campaign; resultsPath={c.get('resultsPath', '')}",
        ))
        n_campaigns += 1

    # Handler scaffolds — the generated invariant harnesses. Emit one run per
    # invariant, deduped per-invariant against the scanned runs. The old code
    # compared a comma-joined blob of all a scaffold's invariants against
    # individual scanned property names, so a multi-invariant scaffold never
    # matched (already-tested scaffolds re-emitted) and SuiteRun.property was an
    # unsearchable blob. (#1805)
    n_harnesses = 0
    for s in test_workspace.get("handlerScaffolds") or []:
        if not isinstance(s, dict):
            continue
        contract = str(s.get("contract") or "")
        status = str(s.get("status") or "generated")
        scaffold_path = s.get("scaffoldPath", "")
        invariants = [i for i in (s.get("invariants") or []) if isinstance(i, str)]
        # Drop invariants a real scanned run already covered; if the scaffold
        # declared invariants and all are covered, skip it entirely.
        remaining = [i for i in invariants if i.strip().lower() not in scanned_props]
        if invariants and not remaining:
            continue
        # A scaffold with no declared invariants still carries as one placeholder.
        for inv in remaining or [""]:
            extra.append(SuiteRun(
                method="invariant-fuzz",
                tool="foundry-invariant",
                target=contract,
                property=inv,
                result=status,
                notes=f"5B harness scaffold: {scaffold_path}",
            ))
            n_harnesses += 1

    # Invariant triage — properties the auditor selected as test-worthy but that
    # have no executed run yet; seed them as pending so the triage is preserved.
    n_triaged = 0
    for t in test_workspace.get("triagedInvariants") or []:
        if not isinstance(t, dict):
            continue
        prop = str(t.get("property") or "").strip()
        if not prop or prop.lower() in scanned_props:
            continue
        scanned_props.add(prop.lower())  # dedup within the triage list itself
        extra.append(SuiteRun(
            method="invariant-fuzz",
            tool="triage",
            property=prop,
            result="pending",
            notes=(
                f"5B triage: verdict={t.get('verdict', 'test-worthy')}, "
                f"source={t.get('source', '')}, "
                f"assignedTo={t.get('assignedTo', '')}"
            ),
        ))
        n_triaged += 1

    if not extra:
        return [], ""

    harness_files = sum(
        1 for h in (test_workspace.get("invariantHarnesses") or [])
        if isinstance(h, str)
    )
    note = (
        f" Carried forward from 5B workspace: {n_campaigns} fuzz campaign(s), "
        f"{n_harnesses + harness_files} harness(es), {n_triaged} triaged "
        f"invariant(s)."
    )
    return extra, note


# ── Orchestrator ────────────────────────────────────────────────────────


def _campaign_to_models(camp: dict) -> tuple[list[SuiteRun], list[Violation]]:
    """Map ``run_invariants``' dict output into 5C model entries.

    ``run_invariants`` already tags its runs/violations with the canonical
    ``invariant-fuzz`` method, so the coverage dashboard credits both the fuzz
    and invariant tiers. Defaults keep an older/leaner payload well-formed.
    """
    runs = [
        SuiteRun(
            method=r.get("method") or "invariant-fuzz",
            tool=r.get("tool") or "forge",
            target=r.get("target", ""),
            property=r.get("property", ""),
            result=r.get("result", ""),
            counterexample=r.get("counterexample", ""),
            duration=r.get("duration", ""),
            coverage=r.get("coverage", ""),
            notes=r.get("notes", ""),
        )
        for r in camp.get("testRuns") or []
    ]
    viols = [
        Violation(
            property=v.get("property", ""),
            method=v.get("method") or "invariant-fuzz",
            tool=v.get("tool") or "forge",
            counterexample=v.get("counterexample", ""),
            severity=v.get("severity", ""),
            findingId=v.get("findingId", ""),
        )
        for v in camp.get("violations") or []
    ]
    return runs, viols


#: An invariant campaign over a real protocol is minutes, not seconds; a whole
#: suite with `--cov`-scale fuzzing can be much longer. Bounded so a hung test
#: degrades the phase to "no baseline" instead of stalling the audit.
_FORGE_BASELINE_TIMEOUT = 1800


def _run_forge_baseline(repo: Path, output_dir: Path) -> bool:
    """Run the target's own Foundry suite and persist it for the parser.

    Written as ``raw/forge-baseline.json`` because the collector discovers input
    by globbing ``*.json`` under the scanned directories — ``save_raw`` would
    give it a ``.txt`` extension and the JSON path would never see it.

    Degrades quietly: no ``forge``, no ``foundry.toml``, or a non-zero exit with
    unparseable output all leave the phase to aggregate whatever else it finds.
    A *failing* suite is the interesting case and must NOT be discarded — forge
    exits non-zero precisely when an invariant broke, which is the signal this
    phase exists to capture.
    """
    if which("forge") is None or not (repo / "foundry.toml").is_file():
        return False
    from audit_core.runner import run

    # `-vv` fills `decoded_logs`, where a handler reports the reverts its own
    # try/catch hides from forge. (AUDIT-211)
    proc = run(["forge", "test", "--json", "-vv"], cwd=repo,
               timeout=_FORGE_BASELINE_TIMEOUT)
    text = (proc.stdout or "").strip()
    if not text:
        return False
    # forge prints progress on stderr and the JSON document on stdout, but a
    # build failure puts diagnostics on stdout too; keep only if it parses.
    start = text.find("{")
    if start < 0:
        return False
    try:
        json.loads(text[start:])
    except ValueError:
        return False
    raw_dir = output_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    write_text(raw_dir / "forge-baseline.json", text[start:], encoding="utf-8")
    _log("captured forge baseline campaign")
    return True


#: The per-lane summaries other p5 producers fold onto the shared
#: ``test-results.json``. ``test_results`` rebuilds the record from the
#: collected result files, so writing its own dict wholesale dropped every one
#: of them — and it is the natural LAST call in the phase (it is the
#: "collect from all lanes" tool), so the default ordering guaranteed the loss.
#: A reader of the final artefact then saw `gasDosSummary: null` and concluded
#: gas/DoS analysis never ran. (#3425)
_SIBLING_SUMMARY_KEYS: tuple[str, ...] = (
    "gasDosSummary", "forkSummary", "mutationSummary", "differentialSummary",
    "invariantKillRate", "concolicSummary",
    # A lane's "I decided nothing" verdict is evidence exactly as much as a
    # summary is, and `test_results` rebuilt the document from scratch and
    # erased both — leaving `degraded: false` beside an empty
    # `provenProperties`, which is precisely the shape the p5 skill says must
    # never read as clean. (#3597, #3425)
    "undecidedLanes", "skippedReason",
)


def demote_vacuous_passes(
    runs: list[SuiteRun], coverage: dict, measured: handler_coverage.Coverage,
) -> None:
    """Turn the passes of a vacuous campaign into ``inconclusive``. (AUDIT-211)

    A pass deletes its property from ``untested-invariants.json`` and credits the
    fuzz tier in p8, and this one was reached without a call getting through. A
    violation from the same campaign is real and stays.
    """
    for r in runs:
        if (r.tool != "forge" or r.result != "pass"
                or not handler_coverage.is_vacuous(coverage, r.target)):
            continue
        campaigns = measured.tests.get(r.target)
        if campaigns and r.property not in campaigns:
            continue  # a unit test in the same contract
        r.result = _INCONCLUSIVE
        r.notes = "; ".join(filter(None, [
            r.notes, f"{handler_coverage.LOW_COVERAGE_HANDLER}: almost every call "
                     f"of this campaign reverted, so the pass decided nothing"]))


def preserve_sibling_summaries(existing: dict | None, result: dict) -> dict:
    """*result*, with any sibling ``*Summary`` the run already computed kept.

    `mutation_test` and `fork_test` already merge; only `test_results` reset.
    Restoring what a sibling lane computed is never wrong here — this tool does
    not compute any of these keys, so it has nothing to say about them. (#3425)
    """
    if not isinstance(existing, dict):
        return result
    merged = dict(result)
    for key in _SIBLING_SUMMARY_KEYS:
        if merged.get(key) in (None, {}, "", []) and existing.get(key) not in (
                None, {}, "", []):
            merged[key] = existing[key]
    # `degraded` is a BOOLEAN, so the emptiness test above cannot carry it: a
    # rebuilt `False` is not "unset". A lane that recorded it stays recorded —
    # this tool never clears a degradation another one earned. (#3597)
    # The one exception is this tool's own coverage gate: a rerun that passes it
    # has to be able to clear what the last run set. (AUDIT-211)
    gate = existing.get("handlerCoverage")
    own_only = (isinstance(gate, dict) and gate.get("causedDegraded") is True
                and not existing.get("undecidedLanes"))
    if existing.get("degraded") is True and not own_only:
        merged["degraded"] = True
    return merged

def run_manual_dynamic_analysis(
    repo: Path,
    test_workspace: dict,
    findings: dict | None = None,
    untested_invariants: dict | None = None,
    fingerprint: dict | None = None,
    *,
    output_dir: Path | None = None,
    scan_dirs: list[Path] | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
    skip_tools: bool = False,
) -> DynamicAnalysisResults:
    """Phase 5C — collect results from auditor-driven testing lanes.

    Scans *scan_dirs* (defaults to ``output_dir`` and ``repo/test``)
    for test result files, aggregates them into *DynamicAnalysisResults*,
    and optionally updates ``findings.json`` and
    ``untested-invariants.json``.

    For Soroban repos the scanner also looks for ``*.txt`` cargo test output
    files. The framework is resolved from ``environment``/``scope`` (where it
    actually lives), falling back to ``fingerprint``.
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)
    _log("starting manual dynamic analysis result collection")

    all_runs: list[SuiteRun] = []
    all_violations: list[Violation] = []
    all_proven: list[ProvenProperty] = []

    # Run the target's OWN suite, not only the generated one.
    #
    # A Foundry campaign already runs here via `should_autorun_campaign` ->
    # `run_invariants`, but that is scoped `--match-path test/audit-core/*` and
    # gated on the generated suite existing — so it only ever exercises
    # `gen_invariants`' output, which is all `revert("... not implemented")`
    # stubs on any target outside the recognised protocol families. Everything
    # else in `test/` — the project's existing suite, and any invariant an
    # auditor hand-authored because the generator could not encode it — was
    # never executed; the phase merely globbed `scan_dirs` for JSON someone had
    # already left there.
    #
    # On the Compound V2 fork that meant `violations: 0` while `forge test` on
    # the same tree showed three genuine ones, in a hand-written suite sitting in
    # `test/invariants/`. An empty result reads as "campaign ran, nothing broke".
    # `parse_forge_test_results` already existed and is well covered; it was
    # simply never given the whole suite's output. (#3279 follow-up)
    if not skip_tools and not is_soroban and output_dir is not None:
        _run_forge_baseline(repo, output_dir)

    # Determine directories to scan
    dirs_to_scan: list[Path] = []
    if scan_dirs:
        dirs_to_scan.extend(scan_dirs)
    if output_dir and output_dir.is_dir():
        dirs_to_scan.append(output_dir)
    test_dir = repo / "test"
    if test_dir.is_dir():
        dirs_to_scan.append(test_dir)
    # For Soroban repos, also include tests/ directory
    if is_soroban:
        soroban_test_dir = repo / "tests"
        if soroban_test_dir.is_dir():
            dirs_to_scan.append(soroban_test_dir)
    # Also scan for raw outputs saved by previous phases
    raw_dir = output_dir / "raw" if output_dir else None
    if raw_dir and raw_dir.is_dir():
        dirs_to_scan.append(raw_dir)

    # Deduplicate
    seen_paths: set[Path] = set()
    from audit_core import jev

    jev_on = jev.enabled()
    forge_reasons: dict[tuple[str, str], str] = {}
    measured = handler_coverage.Coverage()
    for d in dirs_to_scan:
        if not d.is_dir():
            continue
        file_results = scan_result_files(d)
        _log(f"found {len(file_results)} result files in {d}")
        for path, fmt in file_results:
            if path in seen_paths:
                continue
            seen_paths.add(path)
            runs, viols, proven = collect_results_from_file(path, fmt)
            all_runs.extend(runs)
            all_violations.extend(viols)
            all_proven.extend(proven)
            if fmt == "forge":
                try:
                    raw_json = path.read_text(errors="replace")
                except OSError:
                    raw_json = ""
                measured.merge_missing(handler_coverage.from_forge_json(raw_json))
                if jev_on:
                    forge_reasons.update(forge_failure_reasons(raw_json))
            _log(f"  {path.name}: {len(runs)} runs, {len(viols)} violations ({fmt})")

    # ── Baseline Foundry invariant campaign (#1308) ──────────────────
    # Foundry's built-in stateful invariant fuzzer runs the generated
    # test/audit-core suite as a real property-fuzzing campaign — it needs only
    # ``forge``, none of Echidna/Medusa/Halmos (those are enhancements layered on
    # when present). Run it as the always-available baseline whenever the target
    # is a Foundry project, so a forge-only environment gets an executed campaign
    # instead of a scaffold hand-off. The gate (foundry.toml + generated suite +
    # forge) keeps a non-Foundry target degrading cleanly; ``run_invariants``
    # reports a build/setup failure as not-run (never a fabricated violation).
    if should_autorun_campaign(repo, skip_tools):
        camp = run_invariants(repo, skip_tools=skip_tools)
        if camp.get("ran"):
            camp_runs, camp_viols = _campaign_to_models(camp)
            all_runs.extend(camp_runs)
            all_violations.extend(camp_viols)
            measured.merge_missing(handler_coverage.from_forge_text(
                str(camp.get("handlerLog") or ""), "Invariants"))
            _log(
                f"ran Foundry invariant campaign: {len(camp_runs)} run(s), "
                f"{len(camp_viols)} violation(s)"
            )
        elif camp.get("skippedReason"):
            _log(f"Foundry invariant campaign not run: {camp['skippedReason']}")

    _log(
        f"total: {len(all_runs)} runs, {len(all_violations)} violations, "
        f"{len(all_proven)} proven properties"
    )

    # ── Handler revert-rate gate (AUDIT-211) ─────────────────────────
    coverage = handler_coverage.grade(measured)
    if coverage["status"] == handler_coverage.FAIL:
        demote_vacuous_passes(all_runs, coverage, measured)
        _log(f"COVERAGE GATE FAILED: {coverage['reason']}")
    elif coverage["status"] == handler_coverage.PARTIAL:
        _log(coverage["reason"])

    # Build result
    result = DynamicAnalysisResults(
        handlerCoverage=coverage,
        testRuns=all_runs,
        violations=all_violations,
        provenProperties=all_proven,
        notes=(
            f"Collected from {len(seen_paths)} result files. "
            f"Violations: {len(all_violations)}. Proven: {len(all_proven)}."
        ),
    )

    # ── Degradation provenance (#1279) ───────────────────────────────
    # Mark the artefact degraded when the test runners could not have produced
    # a result — `--skip-tools`, or no runner binary present — AND nothing was
    # collected. This lets p6/p8 treat the empty violations/provenProperties set
    # as "unknown", not "nothing violated / nothing proven". A real run that
    # collected results, or an environment with runners present, is not flagged.
    # Binary *presence* was the proxy for "a run could have happened", so a
    # container with `forge` installed but a non-Foundry target — zero result
    # files, no autorun — produced `degraded: false` with empty
    # violations/provenProperties, and p6/p8 read "nothing violated" instead of
    # "unknown". Nothing collected IS unknown, whatever is on PATH. (#2246)
    collected_anything = bool(all_runs or all_violations or all_proven)
    result.degraded = not collected_anything
    if result.degraded:
        if skip_tools or _no_test_runner(is_soroban):
            result.notes += (
                " Test runners did not execute (skipped/absent). Empty results "
                "are unknown, not a clean pass."
            )
        else:
            result.notes += (
                " A test runner is installed but produced no results (no result "
                "files, no campaign run). Empty results are unknown, not a "
                "clean pass."
            )

    if coverage["status"] == handler_coverage.FAIL:
        # `degraded` is what p6 and p8 read; the phase ledger reads the gate
        # itself. Not `decided: false`: eleven producers write this document back
        # after folding into it, and each would be recorded as undecided.
        # (AUDIT-211)
        coverage["causedDegraded"] = not result.degraded
        result.degraded = True
        result.notes += f" COVERAGE GATE FAILED. {coverage['reason']}."

    # ── Typed-decision triage (#3750, #3754, #3773) ─────────────────
    # Both passes are no-ops without TYPESAFE_API_KEY. They run before the
    # findings feedback so a DYN-NNN entry can carry its join proposal.
    triage_failures(all_violations, all_runs, repo=repo, output_dir=output_dir,
                    reasons=forge_reasons)
    if findings is not None:
        propose_finding_joins(findings, all_violations, output_dir=output_dir)

    # ── Feedback: update findings.json ──────────────────────────────
    if findings is not None and all_violations:
        _log(f"updating findings with {len(all_violations)} violations")
        updated = update_findings_with_violations(findings, all_violations)
        if output_dir:
            findings_path = (
                phase_output_dir(output_dir, "p4_manual_review")
                / "findings.json"
            )
            if findings_path.parent.is_dir():
                # Route through Phase 4's own persist path: `_save` does the
                # atomic temp+fsync+replace AND `_refuse_to_overwrite`, the
                # guard that exists for exactly this corruption class. The
                # previous plain `write_text` bypassed both, took no backup, and
                # exited 0 while destroying the auditor's findings. (#2361)
                from audit_core.phases.p4_manual_review.manual_findings import (
                    _save,
                )
                _save(findings_path, updated)
                _log("wrote updated findings.json")

    # ── Feedback: update untested-invariants.json ───────────────────
    if untested_invariants is not None:
        # An in-progress/inconclusive run is not a verdict, so it must NOT count
        # as "tested" and drop its property from untested-invariants.json. (#1805)
        # `timeout` (budget exhausted) and `error` (Medusa `not_started`, forge
        # `Skipped`) are no more a verdict than an explicit `inconclusive`, but
        # only the latter was excluded — so a property the fuzzer never decided
        # was deleted from untested-invariants.json and the report showed 0
        # untested invariants when several were never checked. (#2240)
        tested = {
            r.property.strip()
            for r in all_runs
            if r.property and r.result not in _UNDECIDED_RESULTS
        }
        if tested or all_proven:
            _log(f"updating untested invariants ({len(tested)} tested)")
            update_untested_invariants(untested_invariants, tested, all_proven)
            if output_dir:
                ui_path = (
                    phase_output_dir(output_dir, "p4_manual_review")
                    / "untested-invariants.json"
                )
                if ui_path.parent.is_dir():
                    write_text(ui_path, json.dumps(untested_invariants, indent=2) + "\n"
                    )
                    _log("wrote updated untested-invariants.json")

    # ── Carry the 5B semi-automated workspace forward (#1262) ───────
    # The findings/untested feedback above intentionally runs on the real
    # scanned runs only; carry-forward placeholders are added to the output
    # artefact afterwards so a configured campaign or triaged invariant is not
    # miscounted as "tested" while still surviving into test-results.json.
    extra_runs, ws_note = carry_forward_workspace(test_workspace, all_runs)
    if extra_runs:
        result.testRuns.extend(extra_runs)
        result.notes += ws_note
        _log(f"carried forward {len(extra_runs)} entries from 5B test-workspace")

    # Save result
    if output_dir:
        save_raw(
            output_dir, "test-results-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log("manual dynamic analysis result collection complete")
    return result
