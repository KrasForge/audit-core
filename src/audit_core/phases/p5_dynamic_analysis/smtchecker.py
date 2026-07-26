"""Phase 5 - solc SMTChecker (CHC/BMC) formal-verification integration.

Fuzzing (see :mod:`invariant_harness`), symbolic execution (see
:mod:`halmos_harness`), the Certora Prover (see :mod:`certora_spec`) and Scribble
(see :mod:`scribble_instrument`) all bolt a *separate* engine or harness onto the
protocol. solc's **SMTChecker** instead ships *inside the compiler*: with the
model checker enabled, ``solc`` discharges a set of built-in safety targets
(``assert`` reachability, arithmetic overflow/underflow, division-by-zero,
out-of-bounds indexing, ...) over every source with either the CHC (Constrained
Horn Clauses -- proves across all transaction sequences) or BMC (Bounded Model
Checking) engine, and needs **no external dependency** beyond a z3-enabled solc.

This module gathers the in-scope Solidity sources, feeds them to ``solc`` via a
Standard-JSON input (so imports resolve) with the model checker turned on, then
folds the result into the p5 artefacts: each SMTChecker warning becomes a
structured finding (violation), and every requested safety target that produced
*no* warning under an SMT-enabled run is recorded as a proven property. The run
degrades gracefully (``available: false``) when ``solc`` is missing, when
``--skip-tools`` is passed, or when the available ``solc`` was built without an
SMT solver (no z3).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from audit_core.dyn_dedupe import dedupe_dynamic_results

# The built-in safety targets we ask the SMTChecker to discharge by default.
_DEFAULT_TARGETS: tuple[str, ...] = (
    "assert",
    "underflow",
    "overflow",
    "divByZero",
    "balance",
    "outOfBounds",
    "popEmptyArray",
)

# solc warning codes emitted by the SMTChecker. Not exhaustive -- a phrase-based
# fallback (:data:`_SMT_PHRASE_RE`) catches codes we do not enumerate.
_CODE_TARGET: dict[str, str] = {
    "6328": "assert",       # CHC: assertion violation
    "1218": "assert",       # CHC: internal / assertion
    "4661": "assert",       # BMC: assertion violation
    "4984": "overflow",     # arithmetic overflow
    "2661": "overflow",     # BMC overflow
    "3944": "underflow",    # arithmetic underflow
    "4144": "divByZero",    # division by zero
    "3046": "divByZero",    # modulo by zero
    "8656": "outOfBounds",  # out-of-bounds index access
    "2529": "outOfBounds",  # out-of-bounds
    "2983": "popEmptyArray",  # .pop() on empty array
    "6084": "balance",      # insufficient funds / balance
}
_SMT_CODES: frozenset[str] = frozenset(_CODE_TARGET)

# Phrase signatures that mark a solc diagnostic as an SMTChecker one, used when
# the numeric error code is not in our table.
_SMT_PHRASE_RE = re.compile(
    r"Assertion (?:violation|checker)|Arithmetic (?:over|under)flow"
    r"|\bOverflow\b|\bUnderflow\b|Division by zero|Modulo by zero"
    r"|[Oo]ut of bounds|CHC:|BMC:|might happen here|happens here"
    r"|empty array|Counterexample|SMTChecker",
    re.IGNORECASE,
)

# Positive "proved safe" signature. With ``modelChecker.showProvedSafe`` on,
# solc emits an *info*-severity diagnostic for each verification condition the
# SMTChecker discharged (e.g. "CHC: Overflow ... check is safe!"). These are the
# only sound basis for a "proven" claim -- an *absent* warning is not (#1817).
_SAFE_PHRASE_RE = re.compile(r"is safe\b|safe!|proved safe|verified safe", re.IGNORECASE)

# solc reports "no SMT solver" a few different ways; any of these means the
# available compiler cannot actually run the SMTChecker.
_NO_SMT_RE = re.compile(
    r"no SMT solver (?:was )?(?:found|available)"
    r"|compiled without (?:any )?SMT solver"
    r"|without SMT support"
    r"|SMTChecker[^\n]*(?:disabled|not enabled|could not|cannot be)"
    r"|cannot be analyzed by (?:the )?SMT",
    re.IGNORECASE,
)

# "--> file.sol:LINE:COL" location line in a formatted diagnostic.
_LOC_RE = re.compile(r"-->\s*(?P<file>[^\s:]+):(?P<line>\d+):(?P<col>\d+)")
# A "Counterexample:" block inside an SMTChecker message.
_CEX_RE = re.compile(r"Counterexample:\s*(?P<body>.+)", re.IGNORECASE | re.DOTALL)


# -- classification helpers --------------------------------------------------


def _target_of(code: str, message: str) -> str:
    """Best-effort SMTChecker safety-target name for a diagnostic."""
    m = message.lower()
    if "underflow" in m:
        return "underflow"
    if "overflow" in m:
        return "overflow"
    if "division by zero" in m or "modulo by zero" in m or "divbyzero" in m:
        return "divByZero"
    if "out of bounds" in m or "out-of-bounds" in m:
        return "outOfBounds"
    if "empty array" in m or "pop()" in m:
        return "popEmptyArray"
    if "assert" in m:
        return "assert"
    if "balance" in m or "insufficient funds" in m:
        return "balance"
    return _CODE_TARGET.get(code, "assert")


def _safe_target_of(message: str) -> str:
    """Specific safety target named by a proved-safe message, or ``""`` if none.

    Unlike :func:`_target_of` this never falls back to a default target: a
    diagnostic that names no concrete safety class -- e.g. solc's proved-safe
    *summary* line ("N verification condition(s) proved safe!") -- returns ``""``
    and is skipped, so a summary is never miscounted as a proof of ``assert``.
    """
    m = str(message).lower()
    if "underflow" in m:
        return "underflow"
    if "overflow" in m:
        return "overflow"
    if "division by zero" in m or "modulo by zero" in m or "divbyzero" in m:
        return "divByZero"
    if "out of bounds" in m or "out-of-bounds" in m:
        return "outOfBounds"
    if "empty array" in m or "pop()" in m:
        return "popEmptyArray"
    if "insufficient funds" in m or "balance" in m:
        return "balance"
    if "assert" in m:
        return "assert"
    return ""


def _engine_of(message: str) -> str:
    """Detect which engine (chc/bmc) reported a diagnostic, if stated."""
    if re.search(r"\bCHC\b", message):
        return "chc"
    if re.search(r"\bBMC\b", message):
        return "bmc"
    return ""


def _location(entry: dict) -> tuple[str, int]:
    """Pull ``(file, line)`` from a solc error entry (best-effort)."""
    formatted = str(entry.get("formattedMessage") or "")
    m = _LOC_RE.search(formatted)
    if m:
        return m.group("file"), int(m.group("line"))
    loc = entry.get("sourceLocation")
    if isinstance(loc, dict) and loc.get("file"):
        return str(loc["file"]), 0
    return "", 0


def _counterexample(message: str) -> str:
    """Extract a ``Counterexample:`` model from an SMTChecker message."""
    m = _CEX_RE.search(message)
    if not m:
        return ""
    body = " ".join(m.group("body").split())
    return body[:400]


def _is_proved_safe_entry(entry: dict) -> bool:
    """Whether a solc entry is a positive "proved safe" SMTChecker diagnostic.

    solc emits proved-safe results at *info* severity (never as a warning/error),
    so a violation is never mistaken for a proof, and vice-versa.
    """
    sev = str(entry.get("severity") or "").lower()
    if sev in ("error", "warning"):
        return False
    text = f"{entry.get('message', '')}\n{entry.get('formattedMessage', '')}"
    return bool(_SAFE_PHRASE_RE.search(text)) and bool(_SMT_PHRASE_RE.search(text))


def _is_smt_entry(entry: dict) -> bool:
    """Whether a solc error/warning entry is an SMTChecker *violation* diagnostic."""
    if str(entry.get("severity") or "").lower() == "error":
        return False
    # A proved-safe (info) diagnostic is a positive result, not a violation.
    if _is_proved_safe_entry(entry):
        return False
    code = str(entry.get("errorCode") or "")
    if code in _SMT_CODES:
        return True
    text = f"{entry.get('message', '')}\n{entry.get('formattedMessage', '')}"
    return bool(_SMT_PHRASE_RE.search(text))


def _finding_from_entry(entry: dict) -> dict:
    message = str(entry.get("message") or "").strip()
    code = str(entry.get("errorCode") or "")
    file, line = _location(entry)
    finding: dict = {
        "target": _target_of(code, message),
        "file": file,
        "line": line,
        "message": message,
        "engine": _engine_of(message),
        "code": code,
    }
    cex = _counterexample(str(entry.get("formattedMessage") or message))
    if cex:
        finding["counterexample"] = cex
    return finding


# -- parsing -----------------------------------------------------------------

# Fallback text scanner for CLI output. solc's formatter prints the diagnostic
# id in parentheses BEFORE the colon — `Warning (6328): CHC: Assertion violation
# happens here.` — so a pattern requiring the severity to be followed
# immediately by `:` matched nothing at all and the whole plain-text path
# returned no findings even for a real CHC violation with a counterexample.
# Both shapes are accepted. (#2322)
_TEXT_WARNING_RE = re.compile(
    r"^(?P<sev>Warning|Error)\s*(?:\((?P<idcode>\d+)\))?\s*:\s*"
    r"(?P<msg>.*?)(?:\s*\((?P<code>\d+)\))?\s*$",
    re.MULTILINE,
)
#: `Error` / `Error (NNNN)` at the start of a line. (#2322)
_TEXT_ERROR_RE = re.compile(r"^Error\s*(?:\(\d+\))?\s*:", re.MULTILINE)


def _parse_text(text: str) -> list[dict]:
    """Scan plain (non-JSON) solc output for SMTChecker warnings."""
    findings: list[dict] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = _TEXT_WARNING_RE.match(line)
        if not m or m.group("sev") == "Error":
            continue
        msg = m.group("msg") or ""
        # The id may be attached either before the colon (`Warning (6328):`) or
        # trailing the message (`… (6328)`). (#2322)
        code = m.group("idcode") or m.group("code") or ""
        block = "\n".join(lines[i:i + 6])
        if not (code in _SMT_CODES or _SMT_PHRASE_RE.search(msg + "\n" + block)):
            continue
        entry = {
            "severity": "warning",
            "errorCode": code,
            "message": msg,
            "formattedMessage": block,
        }
        findings.append(_finding_from_entry(entry))
    return findings


def _as_solc_json(text_or_json: str | dict) -> dict | None:
    """Coerce solc output to a Standard-JSON dict, or ``None`` if it is not JSON.

    Tolerant of any input type (never raises): a non-dict / non-str, malformed
    JSON, or JSON that does not decode to an object all yield ``None``.
    """
    if isinstance(text_or_json, dict):
        return text_or_json
    if isinstance(text_or_json, str):
        try:
            loaded = json.loads(text_or_json)
        except (json.JSONDecodeError, ValueError):
            return None
        return loaded if isinstance(loaded, dict) else None
    return None


def parse_smtchecker_output(text_or_json: str | dict) -> dict:
    """Extract SMTChecker findings from solc Standard-JSON or CLI output.

    Accepts either the parsed Standard-JSON dict, its JSON text, or plain CLI
    text. Returns ``{"findings": [...]}`` where each finding is
    ``{target, file, line, message, engine, code[, counterexample]}``. A warning
    is treated as an SMTChecker diagnostic when its solc error code is a known
    SMTChecker code or its text carries an SMTChecker phrase signature.
    Positive *proved-safe* (info) diagnostics are not findings -- see
    :func:`parse_proven_safe`.
    """
    data = _as_solc_json(text_or_json)
    findings: list[dict] = []
    if data is not None and isinstance(data.get("errors"), list):
        for entry in data["errors"]:
            if isinstance(entry, dict) and _is_smt_entry(entry):
                findings.append(_finding_from_entry(entry))
    else:
        text = text_or_json if isinstance(text_or_json, str) else ""
        findings = _parse_text(text)
    return {"findings": findings}


# "Info: <msg>" diagnostic line in formatted CLI output (proved-safe results).
_TEXT_INFO_RE = re.compile(r"^\s*Info:\s*(?P<msg>.*?)\s*$", re.MULTILINE)


def parse_proven_safe(text_or_json: str | dict) -> list[str]:
    """Safety targets solc *positively* reported as proved safe (``showProvedSafe``).

    Symmetric with :func:`parse_smtchecker_output`: instead of violations this
    extracts the targets the SMTChecker actually *discharged* -- the info-severity
    "... check is safe!" diagnostics solc emits with ``showProvedSafe`` enabled.
    These are the only sound basis for a "proven" claim; the mere *absence* of a
    warning is not, because a class the contract never exercises (no ``.pop()``,
    no division, ...) trivially produces no warning yet was never solved (#1817).

    Accepts Standard-JSON (dict or text) or plain CLI text. Returns an
    order-stable, de-duplicated list of target names; tolerant of any input type.
    """
    proven: list[str] = []
    seen: set[str] = set()

    def _add(target: str) -> None:
        if target and target not in seen:
            seen.add(target)
            proven.append(target)

    data = _as_solc_json(text_or_json)
    if data is not None and isinstance(data.get("errors"), list):
        for entry in data["errors"]:
            if isinstance(entry, dict) and _is_proved_safe_entry(entry):
                text = f"{entry.get('message', '')}\n{entry.get('formattedMessage', '')}"
                _add(_safe_target_of(text))
    else:
        text = text_or_json if isinstance(text_or_json, str) else ""
        for m in _TEXT_INFO_RE.finditer(text):
            msg = m.group("msg") or ""
            if _SAFE_PHRASE_RE.search(msg) and _SMT_PHRASE_RE.search(msg):
                _add(_safe_target_of(msg))
    return proven


def _has_solc_error(text_or_json: str | dict) -> bool:
    """Whether solc emitted a compile *error* (as opposed to SMTChecker warnings).

    SMTChecker only reasons about code that actually compiled. If solc errored —
    e.g. an unresolved ``import "@openzeppelin/…"`` because ``build_standard_json``
    ships no remappings — the checker never ran, so an empty findings list is not
    evidence of proof and must not be read as "everything proven". (#1118)
    """
    data = _as_solc_json(text_or_json)
    if data is not None and isinstance(data.get("errors"), list):
        return any(
            isinstance(e, dict) and str(e.get("severity") or "").lower() == "error"
            for e in data["errors"]
        )
    text = text_or_json if isinstance(text_or_json, str) else ""
    # `Error (6275): Source "…" not found.` — the id sits between the severity
    # and the colon, so an `^Error:` pattern never fired and the #1118 guard
    # ("SMTChecker never ran → don't report proven") was bypassed. (#2322)
    return bool(_TEXT_ERROR_RE.search(text))


def proven_targets(
    requested: list[str],
    findings: list[dict],
    proved_safe: list[str] | None = None,
) -> list[str]:
    """Requested safety targets the SMTChecker *positively* proved safe.

    #1817: the mere absence of a warning is **not** proof. A target the contract
    never exercises (no ``.pop()``, no division, ...) produces no SMTChecker
    warning yet was never discharged by the solver, so counting it as proven
    inflates ``provenProperties`` with vacuous, false-signal entries. A target is
    therefore reported proven only when solc *positively* proved it safe (i.e. it
    appears in *proved_safe*, extracted from ``showProvedSafe`` output), it was
    requested, and it did not also produce a violation.

    When no positive proved-safe signal is available (*proved_safe* is ``None``),
    nothing is reported proven. Tolerant of malformed inputs (never raises).
    """
    if proved_safe is None:
        return []
    req = list(requested) if isinstance(requested, (list, tuple)) else []
    safe = {
        str(t)
        for t in (proved_safe if isinstance(proved_safe, (list, tuple, set, frozenset)) else [])
    }
    violated = {
        str(f.get("target") or "")
        for f in (findings if isinstance(findings, (list, tuple)) else [])
        if isinstance(f, dict)
    }
    out: list[str] = []
    for t in req:
        if t in safe and t not in violated and t not in out:
            out.append(t)
    return out


# -- solc invocation ---------------------------------------------------------


def build_standard_json(
    sources: list[tuple[str, str]],
    engine: str,
    targets: list[str],
    timeout_ms: int,
) -> dict:
    """Assemble a solc Standard-JSON input with the model checker enabled.

    Keeping every in-scope source in ``sources`` lets solc resolve imports
    between them; ``settings.modelChecker`` turns on the SMTChecker for the
    requested *engine*, safety *targets* and per-query *timeout* (ms; 0 = none).
    ``showProvedSafe`` makes solc emit a positive diagnostic for every target it
    discharges, so a target is only ever reported proven on that positive signal
    rather than on the mere absence of a warning (#1817).
    """
    model_checker: dict = {
        "engine": engine,
        "targets": list(targets),
        "showUnproved": True,
        "showProvedSafe": True,
    }
    if timeout_ms > 0:
        model_checker["timeout"] = timeout_ms
    return {
        "language": "Solidity",
        "sources": {rel: {"content": text} for rel, text in sources},
        "settings": {
            "modelChecker": model_checker,
            "outputSelection": {},
        },
    }


def _run_solc(
    solc: str, stdin: str, cwd: Path, timeout: int,
) -> subprocess.CompletedProcess:
    """Invoke ``solc --standard-json`` feeding *stdin*; never raises on exit."""
    return subprocess.run(
        [solc, "--standard-json"],
        cwd=cwd,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _to_violations(findings: list[dict]) -> list[dict]:
    return [
        {
            "property": f.get("target", ""),
            "method": "formal",
            "tool": "smtchecker",
            "counterexample": f.get("counterexample", ""),
            "severity": "high",
            "findingId": "",
            "file": f.get("file", ""),
            "line": f.get("line", 0),
            "message": f.get("message", ""),
            "engine": f.get("engine", ""),
        }
        for f in findings
    ]


def _to_proven(proven: list[str], engine: str) -> list[dict]:
    return [
        {"property": t, "tool": "smtchecker", "scope": "formal", "engine": engine}
        for t in proven
    ]


def _to_test_runs(findings: list[dict], proven: list[str], engine: str) -> list[dict]:
    runs: list[dict] = []
    for t in proven:
        runs.append({
            "method": "formal", "tool": "smtchecker", "target": engine.upper(),
            "property": t, "result": "pass", "counterexample": "",
            # Since #1817 a target is proven only when solc POSITIVELY reported
            # it safe via `showProvedSafe` — `proven_targets` returns [] when
            # `proved_safe is None`. The old note stated the absent-warning
            # rationale #1817 removed, misleading anyone auditing the evidence
            # trail. (#2343)
            "duration": "", "coverage": "",
            "notes": "solc reported this check safe (modelChecker.showProvedSafe)",
        })
    for f in findings:
        loc = f.get("file", "")
        if f.get("line"):
            loc = f"{loc}:{f['line']}"
        runs.append({
            "method": "formal", "tool": "smtchecker",
            "target": f.get("engine", "").upper() or engine.upper(),
            "property": f"{f.get('target', '')} @ {loc}".strip(),
            "result": "fail",
            "counterexample": f.get("counterexample", ""),
            "duration": "", "coverage": "", "notes": f.get("message", ""),
        })
    return runs


def run_smtchecker(
    repo: Path,
    *,
    output_dir: Path | None = None,
    engine: str = "chc",
    timeout: int = 0,
    skip_tools: bool = False,
) -> dict:
    """Run solc's SMTChecker over the in-scope sources and fold the result.

    Gathers the in-scope Solidity sources, builds a Standard-JSON input with the
    model checker enabled for *engine* (``chc`` or ``bmc``) over a default set of
    safety targets, and invokes ``solc``. SMTChecker warnings become findings /
    violations; every requested target with no warning becomes a proven property.
    Degrades gracefully (``available: false``) when *skip_tools* is set, ``solc``
    is absent, or the available ``solc`` was built without an SMT solver.

    *output_dir* is accepted for interface parity with the other p5 tools; the
    Standard-JSON payload is not persisted.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    repo = Path(repo)
    engine = engine.lower() if engine else "chc"
    if engine not in ("chc", "bmc"):
        engine = "chc"
    targets = list(_DEFAULT_TARGETS)
    result: dict = {
        "tool": "smtchecker", "available": False, "ran": False, "ok": False,
        "skippedReason": "", "engine": engine, "targets": targets,
        "findings": [], "violations": [], "provenProperties": [], "testRuns": [],
    }

    sources = gather_sources(repo)
    if not sources:
        result["skippedReason"] = "no in-scope Solidity sources found"
        return result
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    solc = shutil.which("solc")
    if solc is None:
        result["skippedReason"] = "solc not found on PATH"
        return result

    stdin = json.dumps(build_standard_json(sources, engine, targets, timeout))
    wall = 900 if timeout <= 0 else max(900, timeout // 1000 + 120)
    try:
        proc = _run_solc(solc, stdin, repo, wall)
    except subprocess.TimeoutExpired:
        result["skippedReason"] = "solc SMTChecker timed out"
        return result

    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if _NO_SMT_RE.search(out):
        result["skippedReason"] = "solc built without an SMT solver (no z3)"
        return result

    result["available"] = True
    stdout_or_out = proc.stdout or out
    # A compile error means SMTChecker never analysed the contract, so an empty
    # findings list is not proof — bail instead of reporting every target proven.
    if _has_solc_error(stdout_or_out):
        result["skippedReason"] = (
            "solc reported a compile error (SMTChecker did not run — likely "
            "missing remappings/dependencies); no properties proven"
        )
        return result
    result["ran"] = True
    parsed = parse_smtchecker_output(stdout_or_out)
    findings = parsed["findings"]
    # Only targets solc *positively* proved safe count as proven -- an empty
    # findings list is not, on its own, evidence that anything was discharged.
    proved_safe = parse_proven_safe(stdout_or_out)
    proven = proven_targets(targets, findings, proved_safe)
    result["findings"] = findings
    result["violations"] = _to_violations(findings)
    result["provenProperties"] = _to_proven(proven, engine)
    result["testRuns"] = _to_test_runs(findings, proven, engine)
    # `ok = not findings` had no "at least one recognised verdict" requirement,
    # unlike run_halmos (#1819) and run_certora (#1139): solc could run with the
    # model checker enabled and emit neither a warning nor a `showProvedSafe`
    # info line (older solc, unsupported option, every target skipped) and
    # smtcheck would report `ok: true` having discharged nothing. (#2321)
    recognised = bool(findings or proven)
    result["ok"] = not findings and recognised
    if not recognised and not result.get("skippedReason"):
        result["skippedReason"] = (
            "solc ran but emitted no SMTChecker verdicts (no warning and no "
            "proved-safe diagnostic); nothing was discharged, so this is not a "
            "clean result — enable modelChecker.showProvedSafe and confirm the "
            "compiler ships an SMT solver"
        )
    return result


# -- folding -----------------------------------------------------------------


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Append an SMTChecker run's testRuns, violations and provenProperties."""
    from audit_core.models import DynamicAnalysisResults

    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    runs = list(data.get("testRuns") or [])
    runs.extend(result.get("testRuns") or [])
    data["testRuns"] = runs
    viols = list(data.get("violations") or [])
    viols.extend(result.get("violations") or [])
    data["violations"] = viols
    proven = list(data.get("provenProperties") or [])
    proven.extend(result.get("provenProperties") or [])
    data["provenProperties"] = proven
    # Idempotent: folding the same run twice (halmos_check then
    # formal_verify, or a re-run while tuning) must not duplicate a
    # violation or a proven property. (#2254, #2295)
    return dedupe_dynamic_results(data)
