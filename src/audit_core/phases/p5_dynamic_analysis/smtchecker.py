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


def _is_smt_entry(entry: dict) -> bool:
    """Whether a solc error/warning entry is an SMTChecker diagnostic."""
    if str(entry.get("severity") or "").lower() == "error":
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

# Fallback text scanner: "Warning: <msg> (CODE)" style blocks in CLI output.
_TEXT_WARNING_RE = re.compile(
    r"^(?P<sev>Warning|Error):\s*(?P<msg>.*?)(?:\s*\((?P<code>\d+)\))?\s*$",
    re.MULTILINE,
)


def _parse_text(text: str) -> list[dict]:
    """Scan plain (non-JSON) solc output for SMTChecker warnings."""
    findings: list[dict] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = _TEXT_WARNING_RE.match(line)
        if not m or m.group("sev") == "Error":
            continue
        msg = m.group("msg") or ""
        code = m.group("code") or ""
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


def parse_smtchecker_output(text_or_json: str | dict) -> dict:
    """Extract SMTChecker findings from solc Standard-JSON or CLI output.

    Accepts either the parsed Standard-JSON dict, its JSON text, or plain CLI
    text. Returns ``{"findings": [...]}`` where each finding is
    ``{target, file, line, message, engine, code[, counterexample]}``. A warning
    is treated as an SMTChecker diagnostic when its solc error code is a known
    SMTChecker code or its text carries an SMTChecker phrase signature.
    """
    data: dict | None = None
    if isinstance(text_or_json, dict):
        data = text_or_json
    else:
        try:
            loaded = json.loads(text_or_json)
            if isinstance(loaded, dict):
                data = loaded
        except (json.JSONDecodeError, ValueError):
            data = None

    findings: list[dict] = []
    if data is not None and isinstance(data.get("errors"), list):
        for entry in data["errors"]:
            if isinstance(entry, dict) and _is_smt_entry(entry):
                findings.append(_finding_from_entry(entry))
    else:
        text = text_or_json if isinstance(text_or_json, str) else ""
        findings = _parse_text(text)
    return {"findings": findings}


def _has_solc_error(text_or_json: str | dict) -> bool:
    """Whether solc emitted a compile *error* (as opposed to SMTChecker warnings).

    SMTChecker only reasons about code that actually compiled. If solc errored —
    e.g. an unresolved ``import "@openzeppelin/…"`` because ``build_standard_json``
    ships no remappings — the checker never ran, so an empty findings list is not
    evidence of proof and must not be read as "everything proven". (#1118)
    """
    data: dict | None = None
    if isinstance(text_or_json, dict):
        data = text_or_json
    elif isinstance(text_or_json, str):
        try:
            loaded = json.loads(text_or_json)
            if isinstance(loaded, dict):
                data = loaded
        except (json.JSONDecodeError, ValueError):
            data = None
    if data is not None and isinstance(data.get("errors"), list):
        return any(
            isinstance(e, dict) and str(e.get("severity") or "").lower() == "error"
            for e in data["errors"]
        )
    text = text_or_json if isinstance(text_or_json, str) else ""
    return bool(re.search(r"^Error:", text, re.MULTILINE))


def proven_targets(requested: list[str], findings: list[dict]) -> list[str]:
    """Requested safety targets that produced no SMTChecker warning.

    Under an SMT-enabled run, a target with zero warnings has been discharged by
    the solver, so it counts as a proven property.
    """
    hit = {str(f.get("target") or "") for f in findings}
    return [t for t in requested if t not in hit]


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
    """
    model_checker: dict = {
        "engine": engine,
        "targets": list(targets),
        "showUnproved": True,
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
            "duration": "", "coverage": "", "notes": "no SMTChecker warning",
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
    proven = proven_targets(targets, findings)
    result["findings"] = findings
    result["violations"] = _to_violations(findings)
    result["provenProperties"] = _to_proven(proven, engine)
    result["testRuns"] = _to_test_runs(findings, proven, engine)
    result["ok"] = not findings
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
    return data
