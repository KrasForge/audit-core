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
``--skip-tools`` is passed, when the available ``solc`` was built without an SMT
solver (no z3), and when it has one built in but cannot load ``libz3`` at run
time -- see :func:`no_solver_reason`.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

from audit_core.dyn_dedupe import dedupe_dynamic_results

if TYPE_CHECKING:
    from audit_core.models import StaticAnalysisRun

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

#: Result key marking a no-op the ENVIRONMENT forced, as opposed to a run that
#: happened and could not decide. Set at the point the absence is detected —
#: never inferred from the ``skippedReason`` prose afterwards, because those
#: strings are written for a human and change. (#3692)
#:
#: The two are different claims about coverage and the framework already
#: separates them everywhere else: ``_sa_merge.recompute_degraded_tools`` counts
#: only ``status: "error"`` rows in ``coverageUnknownTools`` ("an absent binary
#: is a different thing from a crash, and only the crash makes coverage
#: UNKNOWN"), and ``phase_closure`` accounts ``skipped`` while ``errored`` holds
#: the phase open. Reporting a ``solc`` with no z3 as an error put a permanent
#: property of the toolchain in the bucket reserved for things a re-run fixes.
CAPABILITY_ABSENT = "capabilityAbsent"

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

#: The engine's own "I stood down" diagnostic, one per model-checker engine.
#: ``7649`` is CHC, ``7710`` is BMC. Matched by id as well as by wording because
#: the wording differs *per engine* and that is exactly what slipped through:
#: BMC says "no SMT solver was found", which :data:`_NO_SMT_RE` already caught,
#: while CHC says "no **Horn** solver was found", which it did not — and ``chc``
#: is the default engine, so the miss covered every default run. (#3695)
_ENGINE_NO_SOLVER_CODES: frozenset[str] = frozenset({"7649", "7710"})
_ENGINE_NO_SOLVER_RE = re.compile(
    r"analysis was not possible since no [\w-]+ solver was found",
    re.IGNORECASE,
)

#: solc tried to load a solver and could not: "Solver z3 was selected for
#: SMTChecker but it is not available. libz3.so.4.12 was not found." (id 8158).
#:
#: This is deliberately **not** on its own grounds to declare the run a no-op.
#: solc emits one of these per *unavailable* solver in the selected set, so a
#: host with z3 but no cvc5 gets the notice from a run that then decides
#: everything. Only the engine saying it did not run (above) is proof of that.
#: What this buys is the honest reason text: it names the missing shared
#: library, which is the difference between "install libz3" and a reader
#: re-checking remappings that were already right.
_SOLVER_UNAVAILABLE_CODE = "8158"
_SOLVER_UNAVAILABLE_RE = re.compile(
    r"Solver \S+ was selected for SMTChecker but it is not available[^\n]*",
    re.IGNORECASE,
)


def _solc_diagnostics(text_or_json: str | dict) -> tuple[str, set[str]]:
    """``(diagnostic text, error ids)`` from solc Standard-JSON or CLI output."""
    data = _as_solc_json(text_or_json)
    if data is not None and isinstance(data.get("errors"), list):
        parts: list[str] = []
        codes: set[str] = set()
        for entry in data["errors"]:
            if not isinstance(entry, dict):
                continue
            parts.append(str(entry.get("message") or ""))
            parts.append(str(entry.get("formattedMessage") or ""))
            codes.add(str(entry.get("errorCode") or ""))
        return "\n".join(parts), codes
    return (text_or_json if isinstance(text_or_json, str) else ""), set()


def _is_solver_notice(code: str, text: str) -> bool:
    """Whether a diagnostic is about the *solver* rather than about the code.

    "Solver z3 ... is not available" carries the word ``SMTChecker``, so
    :data:`_SMT_PHRASE_RE` classified it as an SMTChecker verdict and it became
    a finding with no file and no line. ``build_run`` then dropped it for having
    no location, and the run reached disk as ``status: "ok"`` with zero
    findings. The fake finding also satisfied ``recognised`` in
    :func:`run_smtchecker`, which is the guard that would otherwise have caught
    a run that emitted no verdict at all. (#3695)
    """
    if code and (code == _SOLVER_UNAVAILABLE_CODE or code in _ENGINE_NO_SOLVER_CODES):
        return True
    return bool(_SOLVER_UNAVAILABLE_RE.search(text) or _ENGINE_NO_SOLVER_RE.search(text))


def no_solver_reason(text_or_json: str | dict, *, solc_version: str = "") -> str:
    """Why this ``solc`` model-checked nothing for want of a solver, else ``""``.

    Two different absences end the same way — solc exits **0**, prints warnings
    and emits no verdict — so a zero exit code is never evidence the model
    checker ran:

    * the binary has no SMT solver compiled in (:data:`_NO_SMT_RE`);
    * the binary has the model checker but found no solver at *run time*: solc
      loads ``libz3`` dynamically, so a host with the ``z3`` command-line binary
      and no ``libz3.so`` on the loader path has none as far as solc is
      concerned.

    The second case had no marker here at all, and on the CHC default engine it
    reached ``build_run`` as a clean pass. (#3695)
    """
    text, codes = _solc_diagnostics(text_or_json)
    stood_down = (
        bool(codes & _ENGINE_NO_SOLVER_CODES)
        or bool(_ENGINE_NO_SOLVER_RE.search(text))
        or bool(_NO_SMT_RE.search(text))
    )
    if not stood_down:
        return ""
    m = _SOLVER_UNAVAILABLE_RE.search(text)
    if m is None:
        return "solc built without an SMT solver (no z3)"
    where = f"solc {solc_version}".strip()
    return (
        f"{where} has the SMTChecker built in, but no SMT solver was available "
        f"at run time, so the model checker decided nothing and the empty "
        f"result is not a clean result. solc reported: {m.group(0).strip()} "
        f"Install the z3 shared library where the loader can find it, or "
        f"select a solc that bundles one. A z3 command-line binary does not "
        f"help, because solc loads libz3 dynamically."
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
    text = f"{entry.get('message', '')}\n{entry.get('formattedMessage', '')}"
    # A notice about the solver is infrastructure, not a verdict about the
    # contract, and it carries no location. (#3695)
    if _is_solver_notice(code, text):
        return False
    if code in _SMT_CODES:
        return True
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
        if _is_solver_notice(code, msg + "\n" + block):
            continue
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


def first_solc_error(text_or_json: str | dict) -> str:
    """solc's own first error message, trimmed to one line, or ``""``.

    Read by the ``skippedReason`` so the artefact records *which* failure
    stopped the checker (unresolved import, version pin, internal compiler
    error) rather than one hard-coded guess. (#3313)
    """
    data = _as_solc_json(text_or_json)
    if data is not None and isinstance(data.get("errors"), list):
        for entry in data["errors"]:
            if not isinstance(entry, dict):
                continue
            if str(entry.get("severity") or "").lower() != "error":
                continue
            msg = str(entry.get("message") or "").strip()
            if msg:
                return " ".join(msg.split())[:240]
    text = text_or_json if isinstance(text_or_json, str) else ""
    m = _TEXT_ERROR_RE.search(text)
    if m:
        line = text[m.start():].splitlines()[0]
        return " ".join(line.split())[:240]
    return ""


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


#: The ``modelChecker`` options audit-core wants, newest-solc first. Each is
#: dropped independently when the target compiler rejects it, because solc
#: answers an unknown key with a ``JSONError`` that aborts the entire input
#: rather than by ignoring the key.
_FULL_OPTIONS: dict = {"showUnproved": True, "showProvedSafe": True}

#: The option whose absence means nothing can ever be reported *proven*: without
#: it solc prints no positive proved-safe diagnostic, and #1817 forbids
#: inferring a proof from the absence of a warning.
_PROVED_SAFE = "showProvedSafe"

#: A contract that compiles under every solc this could pick, used only to ask
#: the binary which model-checker options it accepts.
_PROBE_SOURCE = (
    "// SPDX-License-Identifier: MIT\n"
    "pragma solidity >=0.4.0;\n"
    "contract AuditCoreProbe { uint256 private x; }\n"
)


def build_standard_json(
    sources: list[tuple[str, str]],
    engine: str,
    targets: list[str],
    timeout_ms: int,
    *,
    remappings: list[str] | None = None,
    options: dict | None = None,
) -> dict:
    """Assemble a solc Standard-JSON input with the model checker enabled.

    Keeping every in-scope source in ``sources`` lets solc resolve imports
    between them; ``settings.modelChecker`` turns on the SMTChecker for the
    requested *engine*, safety *targets* and per-query *timeout* (ms; 0 = none).
    ``showProvedSafe`` makes solc emit a positive diagnostic for every target it
    discharges, so a target is only ever reported proven on that positive signal
    rather than on the mere absence of a warning (#1817).

    *remappings* carries the target's import remappings (absolute targets, from
    :func:`_dependency_remappings`). Without them a source importing
    ``@openzeppelin/...`` fails to resolve, solc reports a compile error and the
    run discharges nothing, which is every OpenZeppelin-based target, i.e. most
    of them. ``sources`` deliberately holds only the in-scope files: solc's
    Standard-JSON reader resolves the remapped imports off disk itself, so the
    dependency tree does not have to be inlined. (#3313)

    *options* is the ``modelChecker`` option set the target compiler actually
    accepts, from :func:`probe_model_checker`. An unknown key is a ``JSONError``,
    not a warning, so sending a newer solc's option set to an older binary does
    not lose one diagnostic, it loses the entire run: ``showUnproved`` alone
    kills every run on 0.8.4, and ``showProvedSafe`` kills every run on 0.8.7.
    The set is probed rather than derived from a version table because the
    version table is a guess, and the first one written here was wrong about
    0.8.4. (#3313)
    """
    model_checker: dict = {
        "engine": engine,
        "targets": list(targets),
    }
    model_checker.update(options if options is not None else _FULL_OPTIONS)
    if timeout_ms > 0:
        model_checker["timeout"] = timeout_ms
    settings: dict = {
        "modelChecker": model_checker,
        "outputSelection": {},
    }
    if remappings:
        settings["remappings"] = list(remappings)
    return {
        "language": "Solidity",
        "sources": {rel: {"content": text} for rel, text in sources},
        "settings": settings,
    }


def _version_of(solc: Path | str) -> tuple[int, int, int]:
    """The ``(major, minor, patch)`` of the *solc* binary, ``(0, 0, 0)`` on doubt."""
    try:
        proc = subprocess.run(
            [str(solc), "--version"], capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return (0, 0, 0)
    m = re.search(r"Version:\s*(\d+)\.(\d+)\.(\d+)", proc.stdout or "")
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_CLAUSE_RE = re.compile(r"(\^|~|>=|<=|>|<|=)?\s*(\d+)\.(\d+)(?:\.(\d+))?")


def pragma_allows(spec: str, version: tuple[int, int, int]) -> bool:
    """Whether *version* satisfies a Solidity ``pragma solidity`` *spec*.

    Handles the forms real contracts use: an exact pin (``0.8.7``), a caret
    (``^0.8.0`` = ``>=0.8.0 <0.9.0``), a tilde, and space-separated bounds
    (``>=0.7.0 <0.9.0``), with ``||`` between alternatives. An empty or
    unparseable spec allows everything, which keeps the caller's behaviour the
    same as before rather than skipping on a pragma this does not model.

    Exists because the *literal* in the pragma is often a version nobody has
    installed: on a ``^0.8.0`` target the old exact-match lookup found nothing,
    fell back to whatever ``PATH`` held, and skipped, while a perfectly legal
    0.8.30 sat in solc-select. (#3313)
    """
    spec = (spec or "").strip()
    if not spec:
        return True
    for alternative in spec.split("||"):
        clauses = _CLAUSE_RE.findall(alternative)
        if not clauses:
            continue
        if all(_clause_allows(c, version) for c in clauses):
            return True
    return False


def _clause_allows(
    clause: tuple[str, str, str, str], version: tuple[int, int, int],
) -> bool:
    op, major, minor, patch = clause
    base = (int(major), int(minor), int(patch or 0))
    if op in (">=", ""):
        # A bare literal inside a multi-clause spec is a lower bound; on its own
        # it is an exact pin. `>=` covers both without a special case, because a
        # lone exact pin is handled by the caret/upper-bound branch below only
        # when an operator said so.
        return version >= base if op == ">=" else version == base
    if op == "=":
        return version == base
    if op == ">":
        return version > base
    if op == "<":
        return version < base
    if op == "<=":
        return version <= base
    if op == "^":
        # ^0.8.7 is >=0.8.7 <0.9.0 (0.x treats the minor as the major).
        upper = (base[0], base[1] + 1, 0) if base[0] == 0 else (base[0] + 1, 0, 0)
        return base <= version < upper
    if op == "~":
        return base <= version < (base[0], base[1] + 1, 0)
    return True


def _pragma_specs(repo: Path, sources: list[tuple[str, str]]) -> list[str]:
    """Every distinct ``pragma solidity`` expression across the in-scope sources.

    All of them, not the first one: a real codebase mixes ``>=0.7.5``,
    ``^0.8.0``, ``^0.8.7`` and one file pinned to exactly ``0.8.7``, and solc
    compiles the set as a unit, so the only usable compiler is one every pragma
    admits. Reading the first file alone picked 0.8.30 for such a target and
    every source with a narrower pin then failed with "requires different
    compiler version". (#3313)
    """
    specs: list[str] = []
    seen: set[str] = set()
    for rel, text in sources:
        if not text:
            try:
                text = (repo / rel).read_text(errors="replace")
            except OSError:
                continue
        m = _PRAGMA_RE.search(text)
        if not m:
            continue
        spec = m.group(1).strip()
        if spec and spec not in seen:
            seen.add(spec)
            specs.append(spec)
    return specs


def _allowed_by_all(specs: list[str], version: tuple[int, int, int]) -> bool:
    return all(pragma_allows(spec, version) for spec in specs)


def gather_remappings(repo: Path) -> list[str]:
    """Import remappings for *repo*, including any nested project roots.

    ``_dependency_remappings`` reads one directory's ``remappings.txt`` /
    ``node_modules`` / ``lib``. A container repo keeps its sources under
    ``code/<project>/contracts`` and its dependencies under
    ``code/<project>/node_modules``, so asking only at the top returns ``[]``
    and every ``@openzeppelin`` import fails to resolve, which reads on disk as
    a compile error rather than as "the remapping search looked in one place".
    :func:`source_roots` already knows where the real projects are (#3341), so
    reuse it and ask each project directory as well. (#3313)

    Each root is asked through :func:`project_remappings`, the shared selector,
    NOT through ``_dependency_remappings`` alone. The narrow reader sees only
    what *this* directory declares — its ``foundry.toml`` key, its
    ``remappings.txt``, its top-level ``node_modules`` / ``lib`` — and a
    dependency's own ``remappings.txt`` is none of those. Arcadia's
    ``accounts-v2`` resolves ``@uniswap/v4-core/`` to
    ``lib/v4-periphery/lib/v4-core/``, a mapping that exists only because
    ``lib/v4-periphery/remappings.txt`` says ``@uniswap/v4-core/=lib/v4-core/``
    and forge composes it against the parent path; no scan of this project's
    own ``lib/`` can produce it. Handed the short list, solc reported ``Source
    "@uniswap/v4-core/src/types/PoolKey.sol" not found ... Searched the
    following locations: ""`` and SMTChecker discharged nothing on 137 of 155
    files. ``project_remappings`` is a strict superset (it unions
    ``forge remappings`` over the same reader), and it is the same selector the
    p3 wrappers were consolidated onto for this exact failure. (#3849)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import source_roots
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        project_remappings,
    )

    out: list[str] = []
    seen: set[str] = set()
    roots = [repo] + [root.parent for root in source_roots(repo)]
    for root in roots:
        if not root.is_dir():
            continue
        for entry in project_remappings(root):
            if entry not in seen:
                seen.add(entry)
                out.append(entry)
    return out


def probe_model_checker(solc: Path | str) -> tuple[dict | None, str]:
    """Which ``modelChecker`` options *solc* accepts: ``(options, reason)``.

    Compiles a three-line contract with the full option set and drops whatever
    the compiler rejects, one ``JSONError`` at a time. ``(None, reason)`` means
    the binary cannot run the model checker at all.

    Probed rather than looked up in a version table because the table is a guess
    and the first one written here was wrong: it read "targets and showUnproved
    land in 0.8.4", so every run on a 0.8.4-pinned target died with
    ``Unknown key "showUnproved"`` reported as a compile error. A probe costs one
    fast solc invocation and is right for versions nobody tested. (#3313)
    """
    options = dict(_FULL_OPTIONS)
    for _attempt in range(len(_FULL_OPTIONS) + 2):
        payload = {
            "language": "Solidity",
            "sources": {"AuditCoreProbe.sol": {"content": _PROBE_SOURCE}},
            "settings": {
                "modelChecker": {"engine": "chc", "targets": ["assert"], **options},
                "outputSelection": {},
            },
        }
        try:
            proc = subprocess.run(
                [str(solc), "--standard-json"], input=json.dumps(payload),
                capture_output=True, text=True, timeout=120,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return None, f"solc could not be invoked ({exc.__class__.__name__})"
        try:
            body = json.loads(proc.stdout or "{}")
        except ValueError:
            return None, "solc returned no parseable Standard-JSON output"
        unknown = _unknown_json_key(body)
        if unknown is None:
            return options, ""
        if unknown not in options:
            # The rejected key is one audit-core cannot drop (`targets`,
            # `engine`): this compiler predates the interface entirely.
            return None, (
                f"solc rejects modelChecker.{unknown}, so its SMTChecker "
                f"predates the interface audit-core drives"
            )
        del options[unknown]
    return None, "solc rejected every model-checker option offered"


def _unknown_json_key(body: dict) -> str | None:
    """The key name from a solc ``JSONError: Unknown key "x"``, else ``None``."""
    for entry in body.get("errors") or []:
        if not isinstance(entry, dict) or entry.get("type") != "JSONError":
            continue
        m = re.search(r'Unknown key "([^"]+)"', str(entry.get("message") or ""))
        if m:
            return m.group(1)
    return None


def _suggested_version(specs: list[str]) -> str:
    """A concrete solc version every *spec* admits and the checker supports."""
    literals: list[tuple[int, int, int]] = []
    for spec in specs:
        for clause in _CLAUSE_RE.findall(spec):
            literals.append((int(clause[1]), int(clause[2]), int(clause[3] or 0)))
    for candidate in sorted(set(literals), reverse=True):
        if _allowed_by_all(specs, candidate):
            return ".".join(str(part) for part in candidate)
    # No single version admits them all. That is not "nothing to suggest": the
    # target simply needs more than one compiler, so name one per spec rather
    # than dropping the fix hint entirely. A dual-pragma target with NEITHER
    # compiler installed otherwise got "no installed solc satisfies the target
    # pragmas (0.8.6, 0.7.6); newest installed is 0.5.17" and no way to act on
    # it. (#3476)
    if len(specs) < 2:
        return ""
    per_spec: list[str] = []
    for spec in specs:
        one = _suggested_version([spec])
        if one and one not in per_spec:
            per_spec.append(one)
    return " ".join(per_spec) if len(per_spec) > 1 else ""


def pragma_of(repo: Path, rel: str, text: str) -> str:
    """The ``pragma solidity`` expression of one source, or ``""``. (#3476)"""
    if not text:
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            return ""
    m = _PRAGMA_RE.search(text)
    return m.group(1).strip() if m else ""


def pragma_groups(
    repo: Path, sources: list[tuple[str, str]],
) -> list[tuple[str, list[tuple[str, str]]]]:
    """*sources* partitioned into sets one compiler can build. (#3476)

    Solidity pragmas are **per file**, and compilation is naturally partitioned
    by them -- every framework does this. Requiring one solc to satisfy every
    pragma in the tree simultaneously made a dual-pragma project unanalysable:
    on the reported target 31 files pin exactly ``0.8.6`` and 4 pin exactly
    ``0.7.6``, the intersection is necessarily empty, and the run errored on all
    40 while Hardhat compiled the same tree by using both compilers.

    Grouped by the pragma *expression*, which is the cheap, exact partition: two
    files sharing a spec string are certainly co-compilable. Files with no
    pragma join the largest group, since they constrain nothing.

    Returned largest-group-first, so a caller that can only afford one pass
    analyses the most code.
    """
    by_spec: dict[str, list[tuple[str, str]]] = {}
    unpinned: list[tuple[str, str]] = []
    for rel, text in sources:
        spec = pragma_of(repo, rel, text)
        if spec:
            by_spec.setdefault(spec, []).append((rel, text))
        else:
            unpinned.append((rel, text))
    groups = sorted(by_spec.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    if unpinned:
        if groups:
            groups[0][1].extend(unpinned)
        else:
            groups = [("", unpinned)]
    return groups


def select_solc_for_specs(
    specs: list[str],
) -> tuple[Path | None, tuple[int, int, int], dict, str]:
    """:func:`select_solc` over an explicit spec list. (#3476)"""
    return _select_solc(specs)


def select_solc(
    repo: Path, sources: list[tuple[str, str]],
) -> tuple[Path | None, tuple[int, int, int], dict, str]:
    """Pick the compiler to model-check with: ``(binary, version, options, reason)``.

    Walks the locally cached compilers **newest first**, keeps the ones the
    target's own pragmas all admit, and returns the first whose model checker
    actually answers a probe (:func:`probe_model_checker`), along with the option
    set that binary accepts.

    Newest-allowed rather than ``shutil.which("solc")``: on a normal audit box
    those differ by a lot. This repo's box carries 0.8.1 on ``PATH`` while
    solc-select holds 0.8.4, 0.8.7 and 0.8.30, and 0.8.1 rejects the
    model-checker options outright, so ``which`` alone turned every SMTChecker
    run on this host into a ``JSONError`` reported as "compile error, likely
    missing remappings". Newest-allowed also buys the ``showProvedSafe`` signal
    wherever the pragma leaves room, which is the only way anything is ever
    reported proven. (#3313)

    Returns ``(None, version, {}, reason)`` when nothing usable is installed,
    with *reason* naming what ruled the candidates out and a concrete
    ``solc-select install`` for a version the pragma admits, so the artefact says
    which compiler was missing rather than reporting the target as clean.
    """
    return _select_solc(_pragma_specs(repo, sources))


def _select_solc(
    specs: list[str],
) -> tuple[Path | None, tuple[int, int, int], dict, str]:
    """The resolution itself, over an explicit spec list."""
    from audit_core.runner import installed_solc_versions, local_solc_binary

    installed = installed_solc_versions()
    allowed = [v for v in installed if _allowed_by_all(specs, v)]

    probe_failure = ""
    for ver in allowed:
        binary = local_solc_binary(".".join(str(part) for part in ver))
        if binary is None:
            continue
        options, why = probe_model_checker(binary)
        if options is not None:
            return binary, ver, options, ""
        probe_failure = probe_failure or f"solc {'.'.join(map(str, ver))}: {why}"

    on_path = shutil.which("solc")
    if on_path and not allowed:
        ver = _version_of(on_path)
        if _allowed_by_all(specs, ver):
            options, why = probe_model_checker(on_path)
            if options is not None:
                return Path(on_path), ver, options, ""
            probe_failure = probe_failure or f"solc {'.'.join(map(str, ver))}: {why}"

    if not installed and not on_path:
        return None, (0, 0, 0), {}, "solc not found on PATH"
    newest = max(installed, default=_version_of(on_path) if on_path else (0, 0, 0))
    if allowed:
        # A compiler the pragma allows exists; it just cannot model-check.
        return None, newest, {}, probe_failure or (
            "no installed solc the target pragma allows can run the model checker"
        )
    # Distinguish the two failures the old message conflated. "no installed
    # solc satisfies the target pragmas ... newest installed is 0.8.30" reads as
    # *install something newer*, and on the reported target BOTH required
    # compilers (0.7.6 and 0.8.6) were already installed -- the pragmas were
    # exact pins on two different minors, so no single compiler can ever satisfy
    # them and the guidance sent the operator chasing a non-problem. (#3476)
    per_spec_ok = [
        spec for spec in specs
        if any(pragma_allows(spec, v) for v in installed)
    ]
    if specs and len(per_spec_ok) == len(specs):
        return None, newest, {}, (
            f"no SINGLE solc can satisfy this target's pragmas "
            f"({', '.join(specs)}) -- a compiler is installed for each of them "
            f"individually, so nothing needs installing; the target needs "
            f"per-pragma-group compilation"
        )
    missing = [spec for spec in specs if spec not in per_spec_ok]
    need = _suggested_version(missing or specs)
    fix = f" (fix: solc-select install {need})" if need else ""
    return None, newest, {}, (
        f"no installed solc satisfies the target pragmas "
        f"({', '.join(missing or specs) or 'none found'}); newest installed is "
        f"{'.'.join(str(part) for part in newest)}{fix}"
    )


def _run_solc(
    solc: str, stdin: str, cwd: Path, timeout: int,
) -> subprocess.CompletedProcess:
    """Invoke ``solc --standard-json`` feeding *stdin*; never raises on exit.

    ``--allow-paths`` is what lets the Standard-JSON reader open the files the
    remappings point at. Without it solc resolves the import correctly and then
    refuses to read it ("File outside of allowed directories"), which is the
    same 36 errors as having no remappings at all. ``--base-path`` is
    deliberately **not** passed: it re-roots resolution and reintroduces the
    not-found errors on both 0.8.7 and 0.8.30. (#3313)
    """
    from audit_core.build_roots import compiler_allowed_paths
    from audit_core.runner import run

    try:
        remappings = json.loads(stdin).get("settings", {}).get("remappings", [])
    except (ValueError, AttributeError):
        remappings = []
    allowed = compiler_allowed_paths(cwd, remappings)
    proc = run(
        [solc, "--standard-json", "--allow-paths", ",".join(map(str, allowed))],
        cwd=cwd, timeout=timeout, input_text=stdin, memory_mb=2048,
    )
    if proc.returncode == 124:
        raise subprocess.TimeoutExpired(proc.args, timeout, proc.stdout, proc.stderr)
    return proc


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


def _run_pragma_groups(
    repo: Path,
    groups: list[tuple[str, list[tuple[str, str]]]],
    result: dict,
    *,
    engine: str,
    targets: list[str],
    timeout: int,
    wall: int | None = None,
) -> dict | None:
    """Model-check each pragma group with its own solc, merged. (#3476)

    Returns the merged result, or ``None`` when not one group could be resolved
    -- in which case the caller reports the original single-compiler reason.

    Per group, because a Solidity pragma is a per-file constraint and the whole
    tree only has to be co-compilable if you insist on one compiler. The
    reported target has 31 files at exactly ``0.8.6`` and 4 at exactly
    ``0.7.6``; both compilers were installed, and the run still reported "no
    installed solc satisfies the target pragmas ... newest installed is 0.8.30",
    which reads as *install something newer* and sends the operator chasing a
    non-problem.
    """
    ran: list[str] = []
    unresolved: list[str] = []
    findings: list[dict] = []
    proven: list[dict] = []
    test_runs: list[dict] = []
    violations: list[dict] = []
    solcs: list[str] = []
    any_ran = False

    for spec, group_sources in groups:
        solc_path, version, options, why = select_solc_for_specs([spec] if spec else [])
        label = spec or "(no pragma)"
        if solc_path is None:
            unresolved.append(f"{label} ({len(group_sources)} file(s)): {why}")
            continue
        one = dict(result)
        one["findings"] = []
        one["violations"] = []
        one["provenProperties"] = []
        one["testRuns"] = []
        one = _run_one_group(
            repo, group_sources, one, solc=str(solc_path), version=version,
            options=options, engine=engine, targets=targets, timeout=timeout,
            wall=wall,
        )
        solcs.append(".".join(str(part) for part in version))
        if one.get("ran"):
            any_ran = True
            ran.append(f"{label} ({len(group_sources)} file(s))")
            findings.extend(one.get("findings") or [])
            violations.extend(one.get("violations") or [])
            proven.extend(one.get("provenProperties") or [])
            test_runs.extend(one.get("testRuns") or [])
        else:
            unresolved.append(
                f"{label} ({len(group_sources)} file(s)): "
                + (one.get("skippedReason") or "no verdict")
            )

    if not any_ran:
        return None

    result["available"] = True
    result["ran"] = True
    result["solc"] = ", ".join(sorted(set(solcs)))
    result["findings"] = findings
    result["violations"] = violations
    result["provenProperties"] = proven
    result["testRuns"] = test_runs
    result["pragmaGroups"] = [
        {"pragma": spec or "(no pragma)", "files": len(src)} for spec, src in groups
    ]
    result["ok"] = not findings and bool(findings or proven)
    note = (
        f"no single solc satisfies this target's pragmas, so it was compiled in "
        f"{len(groups)} pragma group(s): {'; '.join(ran)} analysed"
    )
    if unresolved:
        # The skipped set is recorded rather than silently absent: partial
        # coverage that does not say what it missed is the failure this whole
        # class of issue is about.
        note += f". NOT analysed: {'; '.join(unresolved[:4])}"
    result["coverageLimitation"] = note
    if not findings and not proven:
        result["skippedReason"] = note
    return result


def _run_one_group(
    repo: Path,
    sources: list[tuple[str, str]],
    result: dict,
    *,
    solc: str,
    version: tuple[int, int, int],
    options: dict,
    engine: str,
    targets: list[str],
    timeout: int,
    wall: int | None = None,
) -> dict:
    """One ``solc --standard-json`` model-check over *sources*. (#3476)

    *wall* overrides the subprocess wall clock. A multi-root pass shares ONE
    budget across every root, so a root that inherits the tail of it gets less
    than the default 900s — see :func:`_run_project_roots`. (#3729)
    """
    result["solc"] = ".".join(str(part) for part in version)
    can_prove = _PROVED_SAFE in options
    if not can_prove:
        result["provenSafeSupported"] = False
    remappings = gather_remappings(repo)
    stdin = json.dumps(build_standard_json(
        sources, engine, targets, timeout,
        remappings=remappings, options=options,
    ))
    seconds = default_wall(timeout) if wall is None else max(60, wall)
    try:
        proc = _run_solc(solc, stdin, repo, seconds)
    except subprocess.TimeoutExpired:
        result["skippedReason"] = (
            f"solc SMTChecker did not finish within {seconds}s, so it "
            f"discharged nothing here"
        )
        return result
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    no_solver = no_solver_reason(out, solc_version=str(result.get("solc") or ""))
    if no_solver:
        result["skippedReason"] = no_solver
        result[CAPABILITY_ABSENT] = True
        return result
    result["available"] = True
    stdout_or_out = proc.stdout or out
    if _has_solc_error(stdout_or_out):
        detail = first_solc_error(stdout_or_out)
        result["skippedReason"] = (
            f"solc {result.get('solc') or ''} reported a compile error, so "
            f"SMTChecker did not run and no property was proven: "
            f"{detail or 'no diagnostic text'}"
        ).replace("solc  ", "solc ")
        return result
    result["ran"] = True
    parsed = parse_smtchecker_output(stdout_or_out)
    findings = parsed["findings"]
    proved_safe = parse_proven_safe(stdout_or_out)
    proven = proven_targets(targets, findings, proved_safe)
    result["findings"] = findings
    result["violations"] = _to_violations(findings)
    result["provenProperties"] = _to_proven(proven, engine)
    result["testRuns"] = _to_test_runs(findings, proven, engine)
    return result


def default_wall(timeout: int) -> int:
    """The subprocess wall clock for one solc model-check, in seconds. Pure.

    *timeout* is the per-query ``modelChecker.timeout`` in ms; 0 means solc is
    unbounded, so the wall clock is the only bound there is.
    """
    return 900 if timeout <= 0 else max(900, timeout // 1000 + 120)


def _project_units(
    repo: Path, sources: list[tuple[str, str]],
) -> list[tuple[Path, list[tuple[str, str]]]]:
    """*sources* split into one compile unit per Solidity project root. (#3729)

    A staged multi-project engagement holds one project root per deployed
    contract — 16 of them on the target that reported this — and they do NOT
    share an import namespace: six of those roots remap ``@openzeppelin/`` into
    their own ``lib/``, and the other ten carry a literal ``@openzeppelin/``
    directory of their own at the root, at a different version. Compiled as one
    unit from the repo root there is no remapping set that satisfies both, and
    none was even looked for: ``gather_remappings(repo)`` asks the repo root and
    ``src``/``contracts``' parent, which on this layout is the repo root twice,
    so solc was handed NO base path and NO remappings and reported ``Source
    "@openzeppelin/..." not found ... Searched the following locations: ""`` for
    99 of 112 files. SMTChecker never ran and the row said 0 properties proven.

    Compiled once per root, with cwd and remappings that root's own, all 16
    resolve with zero errors. Each unit's source keys are re-expressed relative
    to its root, because that is what makes the bare import resolve off cwd.

    The deepest root that contains a file owns it; anything under no root stays
    with *repo*. A single-root repo returns one unit holding every source, i.e.
    exactly the corpus the caller had before.
    """
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        _find_solidity_project_roots,
        _is_under,
    )

    roots = _find_solidity_project_roots(repo) or [repo]
    ordered = sorted(roots, key=lambda r: (-len(r.parts), str(r)))
    buckets: dict[Path, list[tuple[str, str]]] = {r: [] for r in roots}
    unowned: list[tuple[str, str]] = []
    for rel, text in sources:
        target = (repo / rel).resolve()
        for root in ordered:
            if _is_under(target, root.resolve()):
                key = Path(rel) if root == repo else (repo / rel).relative_to(root)
                buckets[root].append((key.as_posix(), text))
                break
        else:
            unowned.append((rel, text))
    units = [(root, files) for root, files in buckets.items() if files]
    if unowned:
        existing = dict(units)
        if repo in existing:
            existing[repo].extend(unowned)
        else:
            units.append((repo, unowned))
    if not units:
        return [(repo, list(sources))]
    return sorted(units, key=lambda item: (len(item[0].parts), str(item[0])))


def _root_label(repo: Path, root: Path) -> str:
    """*root* named the way the repo names it — ``.`` for the repo itself."""
    try:
        return root.resolve().relative_to(repo.resolve()).as_posix() or "."
    except ValueError:
        return str(root)


def _anchor_findings(
    findings: list[dict], repo: Path, root: Path,
) -> list[dict]:
    """Rewrite each finding's ``file`` from *root*-relative to repo-relative.

    Every consumer downstream resolves a finding's file against the REPO root,
    and across 16 project trees several root-relative paths collide with each
    other (``contracts/core/Vault.sol`` exists in more than one). Anchoring is
    what makes the per-root runs mergeable at all. (#3729)
    """
    if root == repo:
        return findings
    try:
        prefix = root.resolve().relative_to(repo.resolve())
    except ValueError:
        return findings
    for f in findings:
        path = str(f.get("file") or "").strip()
        if not path or path.startswith("/"):
            continue
        if (root / path).exists():
            f["file"] = (prefix / path).as_posix()
    return findings


def _run_one_root(
    root: Path,
    sources: list[tuple[str, str]],
    result: dict,
    *,
    engine: str,
    targets: list[str],
    timeout: int,
    wall: int,
) -> dict:
    """Model-check ONE project root, from that root. (#3729)

    The same decision the single-tree path makes — one compiler if one covers
    the root's pragmas, per-pragma-group compilers when none does — taken
    against *root* rather than against the repo, so ``gather_remappings`` and
    solc's cwd are the ones that resolve this tree's imports.
    """
    one = dict(result)
    one["findings"] = []
    one["violations"] = []
    one["provenProperties"] = []
    one["testRuns"] = []
    solc_path, version, options, why = select_solc(root, sources)
    if solc_path is None:
        groups = pragma_groups(root, sources)
        if len(groups) > 1:
            grouped = _run_pragma_groups(
                root, groups, one, engine=engine, targets=targets,
                timeout=timeout, wall=wall,
            )
            if grouped is not None:
                return grouped
        one["skippedReason"] = why
        one[CAPABILITY_ABSENT] = True
        return one
    return _run_one_group(
        root, sources, one, solc=str(solc_path), version=version,
        options=options, engine=engine, targets=targets, timeout=timeout,
        wall=wall,
    )


def _run_project_roots(
    repo: Path,
    units: list[tuple[Path, list[tuple[str, str]]]],
    result: dict,
    *,
    engine: str,
    targets: list[str],
    timeout: int,
) -> dict:
    """Model-check every project root and merge the verdicts. (#3729)

    One wall-clock budget is shared across the roots rather than granted to
    each: CHC is exponential and one solc call already runs for minutes, so a
    per-root wall would turn a 15-minute pass into a six-hour one on a 26-root
    repo. A root the budget never reached is recorded by name as NOT analysed —
    the whole point of the pass is that a target with no warning is either
    proven or unexamined, and only the artefact can say which.

    A target counts as proven only when EVERY root that ran proved it and no
    root refuted it. Anything weaker would let one small tree's discharged
    overflow check stand as a statement about code that was never compiled.
    """
    budget = default_wall(timeout)
    deadline = time.monotonic() + budget

    findings: list[dict] = []
    violations: list[dict] = []
    test_runs: list[dict] = []
    proven_sets: list[set[str]] = []
    refuted: set[str] = set()
    solcs: list[str] = []
    ran: list[str] = []
    unresolved: list[str] = []
    any_ran = False
    no_solver = ""

    for root, unit_sources in units:
        label = _root_label(repo, root)
        remaining = int(deadline - time.monotonic())
        if remaining < 60 and any_ran:
            unresolved.append(
                f"{label} ({len(unit_sources)} file(s)): the pass's {budget}s "
                f"budget was spent on earlier project roots (raise it with "
                f"--timeout)"
            )
            continue
        one = _run_one_root(
            root, unit_sources, result, engine=engine, targets=targets,
            timeout=timeout, wall=max(60, remaining),
        )
        if one.get("solc"):
            solcs.append(str(one["solc"]))
        if not one.get("ran"):
            unresolved.append(
                f"{label} ({len(unit_sources)} file(s)): "
                + (one.get("skippedReason") or "no verdict")
            )
            no_solver = no_solver or (
                one.get("skippedReason", "") if one.get(CAPABILITY_ABSENT) else ""
            )
            continue
        any_ran = True
        ran.append(f"{label} ({len(unit_sources)} file(s))")
        unit_findings = _anchor_findings(one.get("findings") or [], repo, root)
        unit_proven = [
            str(p.get("property") or "") for p in (one.get("provenProperties") or [])
        ]
        findings.extend(unit_findings)
        violations.extend(_to_violations(unit_findings))
        test_runs.extend(_to_test_runs(unit_findings, unit_proven, engine))
        proven_sets.append(set(unit_proven))
        refuted |= {str(f.get("target") or "") for f in unit_findings}

    if not any_ran:
        # Nothing was model-checked anywhere. Report it as the single-tree path
        # would, naming every root's own reason instead of the first one.
        result["skippedReason"] = (
            "SMTChecker did not run on any of the "
            f"{len(units)} Solidity project root(s), so no property was "
            "proven: " + "; ".join(unresolved[:6])
        )
        if no_solver:
            result[CAPABILITY_ABSENT] = True
        result["coverageLimitation"] = result["skippedReason"]
        return result

    proven = sorted(set.intersection(*proven_sets) - refuted) if proven_sets else []
    result["available"] = True
    result["ran"] = True
    result["solc"] = ", ".join(sorted(set(solcs)))
    result["findings"] = findings
    result["violations"] = violations
    result["provenProperties"] = _to_proven(proven, engine)
    result["testRuns"] = test_runs
    result["projectRoots"] = [
        {"root": _root_label(repo, root), "files": len(src)} for root, src in units
    ]
    result["ok"] = not findings and bool(findings or proven)
    note = (
        f"multi-project repo: model-checked once per Solidity project root, "
        f"{len(ran)} of {len(units)} root(s) analysed"
    )
    if unresolved:
        note += (
            f". NOT analysed, so UNKNOWN rather than clean: "
            f"{'; '.join(unresolved[:6])}"
        )
    result["coverageLimitation"] = note
    if not findings and not proven:
        result["skippedReason"] = note
    return result


def run_smtchecker(
    repo: Path,
    *,
    output_dir: Path | None = None,
    engine: str = "chc",
    timeout: int = 0,
    skip_tools: bool = False,
    respect_primary: bool = True,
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

    if respect_primary and not skip_tools:
        from audit_core.phases.p5_dynamic_analysis.formal_verify import (
            PRIMARY,
            primary_verdict_reason,
        )
        # "" means the primary DID deliver, so no fallback is needed. SMTChecker
        # answers a bounded-model question about the source; a discharged CVL
        # rule is a statement about the intended policy, and re-deriving a weaker
        # form of it alongside dilutes the verdict. (#3348)
        if not primary_verdict_reason(output_dir):
            return {
                "tool": "smtchecker", "available": False, "ran": False,
                "ok": False,
                "skippedReason": (
                    f"{PRIMARY} already delivered a usable verdict, and "
                    f"SMTChecker is a fallback: it reasons about the source "
                    f"under a bounded model rather than about the intended "
                    f"policy. It runs automatically when {PRIMARY} degrades. "
                    f"Pass respect_primary=False to run it anyway"
                ),
                "engine": engine, "violations": [], "provenProperties": [],
                "testRuns": [],
                # A deliberate stand-down, not a failed analysis. (#3692)
                CAPABILITY_ABSENT: True,
            }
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
        result[CAPABILITY_ABSENT] = True
        return result
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        result[CAPABILITY_ABSENT] = True
        return result
    # A repo holding several independent project roots has no single compile
    # unit: their import namespaces differ and one solc invocation from the repo
    # root resolves neither. Run each root from itself. A single-root repo takes
    # the path below unchanged. (#3729)
    units = _project_units(repo, sources)
    if len(units) > 1:
        return _run_project_roots(
            repo, units, result, engine=engine, targets=targets, timeout=timeout,
        )
    solc_path, version, options, why = select_solc(repo, sources)
    if solc_path is None:
        # No SINGLE compiler covers the whole tree. That is routine rather than
        # exceptional -- any project depending on a library pinned to an older
        # minor has this shape, and exact pins on two minors make the
        # intersection necessarily empty. Compile the groups separately, the way
        # every framework does, instead of erroring on all 40 files. (#3476)
        groups = pragma_groups(repo, sources)
        if len(groups) > 1:
            grouped = _run_pragma_groups(
                repo, groups, result, engine=engine, targets=targets,
                timeout=timeout,
            )
            if grouped is not None:
                return grouped
        # Every reason `select_solc` returns is about the TOOLCHAIN this host
        # has — no solc on PATH, none the pragmas allow, none built with a model
        # checker — so it is an absence, not a failed decision.
        result["skippedReason"] = why
        result[CAPABILITY_ABSENT] = True
        return result
    solc = str(solc_path)
    result["solc"] = ".".join(str(part) for part in version)
    can_prove = _PROVED_SAFE in options
    if not can_prove:
        # Without showProvedSafe nothing can be reported proven (#1817 forbids
        # inferring it from silence), so this compiler can only ever refute.
        result["provenSafeSupported"] = False

    remappings = gather_remappings(repo)
    stdin = json.dumps(build_standard_json(
        sources, engine, targets, timeout,
        remappings=remappings, options=options,
    ))
    wall = default_wall(timeout)
    try:
        proc = _run_solc(solc, stdin, repo, wall)
    except subprocess.TimeoutExpired:
        result["skippedReason"] = "solc SMTChecker timed out"
        return result

    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    # solc exits 0 when the model checker stands down for want of a solver, so
    # the return code proves nothing and this is the only place the no-op is
    # visible. (#3695)
    no_solver = no_solver_reason(out, solc_version=str(result.get("solc") or ""))
    if no_solver:
        result["skippedReason"] = no_solver
        result[CAPABILITY_ABSENT] = True
        return result

    result["available"] = True
    stdout_or_out = proc.stdout or out
    # A compile error means SMTChecker never analysed the contract, so an empty
    # findings list is not proof — bail instead of reporting every target proven.
    if _has_solc_error(stdout_or_out):
        # Naming the compiler's own first error is the difference between a
        # reader fixing the right thing and chasing remappings that are already
        # correct: this target's real failure is a solc 0.8.7 SMTEncoder ICE,
        # which the old blanket "likely missing remappings" text hid. (#3313)
        detail = first_solc_error(stdout_or_out)
        result["skippedReason"] = (
            f"solc {result.get('solc') or ''} reported a compile error, so "
            f"SMTChecker did not run and no property was proven: "
            f"{detail or 'no diagnostic text'}"
        ).replace("solc  ", "solc ")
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
        if not can_prove:
            result["skippedReason"] = (
                f"solc {result['solc']} does not accept "
                f"modelChecker.{_PROVED_SAFE}, so it can refute but never "
                f"prove; it emitted no warning either, which is not evidence "
                f"the targets hold (fix: solc-select install a newer solc the "
                f"target pragma allows)"
            )
        else:
            result["skippedReason"] = (
                "solc ran but emitted no SMTChecker verdicts (no warning and no "
                "proved-safe diagnostic); nothing was discharged, so this is not a "
                "clean result. Enable modelChecker.showProvedSafe and confirm the "
                "compiler ships an SMT solver"
            )
    return result


# -- folding -----------------------------------------------------------------


#: SMTChecker over-approximates, so a diagnostic without a concrete
#: counterexample is a *may*, not a *must*. Blanket-High on every one of them
#: would be the largest false-positive injection this repo has shipped into p3,
#: so the counterexample is what earns the higher severity. (#3313)
_CEX_SEVERITY = "high"
_NO_CEX_SEVERITY = "medium"


def build_run(result: dict) -> StaticAnalysisRun:
    """The p3 static-analysis run row for an SMTChecker result.

    SMTChecker's output is triage-shaped (overflow, underflow, div-by-zero,
    out-of-bounds, unreachable ``assert``), so it belongs beside the other p3
    detectors rather than arriving two phases after manual review. (#3313)

    Three things this must get right, each of which is a way the row could lie:

    * a location-less diagnostic is **dropped**, not folded with ``file: ""``.
      ``validate`` treats an empty ``file`` as an error and ``line < 1`` as a
      warning, so folding contract-level summary rows unfiltered would add
      plumbing noise to every audit's validation report;
    * the ``skippedReason`` reaches disk as ``status``/``error``. solc without
      z3, a compile error, and ran-but-no-verdicts all currently produce
      nothing on disk, which is indistinguishable from a clean run. They are not
      all the same *kind* of nothing, though: a reason flagged
      :data:`CAPABILITY_ABSENT` is the graceful-degradation contract and lands
      as ``skipped``, and everything else — the run happened and decided
      nothing — stays ``error``. Grading the absent capability an error put
      ``smtcheck`` in ``coverageUnknownTools`` and held the phase open on a
      condition no re-run on this host can clear, so the only exit was a
      waiver recording a false N/A. (#3692)
    * severity is earned, per :data:`_CEX_SEVERITY`.
    """
    from audit_core.models import StaticAnalysisFinding, StaticAnalysisRun

    findings: list[StaticAnalysisFinding] = []
    dropped = 0
    for entry in result.get("findings") or []:
        if not isinstance(entry, dict):
            continue
        file = str(entry.get("file") or "").strip()
        try:
            line = int(entry.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        if not file or line < 1:
            dropped += 1
            continue
        cex = str(entry.get("counterexample") or "").strip()
        findings.append(StaticAnalysisFinding(
            detector=str(entry.get("target") or "smtchecker"),
            severity=_CEX_SEVERITY if cex else _NO_CEX_SEVERITY,
            rawSeverity=f"solc {entry.get('code') or ''}"
                        f"/{entry.get('engine') or ''}".strip("/"),
            file=file,
            line=line,
            description=str(entry.get("message") or "")[:500],
            confidence="high" if cex else "medium",
        ))

    reason = str(result.get("skippedReason") or "").strip()
    absent = bool(reason) and bool(result.get(CAPABILITY_ABSENT))
    # The pass's own coverage note is the row's coverage note. It used to be
    # dropped here, so a run that model-checked 4 of 16 project roots (#3729) —
    # or 2 of 5 pragma groups (#3476) — landed in `static-analysis.json` looking
    # like a run over the whole target, and the one field a reader checks to
    # tell "proven" from "never compiled" was empty.
    notes = [str(result.get("coverageLimitation") or "").strip()]
    if dropped:
        notes.append(
            f"{dropped} SMTChecker diagnostic(s) carried no resolvable "
            f"file:line and were not folded"
        )
    limitation = ". ".join(n for n in notes if n)[:4000]
    return StaticAnalysisRun(
        tool="smtchecker",
        command=f"solc --model-checker-engine {result.get('engine') or 'chc'}",
        pathFilters=[],
        findings=findings,
        returnCode=None,
        # A run that could not decide anything is an error, not a clean pass:
        # "empty != clean" is the whole reason this row exists. An absent
        # capability is also not clean, and it is not an error either — it is
        # `skipped`, which stays out of `coverageUnknownTools` and accounts in
        # the phase ledger. (#3692)
        status="skipped" if absent else "error" if reason else "ok",
        # A skipped run carries its reason in `skippedReason` alone, the way
        # `run_codeql` does since #3650: duplicating it into `error` is what made
        # a correct no-op read as a crash to anything scanning `error`.
        error="" if absent else reason,
        skippedReason=reason,
        coverageLimitation=limitation,
    )


def fold_into_static_analysis(existing: dict | None, result: dict) -> dict:
    """Fold an SMTChecker run into ``p3_automated_triage/static-analysis.json``.

    Merges by tool through :func:`_sa_merge.merge_into`, so a re-run replaces
    the smtchecker row instead of stacking a duplicate beside it.

    ``degraded`` is deliberately **not** set here. ``merge_into`` OR-s that flag
    across producers, and ``phase_closure.status_after_run`` keys
    ``standard_static_analyzers`` / ``custom_pattern_matching`` /
    ``mythril_analysis`` / ``scan_all`` off it, so one degraded SMTChecker run
    would mark all four ERRORED and make p3 uncloseable. This run reports its
    own failure in its own row instead. (#3313)
    """
    from audit_core.models import StaticAnalysis
    from audit_core.phases.p3_automated_triage._sa_merge import merge_into

    incoming = StaticAnalysis(runs=[build_run(result)]).to_dict()
    # Named, so this fold dates its own row and the rows it does not touch are
    # marked carried-forward against a producer a reader can identify. (#3742)
    return merge_into(existing, incoming, producer="smtcheck")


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
