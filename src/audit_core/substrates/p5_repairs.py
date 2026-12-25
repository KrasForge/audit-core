"""Generalized Bounded 2-Try Compiler Repair Loop for ``p5`` Invariants (BASANOS-238).

Generalizes :mod:`audit_core.phases.p5_dynamic_analysis.invariant_repairs` beyond
``solc`` to parse structured compiler/runner diagnostics from:
- ``rustc --error-format=json`` (Rust / ``systems_native``)
- ``clang`` / ``clang++`` (C/C++ / ``systems_native``)
- ``pytest`` (Python / ``app_service``)
- ``javac`` (Java / ``app_service``)
- ``solc`` (Solidity / ``evm_protocol``)

Enforces the exact bounded ``MAX_ATTEMPTS = 2`` repair discipline:
- Attempt 0 (initial compile failure) -> ``state = "repairable"``, transcript #1 stored.
- Repair 1 fails -> ``state = "repairable"``, transcript #2 stored.
- Repair 2 fails (3rd compile failure) -> ``state = "dropped"`` (``exhausted``),
  expression is dropped cleanly from the active invariant list, and **all 3
  failure transcripts** are preserved in ``p5_dynamic_analysis/invariant-suite.json``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text
from audit_core.phases.p5_dynamic_analysis.invariant_repairs import (
    MAX_ATTEMPTS,
    SURVIVAL_FLOOR,
)

SUPPORTED_COMPILERS: tuple[str, ...] = ("rustc", "clang", "pytest", "javac", "solc")

STATE_COMPILED = "compiled"
STATE_REPAIRABLE = "repairable"
STATE_DROPPED = "dropped"
STATE_DECLINED = "declined"

_CLANG_RE = re.compile(
    r"^(?P<file>[^:\n]+):(?P<line>\d+):(?P<col>\d+):\s*(?P<level>fatal error|error|warning):\s*(?P<msg>.+)$",
    re.MULTILINE,
)
_JAVAC_RE = re.compile(
    r"^(?P<file>[^:\n]+\.java):(?P<line>\d+):\s*(?P<level>error|warning):\s*(?P<msg>.+)$",
    re.MULTILINE,
)
_SOLC_RE = re.compile(
    r"(?P<level>Error|TypeError|DeclarationError|ParserError)\s*(?:\((?P<code>\d+)\))?:\s*(?P<msg>[^\n]+)"
    r"(?:\n\s*-->\s*(?P<file>[^:\n]+):(?P<line>\d+):(?P<col>\d+))?",
    re.MULTILINE,
)
_PYTEST_ERR_RE = re.compile(
    r"^(?:E\s+)?(?P<code>SyntaxError|NameError|TypeError|AttributeError|ImportError|IndentationError|AssertionError):\s*(?P<msg>.+)$",
    re.MULTILINE,
)
_PYTEST_LOC_RE = re.compile(
    r"^(?P<file>[^:\s]+\.py):(?P<line>\d+):",
    re.MULTILINE,
)


@dataclass(frozen=True, slots=True)
class CompilerDiagnostic:
    """Normalized compiler/runner diagnostic across Rust, C/C++, Python, Java, and Solidity."""

    compiler: str
    level: str
    message: str
    code: str = ""
    file: str = ""
    line: int = 0
    column: int = 0
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "compiler": self.compiler,
            "level": self.level,
            "code": self.code,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "column": self.column,
        }


def parse_rustc_json_diagnostics(output: str) -> list[CompilerDiagnostic]:
    """Parse ``rustc --error-format=json`` NDJSON diagnostics."""
    out: list[CompilerDiagnostic] = []
    for line in (output or "").splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        # Handle cargo --message-format=json wrapper as well as raw rustc --error-format=json
        raw_msg = obj.get("message")
        msg_obj: dict[str, Any] = raw_msg if isinstance(raw_msg, dict) else obj
        level = str(msg_obj.get("level") or "").lower()
        if level not in ("error", "warning", "ice"):
            continue
        message = str(msg_obj.get("message") or "").strip()
        code_obj = msg_obj.get("code")
        code = str(code_obj.get("code") or "") if isinstance(code_obj, dict) else str(code_obj or "")
        spans = msg_obj.get("spans") or []
        primary = next(
            (sp for sp in spans if isinstance(sp, dict) and sp.get("is_primary")),
            spans[0] if spans and isinstance(spans[0], dict) else {},
        )
        out.append(CompilerDiagnostic(
            compiler="rustc",
            level="error" if level in ("error", "ice") else "warning",
            code=code,
            message=message,
            file=str(primary.get("file_name") or ""),
            line=int(primary.get("line_start") or 0),
            column=int(primary.get("column_start") or 0),
            raw=s,
        ))
    return out


def parse_clang_diagnostics(output: str) -> list[CompilerDiagnostic]:
    """Parse ``clang`` / ``clang++`` diagnostics."""
    out: list[CompilerDiagnostic] = []
    for m in _CLANG_RE.finditer(output or ""):
        lvl = "error" if "error" in m.group("level") else "warning"
        out.append(CompilerDiagnostic(
            compiler="clang",
            level=lvl,
            message=m.group("msg").strip(),
            file=m.group("file").strip(),
            line=int(m.group("line")),
            column=int(m.group("col")),
            raw=m.group(0),
        ))
    return out


def parse_javac_diagnostics(output: str) -> list[CompilerDiagnostic]:
    """Parse ``javac`` diagnostics."""
    out: list[CompilerDiagnostic] = []
    for m in _JAVAC_RE.finditer(output or ""):
        out.append(CompilerDiagnostic(
            compiler="javac",
            level=m.group("level").strip().lower(),
            message=m.group("msg").strip(),
            file=m.group("file").strip(),
            line=int(m.group("line")),
            raw=m.group(0),
        ))
    return out


def parse_pytest_diagnostics(output: str) -> list[CompilerDiagnostic]:
    """Parse ``pytest`` collection/syntax/runtime failure diagnostics."""
    text = output or ""
    loc = _PYTEST_LOC_RE.search(text)
    file_name = loc.group("file") if loc else ""
    line_no = int(loc.group("line")) if loc else 0
    out: list[CompilerDiagnostic] = []
    for m in _PYTEST_ERR_RE.finditer(text):
        out.append(CompilerDiagnostic(
            compiler="pytest",
            level="error",
            code=m.group("code"),
            message=m.group("msg").strip(),
            file=file_name,
            line=line_no,
            raw=m.group(0),
        ))
    if not out and ("ERROR" in text or "FAILED" in text):
        first_line = next(
            (ln.strip() for ln in text.splitlines() if "ERROR" in ln or "FAILED" in ln),
            text.strip()[:200],
        )
        out.append(CompilerDiagnostic(
            compiler="pytest",
            level="error",
            message=first_line,
            file=file_name,
            line=line_no,
            raw=first_line,
        ))
    return out


def parse_solc_diagnostics(output: str) -> list[CompilerDiagnostic]:
    """Parse ``solc`` / Foundry diagnostics."""
    out: list[CompilerDiagnostic] = []
    for m in _SOLC_RE.finditer(output or ""):
        out.append(CompilerDiagnostic(
            compiler="solc",
            level="error",
            code=m.group("code") or m.group("level"),
            message=m.group("msg").strip(),
            file=(m.group("file") or "").strip(),
            line=int(m.group("line")) if m.group("line") else 0,
            column=int(m.group("col")) if m.group("col") else 0,
            raw=m.group(0),
        ))
    return out


def parse_compiler_diagnostics(compiler: str, output: str) -> list[CompilerDiagnostic]:
    """Dispatch structured diagnostic parsing for ``rustc``, ``clang``, ``pytest``, ``javac``, or ``solc``."""
    comp = compiler.strip().lower()
    if comp in ("rustc", "cargo"):
        return parse_rustc_json_diagnostics(output)
    if comp in ("clang", "clang++", "gcc", "cc"):
        return parse_clang_diagnostics(output)
    if comp in ("pytest", "python"):
        return parse_pytest_diagnostics(output)
    if comp == "javac":
        return parse_javac_diagnostics(output)
    if comp in ("solc", "forge"):
        return parse_solc_diagnostics(output)
    raise ValueError(f"unsupported compiler {compiler!r}; expected one of {SUPPORTED_COMPILERS}")


# ── Bounded 2-Try Multi-Substrate Repair Ledger & invariant-suite.json Sync ──


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


def record_compile_round(
    output_dir: Path,
    *,
    compiler: str,
    entries: Sequence[Mapping[str, Any]],
    max_attempts: int = MAX_ATTEMPTS,
) -> dict[str, Any]:
    """Record one compile round of multi-substrate invariants into ``invariant-suite.json``.

    Each element of *entries* has:
    ``{id, expression, description?, ok: bool, stderr?: str, stdout?: str}``.

    Transcript discipline (BASANOS-238):
    - Failure #1 (initial, 0 repairs applied): ``state = "repairable"`` (1 transcript).
    - Failure #2 (after repair #1): ``state = "repairable"`` (2 transcripts).
    - Failure #3 (after repair #2): ``state = "dropped"`` (3 transcripts preserved
      in ``invariant-suite.json``, expression excluded from ``compiledInvariants``).
    """
    comp = compiler.strip().lower()
    if comp not in SUPPORTED_COMPILERS:
        raise ValueError(f"unsupported compiler {compiler!r}; expected one of {SUPPORTED_COMPILERS}")

    p5_dir = Path(output_dir) / "p5_dynamic_analysis"
    suite_path = p5_dir / "invariant-suite.json"
    suite = _read_json(suite_path)
    history_map: dict[str, dict[str, Any]] = {
        str(r["id"]): dict(r)
        for r in (suite.get("repairRecords") or [])
        if isinstance(r, dict) and r.get("id")
    }

    compiled: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    repairs_open: list[dict[str, Any]] = []

    for entry in entries:
        inv_id = str(entry.get("id") or "").strip()
        expr = str(entry.get("expression") or "").strip()
        desc = str(entry.get("description") or "").strip()
        ok = bool(entry.get("ok", False))
        raw_out = str(entry.get("stderr") or entry.get("stdout") or "")

        rec = history_map.get(inv_id) or {
            "id": inv_id,
            "compiler": comp,
            "description": desc,
            "originalExpression": expr,
            "currentExpression": expr,
            "repairAttemptsUsed": 0,
            "maxAttempts": max_attempts,
            "transcripts": [],
            "state": STATE_COMPILED,
        }
        rec["compiler"] = comp
        if desc:
            rec["description"] = desc
        rec["currentExpression"] = expr

        if ok:
            rec["state"] = STATE_COMPILED
            compiled.append({
                "id": inv_id,
                "compiler": comp,
                "expression": expr,
                "description": rec["description"],
                "repairAttemptsUsed": rec["repairAttemptsUsed"],
            })
        else:
            diags = parse_compiler_diagnostics(comp, raw_out)
            transcript = {
                "round": len(rec["transcripts"]) + 1,
                "attemptIndex": rec["repairAttemptsUsed"],
                "expression": expr,
                "compiler": comp,
                "rawOutput": raw_out,
                "diagnostics": [d.to_dict() for d in diags],
                "summary": diags[0].message if diags else raw_out.strip()[:240],
                "timestamp": _now_iso(),
            }
            rec["transcripts"] = [*rec["transcripts"], transcript]

            if rec["repairAttemptsUsed"] >= max_attempts:
                rec["state"] = STATE_DROPPED
                rec["droppedReason"] = (
                    f"dropped after {rec['repairAttemptsUsed']} repair attempts "
                    f"({len(rec['transcripts'])} failed compile transcripts preserved)"
                )
                dropped.append(rec)
            else:
                rec["state"] = STATE_REPAIRABLE
                repairs_open.append(rec)

        history_map[inv_id] = rec

    attempted = len(compiled) + len(repairs_open) + len(dropped)
    survival_rate = round(len(compiled) / attempted, 4) if attempted else None
    gate_status = (
        "not-run"
        if survival_rate is None
        else "pass"
        if survival_rate >= SURVIVAL_FLOOR and not repairs_open
        else "repair-pending"
        if repairs_open
        else "fail"
    )

    suite["schema"] = suite.get("schema") or "basanos.p5-invariant-suite/v1"
    suite["compiler"] = comp
    suite["compiledInvariants"] = compiled
    suite["droppedInvariants"] = dropped
    suite["repairRecords"] = [history_map[k] for k in sorted(history_map)]
    suite["compileGate"] = {
        "status": gate_status,
        "floor": SURVIVAL_FLOOR,
        "attempted": attempted,
        "survived": len(compiled),
        "survivalRate": survival_rate,
        "repairsOpen": len(repairs_open),
        "dropped": len(dropped),
        "maxAttempts": max_attempts,
    }
    _write_json(suite_path, suite)
    return suite


def prepare_multi_substrate_invariant_repairs(
    output_dir: Path,
    *,
    public_members: Sequence[str] = (),
) -> dict[str, Any]:
    """Emit structured repair tasks for every ``repairable`` invariant in ``invariant-suite.json``."""
    p5_dir = Path(output_dir) / "p5_dynamic_analysis"
    suite = _read_json(p5_dir / "invariant-suite.json")
    tasks: list[dict[str, Any]] = []
    for rec in suite.get("repairRecords") or []:
        if not isinstance(rec, dict) or rec.get("state") != STATE_REPAIRABLE:
            continue
        used = int(rec.get("repairAttemptsUsed") or 0)
        max_att = int(rec.get("maxAttempts") or MAX_ATTEMPTS)
        if used >= max_att:
            continue
        transcripts = rec.get("transcripts") or []
        latest = transcripts[-1] if transcripts else {}
        tasks.append({
            "invariantId": rec["id"],
            "compiler": rec.get("compiler") or suite.get("compiler") or "rustc",
            "attempt": used + 1,
            "maxAttempts": max_att,
            "description": rec.get("description") or "",
            "expression": rec.get("currentExpression") or "",
            "latestError": latest.get("summary") or "",
            "diagnostics": latest.get("diagnostics") or [],
            "transcriptCount": len(transcripts),
            "publicMembers": list(public_members),
        })

    payload = {
        "schema": "basanos.p5-invariant-repair-tasks/v1",
        "taskCount": len(tasks),
        "tasks": tasks,
    }
    _write_json(p5_dir / "invariant-repair-tasks.json", payload)
    return payload


def apply_multi_substrate_invariant_repairs(
    output_dir: Path,
    proposals: Mapping[str, Mapping[str, Any]] | Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Apply up to ``MAX_ATTEMPTS`` repair proposals per invariant, failing closed once exhausted."""
    p5_dir = Path(output_dir) / "p5_dynamic_analysis"
    suite_path = p5_dir / "invariant-suite.json"
    suite = _read_json(suite_path)
    records = {
        str(r["id"]): dict(r)
        for r in (suite.get("repairRecords") or [])
        if isinstance(r, dict) and r.get("id")
    }

    norm: dict[str, Mapping[str, Any]] = {}
    if isinstance(proposals, Mapping):
        for k, v in proposals.items():
            if isinstance(v, Mapping):
                norm[str(k)] = v
    else:
        for item in proposals:
            if isinstance(item, Mapping):
                pid = str(item.get("invariantId") or item.get("id") or "")
                if pid:
                    norm[pid] = item

    applied: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []

    for inv_id, prop in norm.items():
        rec = records.get(inv_id)
        if rec is None:
            refused.append({"invariantId": inv_id, "reason": "unknown invariantId"})
            continue
        max_att = int(rec.get("maxAttempts") or MAX_ATTEMPTS)
        used = int(rec.get("repairAttemptsUsed") or 0)
        if rec.get("state") != STATE_REPAIRABLE or used >= max_att:
            refused.append({
                "invariantId": inv_id,
                "reason": f"repair budget exhausted ({used}/{max_att}; state={rec.get('state')})",
            })
            continue

        new_expr = str(prop.get("expression") or "").strip()
        notes = str(prop.get("notes") or "").strip()
        if not new_expr:
            rec["state"] = STATE_DECLINED
            rec["droppedReason"] = notes or "declined by agent"
            applied.append({"invariantId": inv_id, "declined": True, "notes": notes})
        else:
            tried = {str(t.get("expression") or "").strip() for t in rec.get("transcripts") or ()}
            if new_expr in tried:
                refused.append({
                    "invariantId": inv_id,
                    "reason": "proposed expression is identical to a previously rejected expression",
                })
                continue
            rec["repairAttemptsUsed"] = used + 1
            rec["currentExpression"] = new_expr
            applied.append({
                "invariantId": inv_id,
                "attempt": rec["repairAttemptsUsed"],
                "expression": new_expr,
                "notes": notes,
            })
        records[inv_id] = rec

    suite["repairRecords"] = [records[k] for k in sorted(records)]
    _write_json(suite_path, suite)

    result = {
        "schema": "basanos.p5-invariant-repair-apply/v1",
        "appliedCount": len(applied),
        "refusedCount": len(refused),
        "applied": applied,
        "refused": refused,
    }
    _write_json(p5_dir / "invariant-repair-apply.json", result)
    return result
