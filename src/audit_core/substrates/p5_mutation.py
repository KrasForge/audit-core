"""Multi-Substrate ``p5`` Mutation Testing & ``invariant-kill-rate`` Gate (BASANOS-241).

Supports structured mutant scoring across:
- ``cargo-mutants`` (Rust / ``systems_native``)
- ``Mull`` (C/C++ / ``systems_native``)
- ``mutmut`` (Python / ``app_service``)
- ``PIT`` (Java / ``app_service``)
- EVM mutation testing (``evm_protocol``)

Includes a deterministic pure-Python AST mutant generator & scorer
(:func:`run_python_ast_mutation_test`) so sandboxed engagements and sabotage
tests execute real source mutations without external binaries.

Sabotage gate (BASANOS-241): a weak test suite that executes lines without
asserting outputs scores ``< 20%`` kill-rate and fails the ``p5`` mutation gate
(``LOW_MUTATION_KILL_RATE``).
"""

from __future__ import annotations

import ast
import copy
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text
from audit_core.substrates.protocol import SubstrateId, parse_substrate_id

LOW_MUTATION_KILL_RATE = "LOW_MUTATION_KILL_RATE"
DEFAULT_MIN_KILL_RATE = 0.60

MUTATION_TOOLS_BY_SUBSTRATE: dict[str, tuple[str, ...]] = {
    SubstrateId.SYSTEMS_NATIVE.value: ("cargo-mutants", "mull"),
    SubstrateId.APP_SERVICE.value: ("mutmut", "pit"),
    SubstrateId.EVM_PROTOCOL.value: ("evm-mutants",),
    SubstrateId.INFRA_POLICY.value: ("policy-mutants",),
    SubstrateId.SUPPLY_CHAIN.value: (),
    SubstrateId.HW_RTL.value: ("yosys-mcy",),
}


@dataclass(frozen=True, slots=True)
class MutantOutcome:
    """Normalized outcome of one source-code mutant."""

    mutant_id: str
    tool: str
    file: str
    line: int
    mutation: str
    status: str  # "killed" | "survived" | "timeout" | "unviable"

    def to_dict(self) -> dict[str, Any]:
        return {
            "mutantId": self.mutant_id,
            "tool": self.tool,
            "file": self.file,
            "line": self.line,
            "mutation": self.mutation,
            "status": self.status,
        }


# ── Native Tool Report Parsers (cargo-mutants, Mull, mutmut, PIT) ────────────


def parse_cargo_mutants_outcomes(raw: str | Mapping[str, Any]) -> list[MutantOutcome]:
    """Parse ``cargo-mutants`` ``outcomes.json`` output."""
    data = json.loads(raw) if isinstance(raw, str) else dict(raw)
    raw_rows = data.get("outcomes")
    rows: list[Any] = raw_rows if isinstance(raw_rows, list) else []
    out: list[MutantOutcome] = []
    for idx, item in enumerate(rows, start=1):
        if not isinstance(item, Mapping):
            continue
        summary = str(item.get("summary") or "").lower()
        scenario = item.get("scenario") or {}
        mutant = scenario.get("Mutant") if isinstance(scenario, Mapping) else {}
        if not isinstance(mutant, Mapping):
            mutant = {}
        span = mutant.get("span") or {}
        start = span.get("start") if isinstance(span, Mapping) else {}
        file_name = str(mutant.get("file") or item.get("file") or "")
        line_no = int((start or {}).get("line") or item.get("line") or 0)
        desc = str(mutant.get("replacement") or mutant.get("function") or summary)

        if "caught" in summary or "killed" in summary:
            status = "killed"
        elif "missed" in summary or "survived" in summary:
            status = "survived"
        elif "timeout" in summary:
            status = "timeout"
        else:
            status = "unviable"

        out.append(MutantOutcome(
            mutant_id=f"CM-{idx:04d}",
            tool="cargo-mutants",
            file=file_name,
            line=line_no,
            mutation=desc,
            status=status,
        ))
    return out


def parse_mull_report(raw: str | Mapping[str, Any]) -> list[MutantOutcome]:
    """Parse C/C++ ``Mull`` JSON mutation report."""
    data = json.loads(raw) if isinstance(raw, str) else dict(raw)
    raw_mutants = data.get("mutants")
    mutants: list[Any] = raw_mutants if isinstance(raw_mutants, list) else []
    out: list[MutantOutcome] = []
    for idx, item in enumerate(mutants, start=1):
        if not isinstance(item, Mapping):
            continue
        raw_status = str(item.get("status") or "").lower()
        if raw_status in ("killed", "failed", "abnormalexit"):
            status = "killed"
        elif raw_status in ("survived", "passed"):
            status = "survived"
        elif "timeout" in raw_status or "timedout" in raw_status:
            status = "timeout"
        else:
            status = "unviable"
        out.append(MutantOutcome(
            mutant_id=str(item.get("id") or f"MULL-{idx:04d}"),
            tool="mull",
            file=str(item.get("file") or item.get("filePath") or ""),
            line=int(item.get("line") or 0),
            mutation=str(item.get("mutator") or item.get("description") or ""),
            status=status,
        ))
    return out


_MUTMUT_LINE_RE = re.compile(
    r"(?P<id>\d+)\s*:\s*(?P<status>killed|survived|timeout|suspicious|skipped)\b(?:\s*-\s*(?P<desc>.+))?",
    re.IGNORECASE,
)


def parse_mutmut_output(raw: str) -> list[MutantOutcome]:
    """Parse Python ``mutmut`` results text or summary lines."""
    out: list[MutantOutcome] = []
    for m in _MUTMUT_LINE_RE.finditer(raw or ""):
        st = m.group("status").lower()
        norm = "killed" if st == "killed" else ("survived" if st in ("survived", "suspicious") else ("timeout" if st == "timeout" else "unviable"))
        out.append(MutantOutcome(
            mutant_id=f"MUTMUT-{int(m.group('id')):04d}",
            tool="mutmut",
            file="",
            line=0,
            mutation=(m.group("desc") or "").strip(),
            status=norm,
        ))
    # Also support compact summary format e.g. "Killed: 8, Survived: 2"
    if not out:
        k_m = re.search(r"killed\s*[:=]\s*(\d+)", raw or "", re.IGNORECASE)
        s_m = re.search(r"survived\s*[:=]\s*(\d+)", raw or "", re.IGNORECASE)
        if k_m or s_m:
            killed = int(k_m.group(1)) if k_m else 0
            survived = int(s_m.group(1)) if s_m else 0
            for i in range(1, killed + 1):
                out.append(MutantOutcome(f"MUTMUT-K{i:03d}", "mutmut", "", 0, "mutant", "killed"))
            for i in range(1, survived + 1):
                out.append(MutantOutcome(f"MUTMUT-S{i:03d}", "mutmut", "", 0, "mutant", "survived"))
    return out


def parse_pit_mutations_xml(raw: str) -> list[MutantOutcome]:
    """Parse Java ``PIT`` ``mutations.xml`` report."""
    root = ET.fromstring(raw)
    out: list[MutantOutcome] = []
    for idx, node in enumerate(root.findall(".//mutation"), start=1):
        st = (node.attrib.get("status") or "").upper()
        if st in ("KILLED", "MEMORY_ERROR", "RUN_ERROR"):
            status = "killed"
        elif st in ("SURVIVED", "NO_COVERAGE"):
            status = "survived"
        elif st == "TIMED_OUT":
            status = "timeout"
        else:
            status = "unviable"
        src = (node.findtext("sourceFile") or "").strip()
        line = int((node.findtext("lineNumber") or "0").strip() or "0")
        mutator = (node.findtext("mutator") or "").strip()
        desc = (node.findtext("description") or mutator).strip()
        out.append(MutantOutcome(
            mutant_id=f"PIT-{idx:04d}",
            tool="pit",
            file=src,
            line=line,
            mutation=desc,
            status=status,
        ))
    return out


# ── Deterministic Pure-Python AST Mutant Generator & Scorer ──────────────────


_BINOP_SWAPS: dict[type[ast.operator], type[ast.operator]] = {
    ast.Add: ast.Sub,
    ast.Sub: ast.Add,
    ast.Mult: ast.FloorDiv,
    ast.Div: ast.Mult,
    ast.FloorDiv: ast.Mult,
}

_CMPOP_SWAPS: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Lt: ast.GtE,
    ast.LtE: ast.Gt,
    ast.Gt: ast.LtE,
    ast.GtE: ast.Lt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
}

_BOOLOP_SWAPS: dict[type[ast.boolop], type[ast.boolop]] = {
    ast.And: ast.Or,
    ast.Or: ast.And,
}


def generate_python_ast_mutants(source_code: str, *, filename: str = "target.py") -> list[dict[str, Any]]:
    """Deterministically generate single-point AST mutants of *source_code*."""
    tree = ast.parse(source_code, filename=filename)
    mutants: list[dict[str, Any]] = []

    nodes = list(ast.walk(tree))
    for node_idx, node in enumerate(nodes):
        if isinstance(node, ast.BinOp) and type(node.op) in _BINOP_SWAPS:
            mutated = copy.deepcopy(tree)
            target_node = list(ast.walk(mutated))[node_idx]
            assert isinstance(target_node, ast.BinOp)
            old_op = type(target_node.op).__name__
            new_cls = _BINOP_SWAPS[type(target_node.op)]
            target_node.op = new_cls()
            ast.fix_missing_locations(mutated)
            mutants.append({
                "id": f"PYM-{len(mutants) + 1:04d}",
                "file": filename,
                "line": int(getattr(node, "lineno", 0)),
                "mutation": f"BinOp {old_op} -> {new_cls.__name__}",
                "ast": mutated,
            })
        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in _CMPOP_SWAPS:
            mutated = copy.deepcopy(tree)
            target_node = list(ast.walk(mutated))[node_idx]
            assert isinstance(target_node, ast.Compare)
            old_op = type(target_node.ops[0]).__name__
            new_cmp_cls = _CMPOP_SWAPS[type(target_node.ops[0])]
            target_node.ops[0] = new_cmp_cls()
            ast.fix_missing_locations(mutated)
            mutants.append({
                "id": f"PYM-{len(mutants) + 1:04d}",
                "file": filename,
                "line": int(getattr(node, "lineno", 0)),
                "mutation": f"Compare {old_op} -> {new_cmp_cls.__name__}",
                "ast": mutated,
            })
        elif isinstance(node, ast.BoolOp) and type(node.op) in _BOOLOP_SWAPS:
            mutated = copy.deepcopy(tree)
            target_node = list(ast.walk(mutated))[node_idx]
            assert isinstance(target_node, ast.BoolOp)
            old_op = type(target_node.op).__name__
            new_bool_cls = _BOOLOP_SWAPS[type(target_node.op)]
            target_node.op = new_bool_cls()
            ast.fix_missing_locations(mutated)
            mutants.append({
                "id": f"PYM-{len(mutants) + 1:04d}",
                "file": filename,
                "line": int(getattr(node, "lineno", 0)),
                "mutation": f"BoolOp {old_op} -> {new_bool_cls.__name__}",
                "ast": mutated,
            })
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            mutated = copy.deepcopy(tree)
            target_node = list(ast.walk(mutated))[node_idx]
            assert isinstance(target_node, ast.Constant)
            assert isinstance(target_node.value, bool)
            old_val: bool = target_node.value
            target_node.value = not old_val
            ast.fix_missing_locations(mutated)
            mutants.append({
                "id": f"PYM-{len(mutants) + 1:04d}",
                "file": filename,
                "line": int(getattr(node, "lineno", 0)),
                "mutation": f"BoolConstant {old_val!r} -> {(not old_val)!r}",
                "ast": mutated,
            })
    return mutants


def score_mutants(
    outcomes: Sequence[MutantOutcome],
    *,
    substrate: str = SubstrateId.APP_SERVICE.value,
    tool: str = "mutmut",
    min_kill_rate: float = DEFAULT_MIN_KILL_RATE,
) -> dict[str, Any]:
    """Compute ``invariant-kill-rate`` and evaluate the ``p5`` mutation gate."""
    sub = parse_substrate_id(substrate)
    viable = [m for m in outcomes if m.status != "unviable"]
    killed = sum(1 for m in viable if m.status in ("killed", "timeout"))
    survived = sum(1 for m in viable if m.status == "survived")
    total_viable = len(viable)
    kill_rate = round(killed / total_viable, 4) if total_viable > 0 else 0.0
    passed = total_viable > 0 and kill_rate >= min_kill_rate

    return {
        "schema": "basanos.p5-mutation-gate/v1",
        "substrate": sub.value,
        "tool": tool,
        "totalMutants": len(outcomes),
        "viableMutants": total_viable,
        "killed": killed,
        "survived": survived,
        "killRate": kill_rate,
        "minKillRate": min_kill_rate,
        "gateStatus": "pass" if passed else "fail",
        "errorCode": "" if passed else LOW_MUTATION_KILL_RATE,
        "outcomes": [m.to_dict() for m in outcomes],
    }


def run_python_ast_mutation_test(
    source_code: str,
    test_suite: Callable[[dict[str, Any]], None],
    *,
    filename: str = "target.py",
    min_kill_rate: float = DEFAULT_MIN_KILL_RATE,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Compile and score pure-Python AST mutants against *test_suite*.

    *test_suite* receives the executed module namespace dict and raises
    ``AssertionError`` (or any exception) when it detects a bug/mutant.
    """
    baseline_ns: dict[str, Any] = {}
    exec(compile(ast.parse(source_code, filename=filename), filename, "exec"), baseline_ns)  # noqa: S102
    try:
        test_suite(baseline_ns)
    except Exception as exc:  # noqa: BLE001
        return {
            "schema": "basanos.p5-mutation-gate/v1",
            "substrate": SubstrateId.APP_SERVICE.value,
            "tool": "python-ast-mutants",
            "gateStatus": "fail",
            "errorCode": "BASELINE_TEST_FAILED",
            "reason": f"baseline test suite failed on unmutated target: {exc}",
            "killRate": 0.0,
            "killed": 0,
            "survived": 0,
            "viableMutants": 0,
            "totalMutants": 0,
            "minKillRate": min_kill_rate,
            "outcomes": [],
        }

    mutants = generate_python_ast_mutants(source_code, filename=filename)
    outcomes: list[MutantOutcome] = []
    for m in mutants:
        ns: dict[str, Any] = {}
        try:
            exec(compile(m["ast"], filename, "exec"), ns)  # noqa: S102
        except Exception:  # noqa: BLE001
            outcomes.append(MutantOutcome(m["id"], "python-ast-mutants", m["file"], m["line"], m["mutation"], "unviable"))
            continue
        try:
            test_suite(ns)
            status = "survived"
        except Exception:  # noqa: BLE001
            status = "killed"
        outcomes.append(MutantOutcome(m["id"], "python-ast-mutants", m["file"], m["line"], m["mutation"], status))

    report = score_mutants(
        outcomes,
        substrate=SubstrateId.APP_SERVICE.value,
        tool="python-ast-mutants",
        min_kill_rate=min_kill_rate,
    )
    if output_dir is not None:
        out_path = Path(output_dir) / "p5_dynamic_analysis" / "mutation-report.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out_path, json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report
