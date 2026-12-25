"""Generalized Multi-Substrate ``handler_coverage``, ``coverage_blocker_diagnose`` & Z3 Seed Synthesis (BASANOS-239).

Implements:
- Parsers for LLVM ``llvm-cov`` JSON, Python ``coverage.py`` JSON, and Java
  ``JaCoCo`` XML reports under the ``LOW_COVERAGE_HANDLER`` floor
  (:data:`audit_core.phases.p5_dynamic_analysis.handler_coverage.LOW_COVERAGE_HANDLER`).
- :func:`coverage_blocker_diagnose` isolating the dominant rejecting branch/guard
  line from branch-hit histograms + source code (wrapped in
  ``<untrusted_target_code>`` envelopes per ``BASANOS-INV-03``).
- :func:`synthesize_guard_witness` solving magic-header, length, bitvector/integer
  predicate, and CRC32/XOR checksum guards using ``z3`` (``Logos`` guard-witness
  synthesis) with deterministic fallback so a concrete valid seed lifts coverage
  past the ``LOW_COVERAGE_HANDLER`` floor.
"""

from __future__ import annotations

import binascii
import json
import re
import struct
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_core.agent_tools.envelope import wrap_untrusted_code
from audit_core.phases.p5_dynamic_analysis.handler_coverage import (
    FAIL,
    LOW_COVERAGE_HANDLER,
    MIN_NON_REVERTING,
    NOT_MEASURED,
    PARTIAL,
    PASS,
)

try:
    import z3  # type: ignore[import-untyped]

    _Z3_AVAILABLE = True
except ImportError:
    z3 = None
    _Z3_AVAILABLE = False


@dataclass(frozen=True, slots=True)
class HandlerCoverageRow:
    """Normalized per-handler / per-function coverage measurement."""

    suite: str
    handler: str
    file: str
    covered: int
    total: int
    basis: str
    rejected_calls: int = 0
    total_calls: int = 0
    branch_hits: tuple[dict[str, Any], ...] = ()

    @property
    def rate(self) -> float:
        if self.total_calls > 0:
            return max(0.0, 1.0 - (self.rejected_calls / self.total_calls))
        if self.total <= 0:
            return 0.0
        return max(0.0, min(1.0, self.covered / self.total))


@dataclass
class MultiSubstrateCoverage:
    """Normalized coverage collection across ``llvm-cov``, ``coverage.py``, and ``JaCoCo``."""

    tool: str
    rows: list[HandlerCoverageRow] = field(default_factory=list)


# ── Multi-Format Parsers (llvm-cov, coverage.py, JaCoCo) ─────────────────────


def parse_llvm_cov_json(raw: str | Mapping[str, Any], *, suite: str = "llvm-cov") -> MultiSubstrateCoverage:
    """Parse ``llvm-cov export`` JSON into :class:`MultiSubstrateCoverage`."""
    data = json.loads(raw) if isinstance(raw, str) else dict(raw)
    rows: list[HandlerCoverageRow] = []
    for entry in data.get("data") or []:
        if not isinstance(entry, Mapping):
            continue
        # Prefer per-function records when present, else per-file summaries
        funcs = entry.get("functions") or []
        if funcs:
            for fn in funcs:
                if not isinstance(fn, Mapping):
                    continue
                name = str(fn.get("name") or "unknown")
                filenames = fn.get("filenames") or [""]
                file_path = str(filenames[0]) if filenames else ""
                regions = fn.get("regions") or []
                branch_hits: list[dict[str, Any]] = []
                covered = 0
                total = 0
                for reg in regions:
                    if isinstance(reg, Sequence) and len(reg) >= 5:
                        line_start = int(reg[0])
                        exec_count = int(reg[4])
                        total += 1
                        if exec_count > 0:
                            covered += 1
                        branch_hits.append({
                            "line": line_start,
                            "hits": exec_count,
                        })
                if total == 0:
                    cnt = int(fn.get("count") or 0)
                    total = 1
                    covered = 1 if cnt > 0 else 0
                rows.append(HandlerCoverageRow(
                    suite=suite,
                    handler=name,
                    file=file_path,
                    covered=covered,
                    total=total,
                    basis="llvm-cov",
                    branch_hits=tuple(branch_hits),
                ))
        else:
            for fobj in entry.get("files") or []:
                if not isinstance(fobj, Mapping):
                    continue
                fname = str(fobj.get("filename") or "unknown")
                summary = fobj.get("summary") or {}
                branches = summary.get("branches") or summary.get("regions") or summary.get("lines") or {}
                covered = int(branches.get("covered") or 0)
                total = int(branches.get("count") or 0)
                rows.append(HandlerCoverageRow(
                    suite=suite,
                    handler=Path(fname).name,
                    file=fname,
                    covered=covered,
                    total=total,
                    basis="llvm-cov",
                ))
    return MultiSubstrateCoverage(tool="llvm-cov", rows=rows)


def parse_coverage_py_json(raw: str | Mapping[str, Any], *, suite: str = "coverage.py") -> MultiSubstrateCoverage:
    """Parse ``coverage.py`` JSON report (``coverage json``)."""
    data = json.loads(raw) if isinstance(raw, str) else dict(raw)
    files = data.get("files") or {}
    rows: list[HandlerCoverageRow] = []
    for fpath, fdata in sorted(files.items()):
        if not isinstance(fdata, Mapping):
            continue
        summary = fdata.get("summary") or {}
        # Prefer branch counts if measured, otherwise statement counts
        num_branches = int(summary.get("num_branches") or 0)
        if num_branches > 0:
            covered = int(summary.get("covered_branches") or 0)
            total = num_branches
        else:
            covered = int(summary.get("covered_lines") or len(fdata.get("executed_lines") or []))
            missing = int(summary.get("missing_lines") or len(fdata.get("missing_lines") or []))
            total = int(summary.get("num_statements") or (covered + missing))
        branch_hits = [
            {"line": int(ln), "hits": 1} for ln in (fdata.get("executed_lines") or [])
        ] + [
            {"line": int(ln), "hits": 0} for ln in (fdata.get("missing_lines") or [])
        ]
        rows.append(HandlerCoverageRow(
            suite=suite,
            handler=Path(fpath).stem,
            file=str(fpath),
            covered=covered,
            total=total,
            basis="coverage.py",
            branch_hits=tuple(sorted(branch_hits, key=lambda b: b["line"])),
        ))
    return MultiSubstrateCoverage(tool="coverage.py", rows=rows)


def parse_jacoco_xml(raw: str, *, suite: str = "jacoco") -> MultiSubstrateCoverage:
    """Parse Java ``JaCoCo`` XML report."""
    root = ET.fromstring(raw)
    rows: list[HandlerCoverageRow] = []
    for pkg in root.findall(".//package"):
        pkg_name = pkg.attrib.get("name", "")
        for cls in pkg.findall("class"):
            cls_name = cls.attrib.get("name", "")
            src_file = cls.attrib.get("sourcefilename", f"{cls_name}.java")
            file_path = f"{pkg_name}/{src_file}" if pkg_name else src_file
            methods = cls.findall("method")
            if methods:
                for meth in methods:
                    mname = f"{cls_name.rsplit('/', 1)[-1]}.{meth.attrib.get('name', 'unknown')}"
                    counters = {c.attrib.get("type", ""): c for c in meth.findall("counter")}
                    chosen = next(
                        (
                            counters[k]
                            for k in ("BRANCH", "LINE", "INSTRUCTION")
                            if k in counters
                        ),
                        None,
                    )
                    if chosen is None:
                        continue
                    missed = int(chosen.attrib.get("missed", "0"))
                    covered = int(chosen.attrib.get("covered", "0"))
                    rows.append(HandlerCoverageRow(
                        suite=suite,
                        handler=mname,
                        file=file_path,
                        covered=covered,
                        total=covered + missed,
                        basis="jacoco",
                    ))
            else:
                counters = {c.attrib.get("type", ""): c for c in cls.findall("counter")}
                chosen = next(
                    (counters[k] for k in ("BRANCH", "LINE") if k in counters),
                    None,
                )
                if chosen is not None:
                    missed = int(chosen.attrib.get("missed", "0"))
                    covered = int(chosen.attrib.get("covered", "0"))
                    rows.append(HandlerCoverageRow(
                        suite=suite,
                        handler=cls_name.rsplit("/", 1)[-1],
                        file=file_path,
                        covered=covered,
                        total=covered + missed,
                        basis="jacoco",
                    ))
    return MultiSubstrateCoverage(tool="jacoco", rows=rows)


def grade_multi_substrate_coverage(
    coverage: MultiSubstrateCoverage,
    *,
    floor: float = MIN_NON_REVERTING,
) -> dict[str, Any]:
    """Grade coverage against the ``LOW_COVERAGE_HANDLER`` floor."""
    handlers: list[dict[str, Any]] = []
    by_suite: dict[str, list[HandlerCoverageRow]] = {}
    for row in coverage.rows:
        by_suite.setdefault(row.suite, []).append(row)
        low = row.rate < floor
        handlers.append({
            "campaign": row.suite,
            "handler": row.handler,
            "file": row.file,
            "covered": row.covered,
            "total": row.total,
            "rate": round(row.rate, 4),
            "basis": row.basis,
            "flag": LOW_COVERAGE_HANDLER if low else "",
        })

    vacuous: list[str] = []
    for suite_name, srows in sorted(by_suite.items()):
        tot_weight = sum((r.total_calls or r.total) for r in srows)
        committed = sum((r.total_calls or r.total) * r.rate for r in srows)
        if tot_weight > 0 and (committed / tot_weight) < floor:
            vacuous.append(suite_name)

    low_rows = [h for h in handlers if h["flag"] == LOW_COVERAGE_HANDLER]
    status = (
        NOT_MEASURED
        if not handlers
        else FAIL
        if vacuous
        else PARTIAL
        if low_rows
        else PASS
    )
    return {
        "schema": "basanos.p5-handler-coverage/v1",
        "tool": coverage.tool,
        "status": status,
        "floor": floor,
        "handlers": handlers,
        "lowCoverage": [f"{h['campaign']}:{h['handler']}" for h in low_rows],
        "vacuousCampaigns": vacuous,
    }


# ── Z3 / Logos Guard Witness Synthesis & Blocker Diagnosis (BASANOS-239) ─────


_MAGIC_BYTES_RE = re.compile(
    r"""(?:b["'](?P<bstr>[^"']{2,16})["']|0x(?P<hex>[0-9a-fA-F]{4,16}))"""
)
_LEN_GUARD_RE = re.compile(r"len\s*\([^)]*\)\s*(?P<op><|<=|>=|>|==|!=)\s*(?P<n>\d+)")
_CRC_GUARD_RE = re.compile(r"\b(crc32|crc_32|zlib\.crc32|binascii\.crc32|checksum)\b", re.IGNORECASE)
_VERSION_EQ_RE = re.compile(
    r"(?:version|ver|buf\[(?P<idx>\d+)\]|header\[(?P<hidx>\d+)\])\s*(?:!=|==)\s*(?P<val>0x[0-9a-fA-F]+|\d+)"
)


def synthesize_guard_witness(
    *,
    magic_bytes: bytes = b"",
    min_length: int = 0,
    byte_constraints: Sequence[Mapping[str, Any]] = (),
    int_constraints: Sequence[Mapping[str, Any]] = (),
    crc32_tail: bool = False,
    crc32_endian: str = "big",
    xor_checksum_tail: bool = False,
) -> dict[str, Any]:
    """Synthesize a concrete guard-satisfying seed using Z3 (``Logos`` witness solver).

    Supports:
    - Magic header byte prefixes (``magic_bytes``)
    - Minimum payload length (``min_length``)
    - Arbitrary per-byte equality/range constraints (``byte_constraints``:
      ``{offset, op, value}``)
    - Arbitrary integer constraints (``int_constraints``: ``{name, op, value}``)
    - Trailing CRC32 (4-byte big/little endian) or 1-byte XOR checksum guards
    """
    checksum_len = 4 if crc32_tail else (1 if xor_checksum_tail else 0)
    payload_len = max(
        min_length - checksum_len,
        len(magic_bytes),
        max((int(c["offset"]) + 1 for c in byte_constraints), default=0),
        4 if crc32_tail else 1,
    )
    total_len = payload_len + checksum_len

    solved_ints: dict[str, int] = {}
    body_bytes: bytearray

    if _Z3_AVAILABLE:
        solver = z3.Solver()
        bvars = [z3.BitVec(f"b_{i}", 8) for i in range(payload_len)]
        for i, mb in enumerate(magic_bytes):
            if i < payload_len:
                solver.add(bvars[i] == mb)
        for c in byte_constraints:
            off = int(c["offset"])
            val = int(c["value"]) & 0xFF
            op = str(c.get("op") or "==")
            if 0 <= off < payload_len:
                if op == "==":
                    solver.add(bvars[off] == val)
                elif op == "!=":
                    solver.add(bvars[off] != val)
                elif op == ">=":
                    solver.add(z3.UGE(bvars[off], val))
                elif op == ">":
                    solver.add(z3.UGT(bvars[off], val))
                elif op == "<=":
                    solver.add(z3.ULE(bvars[off], val))
                elif op == "<":
                    solver.add(z3.ULT(bvars[off], val))

        ivars: dict[str, Any] = {}
        for ic in int_constraints:
            name = str(ic.get("name") or "x")
            iv = ivars.setdefault(name, z3.Int(name))
            op = str(ic.get("op") or "==")
            val = int(ic["value"])
            if op == "==":
                solver.add(iv == val)
            elif op == "!=":
                solver.add(iv != val)
            elif op == ">=":
                solver.add(iv >= val)
            elif op == ">":
                solver.add(iv > val)
            elif op == "<=":
                solver.add(iv <= val)
            elif op == "<":
                solver.add(iv < val)

        if solver.check() != z3.sat:
            return {
                "sat": False,
                "solverBackend": "logos-z3",
                "seedBytes": b"",
                "seedHex": "",
                "reason": "guard constraints are unsatisfiable",
            }
        model = solver.model()
        body_bytes = bytearray(
            model.eval(bv, model_completion=True).as_long() & 0xFF for bv in bvars
        )
        for name, iv in ivars.items():
            solved_ints[name] = model.eval(iv, model_completion=True).as_long()
        backend = "logos-z3"
    else:
        body_bytes = bytearray(payload_len)
        for i, mb in enumerate(magic_bytes):
            if i < payload_len:
                body_bytes[i] = mb
        for c in byte_constraints:
            off = int(c["offset"])
            val = int(c["value"]) & 0xFF
            op = str(c.get("op") or "==")
            if 0 <= off < payload_len:
                if op == "==":
                    body_bytes[off] = val
                elif op == ">=":
                    body_bytes[off] = max(body_bytes[off], val)
                elif op == ">":
                    body_bytes[off] = min(255, max(body_bytes[off], val + 1))
                elif op == "!=" and body_bytes[off] == val:
                    body_bytes[off] = (val + 1) & 0xFF
        backend = "deterministic-fallback"

    if crc32_tail:
        crc = binascii.crc32(bytes(body_bytes)) & 0xFFFFFFFF
        tail = struct.pack(">I" if crc32_endian == "big" else "<I", crc)
        full = bytes(body_bytes) + tail
    elif xor_checksum_tail:
        acc = 0
        for b in body_bytes:
            acc ^= b
        full = bytes(body_bytes) + bytes([acc])
    else:
        full = bytes(body_bytes)

    return {
        "sat": True,
        "solverBackend": backend,
        "seedBytes": full,
        "seedHex": full.hex(),
        "length": len(full),
        "expectedMinLength": total_len,
        "solvedIntegers": solved_ints,
    }


def _extract_guard_constraints_from_source(source_text: str, focus_lines: Sequence[int]) -> dict[str, Any]:
    """Parse magic-header, length, version, and CRC32 guard constraints from target source."""
    lines = source_text.splitlines()
    window_lines = sorted({
        ln
        for fl in focus_lines
        for ln in range(max(1, fl - 3), min(len(lines), fl + 5) + 1)
    }) or list(range(1, len(lines) + 1))
    window_text = "\n".join(lines[i - 1] for i in window_lines)

    magic = b""
    m_magic = _MAGIC_BYTES_RE.search(window_text)
    if m_magic:
        if m_magic.group("bstr"):
            magic = m_magic.group("bstr").encode("latin-1", errors="ignore")
        elif m_magic.group("hex"):
            hex_str = m_magic.group("hex")
            if len(hex_str) % 2 == 1:
                hex_str = "0" + hex_str
            magic = bytes.fromhex(hex_str)

    min_len = 0
    for m_len in _LEN_GUARD_RE.finditer(window_text):
        op = m_len.group("op")
        n = int(m_len.group("n"))
        if op in ("<", ">="):
            min_len = max(min_len, n)
        elif op in ("<=", ">"):
            min_len = max(min_len, n + 1)
        elif op == "==":
            min_len = max(min_len, n)

    byte_constraints: list[dict[str, Any]] = []
    for m_ver in _VERSION_EQ_RE.finditer(window_text):
        idx_raw = m_ver.group("idx") or m_ver.group("hidx")
        if idx_raw is not None:
            val_raw = m_ver.group("val")
            val = int(val_raw, 16) if val_raw.startswith("0x") else int(val_raw)
            byte_constraints.append({"offset": int(idx_raw), "op": "==", "value": val})

    has_crc32 = bool(_CRC_GUARD_RE.search(window_text))
    crc_endian = "little" if "<I" in window_text or "little" in window_text.lower() else "big"

    return {
        "magic_bytes": magic,
        "min_length": min_len,
        "byte_constraints": byte_constraints,
        "crc32_tail": has_crc32,
        "crc32_endian": crc_endian,
    }


def coverage_blocker_diagnose(
    *,
    handler: str,
    source_text: str,
    branch_histogram: Sequence[Mapping[str, Any]],
    source_path: str = "<target>",
    total_inputs: int = 0,
    rejected_inputs: int = 0,
    floor: float = MIN_NON_REVERTING,
    synthesize_seed: bool = True,
) -> dict[str, Any]:
    """Pinpoint the dominant rejecting guard line & optionally synthesize a Z3 seed witness.

    Each element of *branch_histogram* has:
    ``{line: int, predicate?: str, passCount: int, rejectCount: int}``.
    """
    lines = source_text.splitlines()
    ranked: list[dict[str, Any]] = []
    for entry in branch_histogram:
        line_no = int(entry.get("line") or 0)
        rej = int(entry.get("rejectCount") or 0)
        passed = int(entry.get("passCount") or 0)
        tot = rej + passed
        rej_rate = round(rej / tot, 4) if tot > 0 else 0.0
        src_line = lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else ""
        ranked.append({
            "line": line_no,
            "predicate": str(entry.get("predicate") or src_line),
            "passCount": passed,
            "rejectCount": rej,
            "rejectionRate": rej_rate,
        })

    ranked.sort(key=lambda r: (-r["rejectCount"], -r["rejectionRate"], r["line"]))
    dominant: dict[str, Any] = ranked[0] if ranked else {
        "line": 0,
        "predicate": "",
        "passCount": 0,
        "rejectCount": 0,
        "rejectionRate": 0.0,
    }

    eff_total = total_inputs or sum(int(r["passCount"]) + int(r["rejectCount"]) for r in ranked[:1])
    eff_rejected = rejected_inputs or int(dominant["rejectCount"])
    non_rej_rate = round(max(0.0, 1.0 - (eff_rejected / eff_total)), 4) if eff_total else 0.0
    flagged = non_rej_rate < floor

    focus_lines = [int(r["line"]) for r in ranked if int(r["rejectCount"]) > 0]
    extracted = _extract_guard_constraints_from_source(source_text, focus_lines)
    witness = (
        synthesize_guard_witness(
            magic_bytes=extracted["magic_bytes"],
            min_length=extracted["min_length"],
            byte_constraints=extracted["byte_constraints"],
            crc32_tail=extracted["crc32_tail"],
            crc32_endian=extracted["crc32_endian"],
        )
        if synthesize_seed
        else None
    )

    dom_line = int(dominant["line"])
    snippet_start = max(1, dom_line - 2) if dom_line else 1
    snippet_end = min(len(lines), dom_line + 2) if dom_line else min(len(lines), 10)
    raw_snippet = "\n".join(
        f"{ln}: {lines[ln - 1]}" for ln in range(snippet_start, snippet_end + 1)
    )

    return {
        "schema": "basanos.p5-coverage-blocker-diagnose/v1",
        "handler": handler,
        "file": source_path,
        "flag": LOW_COVERAGE_HANDLER if flagged else "",
        "floor": floor,
        "nonRevertingRate": non_rej_rate,
        "dominantBlocker": dominant,
        "branchHitHistogram": ranked,
        "extractedConstraints": {
            "magicHex": extracted["magic_bytes"].hex(),
            "minLength": extracted["min_length"],
            "byteConstraints": extracted["byte_constraints"],
            "crc32Tail": extracted["crc32_tail"],
            "crc32Endian": extracted["crc32_endian"],
        },
        "witness": {
            "sat": witness["sat"],
            "solverBackend": witness["solverBackend"],
            "seedHex": witness["seedHex"],
            "length": witness.get("length", 0),
        } if witness else None,
        "seedBytes": witness["seedBytes"] if witness and witness["sat"] else b"",
        "snippet": wrap_untrusted_code(raw_snippet, source=f"{source_path}:{snippet_start}-{snippet_end}"),
    }
