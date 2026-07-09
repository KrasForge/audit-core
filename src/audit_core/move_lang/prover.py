"""Formal verification for Move (Aptos / Sui): the Move Prover p5 layer.

Where :mod:`audit_core.move_lang.dynamic.prover` scaffolds specs from a
package's public functions and runs the *dynamic* prover path, this module is
the **invariant-driven** formal layer: it consumes the p2 threat-model
invariants (:mod:`audit_core.move_lang.threat_model`) — resource conservation,
Coin / Balance value conservation, ``acquires`` correctness, capability
non-leak, and Sui object-ownership integrity — and emits a Move ``spec`` scaffold
(``requires`` / ``aborts_if`` / ``ensures`` blocks with ``// TODO`` fill-ins) so
each invariant can be discharged by ``move prove``.

:func:`run_prover` writes the scaffold under ``<out>/prover/`` and wraps the
``move prove`` toolchain with graceful degradation: when the binary is absent it
returns ``{"available": false, ...}`` (detected via :func:`shutil.which`) rather
than failing, and always writes a ``move-prover.json`` result payload. The
output parser is exercised directly so a violated property is reported even when
the toolchain is not installed.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from audit_core.move_lang.findings import Finding
from audit_core.move_lang.threat_model import run_threat_model
from audit_core.move_lang.toolspec import ToolSpec, register_tool
from audit_core.runner import run

_DETECTOR = "move.prover"
_BINARY = "move"
_SPEC_FILE = "specs.spec.move"

register_tool(ToolSpec(
    name="move-prove",
    binary=_BINARY,
    purpose="Invariant-driven formal verification of Move specs (move prove)",
    install_hint="install the Move CLI with the Move Prover backend (boogie, z3)",
))

# Move Prover failure lines and success markers.
_ERROR = re.compile(
    r"error:\s*(.+?(?:does not (?:hold|verify)|abort[^\n]*|unsatisfied)[^\n]*)"
)
_LOC = re.compile(r"[┌│└]?\s*[-]{0,2}\s*(?P<file>[\w./]+\.move):(?P<line>\d+)")
_SUCCESS = re.compile(r"(?i)verification successful|proved \d+|no errors|Success")


# ── per-invariant spec templates ───────────────────────────────────────────


class _SpecTemplate:
    """The ``requires`` / ``aborts_if`` / ``ensures`` TODO sketch for one family."""

    def __init__(self, requires: str, aborts_if: str, ensures: str) -> None:
        self.requires = requires
        self.aborts_if = aborts_if
        self.ensures = ensures


_DEFAULT_TEMPLATE = _SpecTemplate(
    requires="<pre-condition the invariant assumes>",
    aborts_if="<condition under which the invariant would be violated>",
    ensures="<post-condition that states the invariant holds>",
)

_TEMPLATES: dict[str, _SpecTemplate] = {
    "resource-conservation": _SpecTemplate(
        requires="exists<R>(addr) reflects the intended pre-state of the resource",
        aborts_if="borrow / move_from is reached while exists<R>(addr) == false",
        ensures="the resource is neither implicitly copied nor dropped: its "
        "exists<R>(addr) lifecycle matches move / store / destroy exactly once",
    ),
    "acquires-correctness": _SpecTemplate(
        requires="the function's acquires set declares every global<R> it reads",
        aborts_if="borrow_global<R> / move_from<R> runs without R present",
        ensures="no global storage is read or borrowed outside the declared "
        "acquires clause",
    ),
    "coin-balance-conservation": _SpecTemplate(
        requires="old_total == sum of Coin / Balance value before the operation",
        aborts_if="the withdrawn / burned amount exceeds the available value",
        ensures="coin::value(result) + remaining == old_total: value is conserved "
        "across mint / burn / deposit / withdraw (never leaked or double-counted)",
    ),
    "capability-non-leak": _SpecTemplate(
        requires="the caller already holds the capability (no public accessor "
        "returns or exposes it)",
        aborts_if="an unauthorized caller reaches the capability-gated path",
        ensures="the capability is not returned to, nor stored where it is "
        "obtainable by, an untrusted caller",
    ),
    "sui-object-ownership-integrity": _SpecTemplate(
        requires="the object's ownership (owned / shared / immutable) matches the "
        "intended policy",
        aborts_if="a shared object carrying store is wrapped or public_transfer'd "
        "out of its policy",
        ensures="object ownership transitions stay within the declared policy",
    ),
}


def _schema_name(inv_id: str) -> str:
    """CamelCase Move spec-schema name from an invariant id (``a-b`` -> ``AB``)."""
    parts = re.split(r"[^0-9a-zA-Z]+", inv_id)
    name = "".join(p[:1].upper() + p[1:] for p in parts if p)
    return name or "Invariant"


def _evidence_lines(evidence: object) -> list[str]:
    """Render an invariant's ``evidence`` map into ``// Evidence: k = [...]`` lines."""
    if not isinstance(evidence, dict) or not evidence:
        return []
    out: list[str] = []
    for key, value in evidence.items():
        if isinstance(value, list):
            rendered = ", ".join(_flatten(v) for v in value) or "(none found)"
        else:
            rendered = _flatten(value)
        out.append(f"    // Evidence: {key} = [{rendered}]")
    return out


def _flatten(value: object) -> str:
    """Best-effort one-line rendering of an evidence entry."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{k}: {_flatten(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(_flatten(v) for v in value) + "]"
    return str(value)


def generate_specs(invariants: list[dict]) -> str:
    """Emit a Move ``spec`` scaffold (one ``spec schema`` per p2 invariant).

    Each schema carries the invariant statement / evidence as comments and
    ``// requires`` / ``// aborts_if`` / ``// ensures`` TODO fill-ins tailored to
    the invariant family (resource conservation, Coin / Balance conservation,
    ``acquires`` correctness, capability non-leak, Sui object ownership).
    """
    lines = [
        "// Move Prover spec scaffold generated by audit-core (p5, invariant-driven).",
        "// One `spec schema` per p2 threat-model invariant. Fill in the",
        "// requires / aborts_if / ensures clauses, bind each schema to the",
        "// concrete module functions, then run `move prove`.",
        "",
        "spec <MODULE> {",
        "    // TODO: replace <MODULE> with the target module (e.g. 0xADDR::bank).",
    ]
    for inv in invariants:
        if not isinstance(inv, dict):
            continue
        inv_id = str(inv.get("id", "invariant"))
        category = inv.get("category", {})
        cat_id = category.get("id", "") if isinstance(category, dict) else str(category)
        chain = str(inv.get("chain", "both"))
        statement = " ".join(str(inv.get("statement", "")).split())
        tmpl = _TEMPLATES.get(inv_id, _DEFAULT_TEMPLATE)

        lines.append("")
        header = f"    // ── {inv_id}"
        if cat_id:
            header += f" [{cat_id}]"
        header += f" ({chain}) ─────────────────────────"
        lines.append(header)
        if statement:
            lines.append(f"    // {statement}")
        lines.extend(_evidence_lines(inv.get("evidence")))
        lines.append(f"    spec schema {_schema_name(inv_id)} {{")
        lines.append(f"        // requires {tmpl.requires};  // TODO")
        lines.append(f"        // aborts_if {tmpl.aborts_if};  // TODO")
        lines.append(f"        // ensures {tmpl.ensures};  // TODO")
        lines.append("    }")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


# ── prover output parsing ──────────────────────────────────────────────────


def parse_prover_output(text: str) -> dict:
    """Return ``{proven: bool, violations: [{message, file, line}]}``."""
    violations: list[dict] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = _ERROR.search(line)
        if not m:
            continue
        loc = {"file": "", "line": 0}
        for j in range(i, min(i + 4, len(lines))):
            lm = _LOC.search(lines[j])
            if lm:
                loc = {"file": lm.group("file"), "line": int(lm.group("line"))}
                break
        violations.append({"message": m.group(1).strip(), **loc})
    proven = bool(_SUCCESS.search(text)) and not violations
    return {"proven": proven, "violations": violations}


def _to_findings(violations: list[dict]) -> list[dict]:
    return [
        Finding(
            detector=_DETECTOR,
            category="economic-invariant",
            severity="high",
            confidence=0.85,
            message=f"prover: {v['message']}",
            file=v.get("file", ""),
            line=int(v.get("line", 0) or 0),
        ).to_dict()
        for v in violations
    ]


def _invariant_summary(invariants: list[dict]) -> list[dict]:
    out: list[dict] = []
    for inv in invariants:
        if not isinstance(inv, dict):
            continue
        category = inv.get("category", {})
        cat_id = category.get("id", "") if isinstance(category, dict) else str(category)
        out.append({
            "id": str(inv.get("id", "invariant")),
            "category": cat_id,
            "chain": str(inv.get("chain", "both")),
            "schema": _schema_name(str(inv.get("id", "invariant"))),
            "specGenerated": True,
        })
    return out


def run_prover(
    program_dir: Path,
    *,
    invariants: list[dict] | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    timeout: int = 900,
) -> dict:
    """Generate the invariant-driven spec scaffold and (best-effort) run the prover.

    *invariants* defaults to the package's p2 threat-model invariants (regenerated
    via :func:`run_threat_model` when omitted). The spec scaffold is written under
    ``<output_dir>/prover/`` and the ``move-prover.json`` payload under
    ``<output_dir>/`` when *output_dir* is given. The prover is wrapped with
    graceful degradation: a missing ``move`` binary yields ``available: false``
    (never an exception).
    """
    program_dir = Path(program_dir).resolve()
    if invariants is None:
        invariants = run_threat_model(program_dir).get("invariants", [])

    specs = generate_specs(invariants)
    spec_rel = f"prover/{_SPEC_FILE}"
    if output_dir is not None:
        prover_dir = (Path(output_dir) / "prover").resolve()
        prover_dir.mkdir(parents=True, exist_ok=True)
        (prover_dir / _SPEC_FILE).write_text(specs)

    result: dict = {
        "protocol": program_dir.name,
        "framework": "move",
        "tool": "move prove",
        "available": shutil.which(_BINARY) is not None,
        "ran": False,
        "ok": False,
        "skippedReason": "",
        "proven": False,
        "invariants": _invariant_summary(invariants),
        "specPath": spec_rel,
        "findings": [],
        "counts": {"total": len(invariants), "proven": 0, "violated": 0},
        "notes": "",
    }

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
    elif not result["available"]:
        result["skippedReason"] = f"{_BINARY} (Move Prover) not found on PATH"
    else:
        proc = run([_BINARY, "prove"], cwd=program_dir, timeout=timeout)
        parsed = parse_prover_output((proc.stdout or "") + "\n" + (proc.stderr or ""))
        result["ran"] = True
        result["proven"] = parsed["proven"]
        result["ok"] = proc.returncode == 0 and not parsed["violations"]
        result["findings"] = _to_findings(parsed["violations"])
        violated = len(parsed["violations"])
        result["counts"]["violated"] = violated
        result["counts"]["proven"] = (
            len(invariants) - violated if parsed["proven"] else 0
        )

    if output_dir is not None:
        out_path = (Path(output_dir) / "move-prover.json").resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2))

    return result
