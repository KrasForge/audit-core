"""Quint/TLA+ integration seam — a spec driver under graceful degradation (#2082).

The spine of the design-level model-checking track: run ``quint`` (or Apalache /
TLC) on a spec, parse pass/violation + counterexample, and fold the result into
the pipeline — and **no-op with a reason when the tool is absent**, per the
framework's contract. Nothing downstream shells out to the checker directly; the
children (#2083–#2089) build specs and consume :class:`ModelCheckResult`, so the
"is the binary present?" seam lives in one place.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.runner import run, which

_QUINT = "quint"
_APALACHE = "apalache-mc"
_TLC = "tlc"


def quint_available() -> bool:
    return bool(which(_QUINT))


def checker_available() -> bool:
    """Whether any supported model checker is on PATH."""
    return any(which(b) for b in (_QUINT, _APALACHE, _TLC))


def available_checker() -> str | None:
    for b in (_QUINT, _APALACHE, _TLC):
        if which(b):
            return b
    return None


@dataclass(frozen=True, slots=True)
class ModelCheckResult:
    """The outcome of checking one temporal property of a spec."""

    tool: str
    status: str  # holds | violated | skipped | error
    invariant: str = ""
    counterexample: tuple[dict, ...] = field(default_factory=tuple)
    skipped_reason: str = ""

    @property
    def holds(self) -> bool:
        return self.status == "holds"

    @property
    def violated(self) -> bool:
        return self.status == "violated"

    def to_dict(self) -> dict:
        d: dict = {"tool": self.tool, "status": self.status, "invariant": self.invariant}
        if self.status == "violated":
            d["counterexample"] = [dict(s) for s in self.counterexample]
        if self.skipped_reason:
            d["skippedReason"] = self.skipped_reason
        return d


# A state line in a Quint/Apalache counterexample trace, e.g. `s: "paused"`.
_STATE_RE = re.compile(r"^\s*(\w+)\s*[:=]\s*(.+?)\s*$")


def parse_quint_output(text: str) -> tuple[str, tuple[dict, ...]]:
    """Parse a checker's stdout into (status, counterexample trace).

    Recognises quint's ``[ok]`` / ``[violation]`` markers and an Apalache-style
    ``State N: {...}`` trace. Robust to the exact tool: any "violation"/"error"
    marker with a trace is a violated property.
    """
    low = text.lower()
    if "[ok]" in low or "no violation" in low or "invariant holds" in low:
        return "holds", ()
    if "[violation]" in low or "invariant violated" in low or "counterexample" in low:
        trace: list[dict] = []
        current: dict | None = None
        for line in text.splitlines():
            if re.match(r"\s*State\s+\d+", line) or line.strip().startswith("- action"):
                current = {}
                trace.append(current)
                continue
            m = _STATE_RE.match(line)
            if m and current is not None:
                current[m.group(1)] = m.group(2)
        return "violated", tuple(trace)
    return "error", ()


def run_check(
    spec_path: str,
    invariant: str,
    *,
    skip_tools: bool = False,
    timeout: int = 300,
) -> ModelCheckResult:
    """Run the model checker on *spec_path* for *invariant*, degrading gracefully."""
    tool = available_checker()
    if skip_tools:
        return ModelCheckResult("none", "skipped", invariant,
                                skipped_reason="skipped (--skip-tools)")
    if tool is None:
        return ModelCheckResult(
            "none", "skipped", invariant,
            skipped_reason="no model checker (quint / apalache-mc / tlc) on PATH",
        )
    argv = [tool, "verify", "--invariant", invariant, spec_path]  # pragma: no cover
    proc = run(argv, cwd=Path(spec_path).resolve().parent, timeout=timeout)  # pragma: no cover
    status, trace = parse_quint_output((proc.stdout or "") + "\n" + (proc.stderr or ""))  # pragma: no cover
    return ModelCheckResult(tool, status, invariant, trace)  # pragma: no cover
