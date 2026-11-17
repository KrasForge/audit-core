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

#: The step bound passed to a bounded checker. `quint verify` (and Apalache
#: under it) explores only this many steps, so its "holds" means "no violation
#: within N steps", not a proof. It is passed explicitly, rather than left to
#: the tool's own default, so the bound recorded on the result is the one the
#: checker actually used.
DEFAULT_MAX_STEPS = 10

#: Checkers whose "holds" is bounded by :data:`DEFAULT_MAX_STEPS`. TLC explores
#: the full (finite) state space, so its verdict carries no step bound.
_BOUNDED = frozenset({_QUINT, _APALACHE})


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
    #: The step bound a bounded checker explored (0 = unbounded / not run).
    #: This used to be absent, so a bounded `quint verify` pass read as
    #: `holds` with nothing to say it covered only the first N steps; a reader
    #: (and `mine_verified`, which seeds p5 from it) took it as a proof.
    max_steps: int = 0

    @property
    def bounded(self) -> bool:
        """Whether a ``holds`` verdict is only up to :attr:`max_steps` steps."""
        return self.status == "holds" and self.max_steps > 0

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
        if self.bounded:
            d["bounded"] = True
            d["maxSteps"] = self.max_steps
        return d


# A state line in a Quint/Apalache counterexample trace, e.g. `s: "paused"`.
_STATE_RE = re.compile(r"^\s*(\w+)\s*[:=]\s*(.+?)\s*,?\s*$")

# The header that opens one trace step. Apalache writes `State 0:`; Quint writes
# `[State 0]`, usually with the whole state record on the same line. This used
# to match only the bare `State N` form, so every Quint violation -- and quint is
# the checker `available_checker` prefers -- came back `violated` with an EMPTY
# trace, and the p6 scenario built from it had zero steps.
_STEP_RE = re.compile(r"^\s*\[?\s*State\s+\d+\s*\]?\s*:?\s*(.*)$")

# A checker status line (`[violation] Found an issue`, `[ok] ...`). It ends the
# step before it: Quint prints the verdict AFTER the trace, so without this a
# trailing `error: ...` line was folded into the last state as a field.
_MARKER_RE = re.compile(r"^\s*\[(?:violation|ok|error)\]", re.IGNORECASE)


def _split_top_level(text: str) -> list[str]:
    """Split a record body on commas that are not nested in brackets or quotes.

    A Quint value can itself hold commas (`Map("a" -> 1, "b" -> 2)`), so a plain
    `split(",")` would cut one field into several.
    """
    parts: list[str] = []
    depth = 0
    quoted = False
    start = 0
    for i, ch in enumerate(text):
        if ch == '"' and (i == 0 or text[i - 1] != "\\"):
            quoted = not quoted
        elif quoted:
            continue
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return [p for p in (x.strip() for x in parts) if p]


def _inline_record(rest: str) -> dict:
    """The fields of a one-line `{ k: v, ... }` record (``{}`` when there is none)."""
    body = rest.strip()
    if not (body.startswith("{") and body.endswith("}")):
        return {}
    fields: dict = {}
    for part in _split_top_level(body[1:-1]):
        m = _STATE_RE.match(part)
        if m:
            fields[m.group(1)] = m.group(2)
    return fields


def parse_quint_output(text: str) -> tuple[str, tuple[dict, ...]]:
    """Parse a checker's stdout into (status, counterexample trace).

    Recognises quint's ``[ok]`` / ``[violation]`` markers, Quint's
    ``[State N] { k: v, ... }`` trace (inline or pretty-printed over several
    lines) and an Apalache-style ``State N:`` trace. Robust to the exact tool:
    any "violation"/"error" marker with a trace is a violated property.
    """
    low = text.lower()
    if "[ok]" in low or "no violation" in low or "invariant holds" in low:
        return "holds", ()
    if "[violation]" in low or "invariant violated" in low or "counterexample" in low:
        trace: list[dict] = []
        current: dict | None = None
        for line in text.splitlines():
            step = _STEP_RE.match(line)
            if step or line.strip().startswith("- action"):
                current = _inline_record(step.group(1)) if step else {}
                trace.append(current)
                continue
            if _MARKER_RE.match(line):
                current = None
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
    max_steps: int = DEFAULT_MAX_STEPS,
) -> ModelCheckResult:
    """Run the model checker on *spec_path* for *invariant*, degrading gracefully.

    A bounded checker's ``holds`` carries *max_steps* on the result, so it is
    reported as "no violation within N steps" rather than as a proof.
    """
    tool = available_checker()
    if skip_tools:
        return ModelCheckResult("none", "skipped", invariant,
                                skipped_reason="skipped (--skip-tools)")
    if tool is None:
        return ModelCheckResult(
            "none", "skipped", invariant,
            skipped_reason="no model checker (quint / apalache-mc / tlc) on PATH",
        )
    argv = [tool, "verify", "--invariant", invariant]  # pragma: no cover
    if tool == _QUINT:  # pragma: no cover
        argv += ["--max-steps", str(max_steps)]
    argv.append(spec_path)  # pragma: no cover
    proc = run(argv, cwd=Path(spec_path).resolve().parent, timeout=timeout)  # pragma: no cover
    status, trace = parse_quint_output((proc.stdout or "") + "\n" + (proc.stderr or ""))  # pragma: no cover
    return ModelCheckResult(  # pragma: no cover
        tool, status, invariant, trace,
        max_steps=max_steps if tool in _BOUNDED else 0)
