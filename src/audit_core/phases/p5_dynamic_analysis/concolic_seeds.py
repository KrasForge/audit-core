"""Phase 5B.9 — solve past the fuzzer's coverage wall, and seed the next round.

The Foundry invariant fuzzer stalls at a branch guarded by a hard-to-hit
condition: a magic value, a tight equality, a bound it will not stumble onto.
The code behind it stays unexercised and the campaign still reports "no
violations", which is "unreached" wearing the costume of "safe".
``concolic.py`` (#2112) modelled the fuzz-then-solve loop that crosses those
walls and was imported by nothing. (#3367)

This orchestrator supplies the two inputs the loop needs:

* **the constraints** — the guards of functions the pipeline reports as never
  reached. A guard is read straight out of the source (``require`` / ``if`` on
  one input parameter), so a solved witness is an input to the real function
  rather than to a model of it.

  That list used to be taken from ``p8_reporting/coverage.json`` alone. The
  coverage dashboard is a **phase 8** tool and this is a **phase 5** one, so in
  a correctly ordered run its artefact does not exist yet and this tool skipped
  every single time it was called. The dashboard measures nothing itself: it
  *reduces* ``p3_automated_triage/coverage-analysis.json`` and the p4 review
  workspace's coverage gaps, both of which are on disk before p5 opens. So the
  sources are tried in order (:data:`COVERAGE_SOURCES`) and the artefact records
  which one answered. (#3432)
* **the coverage history** — a plateau is by definition a fact about a series,
  and nothing else in the pipeline records one. So this tool records it, in its
  own artefact: each run appends a :class:`CoverageObservation` of the current
  unreached set. An observation is appended only when the upstream artefact has
  been re-written since the last run (``measurementId``, its name plus
  last-write time), which is what keeps "re-measured and unchanged" — a real
  plateau — distinct from "nobody re-measured", which is not a plateau at all.
  A history passed explicitly by the caller still wins.

  Until the series is long enough to decide, the run reports ``no-history`` and
  solves nothing. That is deliberately distinct from ``plateaued=False``: "the
  fuzzer is still making progress, keep fuzzing" and "nobody told us whether it
  is" are different states, and collapsing them would let a campaign that never
  plateaued look like one that did.

Every constraint outside the decidable interval fragment is reported for the
symbolic engine rather than dropped, and an empty interval is reported as a dead
branch — a guard no input can satisfy is a finding about the code, not a failure
of the solver.

Functional core / imperative shell: :func:`build_concolic_seeds` is pure and
:func:`run_concolic_seeds` does the I/O. The interval reduction is pure Python;
the Halmos path degrades with a ``skippedReason`` when the binary is absent.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.concolic import PathConstraint, fuzz_then_solve
from audit_core.models import (
    ConcolicSeeds,
    CoverageObservation,
    SolvedSeed,
    UnsolvedBranch,
)
from audit_core.runner import log

PHASE = "5B.9"

#: Producers whose artefact names the functions no test reached, preferred
#: first. `coverage-dashboard` is the richest, and it is also a PHASE 8 tool
#: while this is a phase 5 one — so requiring it made this tool skip on every
#: correctly ordered run. It measures nothing itself; it reduces the p3 and p4
#: artefacts below, which are already on disk when p5 opens. (#3432)
COVERAGE_SOURCES: tuple[tuple[str, str, str], ...] = (
    ("coverage-dashboard", "p8_reporting", "coverage.json"),
    ("coverage-analysis", "p3_automated_triage", "coverage-analysis.json"),
    ("review-workspace", "p4_manual_review", "review-workspace.json"),
)

#: `plateaued(patience=2)` needs more than `patience` entries to decide, so a
#: self-accumulated series is only usable from the fourth distinct measurement.
_MIN_SERIES = 3


@dataclass(frozen=True, slots=True)
class CoverageSource:
    """One artefact that can name the functions no test reached. (#3432)"""

    name: str
    payload: dict | None = None
    #: Identity of this measurement: the file, plus when it was last written.
    #: Re-reading a file nobody regenerated must not count as a fresh round.
    measurementId: str = ""

#: A guard on a single named parameter: `require(amount > 1000` /
#: `if (magic == 0x12345678`. The comparison operand must be a literal, because
#: a guard against another variable has no constant witness to solve for.
_GUARD_RE = re.compile(
    r"\b(?:require|if)\s*\(\s*(?P<var>[A-Za-z_]\w*)\s*"
    r"(?P<op>==|!=|>=|<=|>|<)\s*"
    r"(?P<lit>0x[0-9a-fA-F]+|\d[\d_]*(?:\s*\*\*\s*\d+)?)",
)

#: `contract.function` or bare `function`, as the coverage dashboard records it.
_QUALIFIED = re.compile(r"^(?:(?P<contract>\w+)\s*[.:]\s*)?(?P<function>\w+)")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _rows(payload: object, key: str) -> list:
    if not isinstance(payload, dict):
        return []
    value = payload.get(key)
    return list(value) if isinstance(value, list) else []


def uncovered_functions(coverage: dict | None) -> list[str]:
    """The functions an upstream artefact says no test reached. Pure.

    Every shape the three producers use is read: ``zeroCoverageFunctions`` is a
    flat list of names (the p8 dashboard and the p3 coverage analysis), and
    ``uncovered`` may hold either names or ``{function: ...}`` rows depending on
    which producer filled it. The p4 review workspace nests the same key under
    ``coverageGaps``, which is the shape the dashboard itself reduces. (#3432)
    """
    out: list[str] = []
    blocks: list[object] = [coverage]
    if isinstance(coverage, dict) and isinstance(coverage.get("coverageGaps"), dict):
        blocks.append(coverage["coverageGaps"])
    for block in blocks:
        for key in ("zeroCoverageFunctions", "uncovered"):
            for row in _rows(block, key):
                if isinstance(row, str) and row.strip():
                    out.append(row.strip())
                elif isinstance(row, dict):
                    name = row.get("function") or row.get("name") or ""
                    if name:
                        out.append(str(name))
    seen: set[str] = set()
    ordered: list[str] = []
    for name in out:
        if name not in seen:
            seen.add(name)
            ordered.append(name)
    return ordered


def resolve_uncovered(
    sources: Sequence[CoverageSource],
) -> tuple[list[str], CoverageSource | None]:
    """The first source that names an unreached function, and which it was. Pure.

    A source that is present but names nothing is NOT the answer: an empty
    ``zeroCoverageFunctions`` on a coverage run that never measured anything
    reads exactly like a fully covered target, so keep looking. (#3432)
    """
    for source in sources:
        functions = uncovered_functions(source.payload)
        if functions:
            return functions, source
    return [], None


def measurement_id(path: Path) -> str:
    """Identity of one measurement: which file, and when it was last written.

    Content is deliberately not hashed. Re-running the upstream producer over an
    unchanged target rewrites the same bytes, and that IS a fresh round — it is
    the observation that says coverage stopped growing. What must not count is
    re-reading a file nobody regenerated, which is exactly what the write time
    distinguishes. (#3432)
    """
    try:
        st = path.stat()
    except OSError:
        return ""
    return f"{path.name}@{st.st_mtime_ns}"


def coverage_sources(
    output_dir: Path, read: Callable[[Path], dict | None],
) -> list[CoverageSource]:
    """Load every upstream that can name unreached functions, in order. (#3432)"""
    out: list[CoverageSource] = []
    for name, phase, filename in COVERAGE_SOURCES:
        path = output_dir / phase / filename
        out.append(CoverageSource(
            name=name, payload=read(path), measurementId=measurement_id(path)))
    return out


def _observations(previous: dict | None) -> list[dict]:
    """The observation series recorded by the previous run. Pure."""
    rows = _rows(previous, "coverageObservations")
    return [r for r in rows if isinstance(r, dict)]


def record_observation(
    previous: dict | None, uncovered: int, source: CoverageSource | None,
) -> list[CoverageObservation]:
    """The series with this measurement appended, when it is a new one. Pure.

    ``reached`` counts how many of the FIRST observation's unreached functions
    have since been covered, so the series grows in the direction
    :func:`concolic.plateaued` reads. It starts at 0 by construction. (#3432)
    """
    kept = _observations(previous)
    ident = source.measurementId if source else ""
    last = str(kept[-1].get("measurementId", "")) if kept else ""
    # The first observation always lands (it is the baseline). After that only a
    # NEW measurement extends the series: an unidentified source (a coverage
    # payload handed straight to the API, with no file behind it) can never be
    # shown to be a fresh round, so it must not be counted as one. (#3432)
    if not kept or (ident and ident != last):
        baseline = int(kept[0].get("uncovered", uncovered)) if kept else uncovered
        kept = kept + [{
            "measurementId": ident,
            "source": source.name if source else "",
            "uncovered": uncovered,
            "reached": baseline - uncovered,
        }]
    return [
        CoverageObservation(
            measurementId=str(r.get("measurementId", "")),
            source=str(r.get("source", "")),
            uncovered=int(r.get("uncovered", 0) or 0),
            reached=int(r.get("reached", 0) or 0),
        )
        for r in kept
    ]


def _function_bodies(text: str) -> dict[str, str]:
    """``{function name: its source text}`` by brace matching. Pure."""
    out: dict[str, str] = {}
    for m in re.finditer(r"\bfunction\s+(\w+)\s*\(", text):
        name = m.group(1)
        depth, i, start = 0, m.end(), -1
        while i < len(text):
            ch = text[i]
            if ch == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and start >= 0:
                    out.setdefault(name, text[start:i])
                    break
            elif ch == ";" and depth == 0:
                break  # an interface / abstract declaration has no body
            i += 1
    return out


def constraints_for(
    sources: list[tuple[str, str]], functions: list[str],
) -> list[PathConstraint]:
    """The solvable guards inside each named function. Pure.

    A guard is kept only when it compares one identifier against a literal:
    that is the shape the interval reduction can produce a witness for, and a
    guard against another variable has no constant to solve for.
    """
    wanted: dict[str, str] = {}
    for f in functions:
        m = _QUALIFIED.match(f)
        wanted[m.group("function") if m else f] = f
    out: list[PathConstraint] = []
    seen: set[tuple[str, str]] = set()
    for path, text in sources:
        if not isinstance(text, str):
            continue
        for name, body in _function_bodies(text).items():
            if name not in wanted:
                continue
            for g in _GUARD_RE.finditer(body):
                var, op, lit = g.group("var"), g.group("op"), g.group("lit")
                guard = f"{var} {op} {lit}"
                branch = f"{Path(path).name}:{name}:{guard}"
                key = (branch, guard)
                if key in seen:
                    continue
                seen.add(key)
                out.append(PathConstraint(branch=branch, var=var, guard=guard))
    return out


def build_concolic_seeds(
    coverage: dict | None,
    sources: list[tuple[str, str]] | None = None,
    *,
    coverage_history: list[int] | None = None,
    fallback_coverage: Sequence[CoverageSource] | None = None,
    previous: dict | None = None,
    bits: int = 256,
    skip_tools: bool = False,
) -> ConcolicSeeds:
    """The whole ``concolic-seeds.json`` payload. Pure.

    *coverage* is the p8 dashboard when a re-run happens to have one;
    *fallback_coverage* are the p3/p4 artefacts it reduces, which are what
    actually exist during phase 5 (#3432). *previous* is the artefact this tool
    wrote last time, which carries the coverage series it accumulates.
    """
    chain: list[CoverageSource] = [
        CoverageSource("coverage-dashboard", coverage),
        *(fallback_coverage or []),
    ]
    functions, source = resolve_uncovered(chain)
    seen: list[str] = []
    for s in chain:
        if s.name not in seen:
            seen.append(s.name)
    if not functions:
        looked = ", ".join(seen)
        return ConcolicSeeds(
            status="skipped",
            coverageSourcesSeen=seen,
            skippedReason=(
                f"no upstream artefact names an unreached function. Looked at "
                f"{looked}; run coverage-analysis (phase 3) at minimum, since "
                f"the functions it reports as unreached are the walls to solve "
                f"past. Note this is only as good as the campaign that produced "
                f"it: a suite that never ran reports no gaps either"
            ),
        )

    constraints = constraints_for(sources or [], functions)
    observations = record_observation(previous, len(functions), source)
    origin = source.name if source else ""
    if not constraints:
        return ConcolicSeeds(
            status="skipped",
            uncoveredFunctions=functions,
            coverageSource=origin,
            coverageSourcesSeen=seen,
            coverageObservations=observations,
            skippedReason=(
                f"{len(functions)} function(s) are unreached but none carries a "
                f"guard comparing one parameter against a literal, which is the "
                f"only shape the interval reduction can witness. These are "
                f"unreached for some other reason (an access check, a state "
                f"precondition) and need a handler, not a seed"
            ),
        )

    # An explicitly supplied history wins; otherwise use the series this tool
    # accumulated across runs, once it holds enough distinct measurements for
    # `plateaued` to decide. (#3432)
    accumulated = [o.reached for o in observations]
    history = coverage_history
    if history is None and len(accumulated) >= _MIN_SERIES:
        history = accumulated
    if history is None:
        return ConcolicSeeds(
            status="no-history",
            uncoveredFunctions=functions,
            candidateBranches=[c.branch for c in constraints],
            coverageSource=origin,
            coverageSourcesSeen=seen,
            coverageObservations=observations,
            skippedReason=(
                f"a plateau is a fact about a series, and this run has "
                f"{len(accumulated)} of the {_MIN_SERIES} measurements needed to "
                f"decide one. Re-run the fuzz campaign, re-run the coverage "
                f"producer so the unreached set is measured again, then re-run "
                f"this tool: each fresh measurement extends the series stored in "
                f"coverageObservations. Passing --coverage-history skips the "
                f"wait. This is NOT the same as 'coverage is still growing': "
                f"nobody has said either way"
            ),
        )

    result = fuzz_then_solve(
        constraints, list(history), bits=bits, skip_tools=skip_tools)
    by_branch = {c.branch: c for c in constraints}
    return ConcolicSeeds(
        status="run" if result.plateaued else "still-growing",
        plateaued=result.plateaued,
        coverageHistory=list(history),
        coverageSource=origin,
        coverageSourcesSeen=seen,
        coverageObservations=observations,
        uncoveredFunctions=functions,
        candidateBranches=[c.branch for c in constraints],
        seeds=[
            SolvedSeed(var=s.var, value=s.value, branch=s.branch,
                       solvedBy=s.solved_by)
            for s in result.seeds
        ],
        deadBranches=[
            UnsolvedBranch(
                branch=b,
                guard=by_branch[b].guard if b in by_branch else "",
                reason=(
                    "the guard's interval is empty, so no input satisfies it. "
                    "This branch is unreachable code, which is a finding about "
                    "the contract rather than a gap in the campaign"
                ),
            )
            for b in result.unsatisfiable
        ],
        needsSymbolic=[
            UnsolvedBranch(
                branch=b,
                guard=by_branch[b].guard if b in by_branch else "",
                reason=(
                    "outside the decidable interval fragment; reported for "
                    "halmos / hevm rather than dropped"
                ),
            )
            for b in result.needs_symbolic
        ],
        skippedReason=result.skipped_reason,
        notes=(
            "a solved seed is an input that crosses a guard the fuzzer kept "
            "missing. Feed them back as corpus entries; the next round explores "
            "past the wall instead of re-reporting 'no violations' from in "
            "front of it"
        ),
    )


def run_concolic_seeds(
    coverage: dict | None = None,
    sources: list[tuple[str, str]] | None = None,
    *,
    coverage_history: list[int] | None = None,
    fallback_coverage: Sequence[CoverageSource] | None = None,
    previous: dict | None = None,
    bits: int = 256,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> ConcolicSeeds:
    """Solve the coverage walls and write ``concolic-seeds.json``. The shell."""
    _log("solving for inputs that cross the fuzzer's uncrossed guards")
    result = build_concolic_seeds(
        coverage, sources, coverage_history=coverage_history,
        fallback_coverage=fallback_coverage, previous=previous,
        bits=bits, skip_tools=skip_tools)
    if result.coverageSource:
        _log(f"unreached functions came from {result.coverageSource}")
    if result.status in ("skipped", "no-history"):
        _log(f"{result.status}: {result.skippedReason}")
    else:
        _log(
            f"{len(result.seeds)} seed(s), {len(result.deadBranches)} dead "
            f"branch(es), {len(result.needsSymbolic)} for the symbolic engine"
        )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "concolic-seeds.json",
            json.dumps(result.to_dict(), indent=2) + "\n",
        )
    return result
