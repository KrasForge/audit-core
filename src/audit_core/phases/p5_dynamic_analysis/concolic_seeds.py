"""Phase 5B.9 — solve past the fuzzer's coverage wall, and seed the next round.

The Foundry invariant fuzzer stalls at a branch guarded by a hard-to-hit
condition: a magic value, a tight equality, a bound it will not stumble onto.
The code behind it stays unexercised and the campaign still reports "no
violations", which is "unreached" wearing the costume of "safe".
``concolic.py`` (#2112) modelled the fuzz-then-solve loop that crosses those
walls and was imported by nothing. (#3367)

This orchestrator supplies the two inputs the loop needs:

* **the constraints** — the guards of functions the coverage dashboard says were
  never reached. A guard is read straight out of the source (``require`` /
  ``if`` on one input parameter), so a solved witness is an input to the real
  function rather than to a model of it.
* **the coverage history** — NOT recorded anywhere. Nothing in the pipeline
  keeps a per-round coverage series, and a plateau is by definition a fact about
  a series. So the history is supplied by the caller, and when it is not, the
  run reports ``noHistory`` and solves nothing. That is deliberately distinct
  from ``plateaued=False``: "the fuzzer is still making progress, keep fuzzing"
  and "nobody told us whether it is" are different states, and collapsing them
  would let a campaign that never plateaued look like one that did.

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
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.concolic import PathConstraint, fuzz_then_solve
from audit_core.models import ConcolicSeeds, SolvedSeed, UnsolvedBranch
from audit_core.runner import log

PHASE = "5B.9"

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
    """The functions the dashboard says no test reached. Pure.

    Both shapes the dashboard uses are read: ``zeroCoverageFunctions`` is a flat
    list of names, and ``uncovered`` may hold either names or ``{function: ...}``
    rows depending on which producer filled it.
    """
    out: list[str] = []
    for key in ("zeroCoverageFunctions", "uncovered"):
        for row in _rows(coverage, key):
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
    bits: int = 256,
    skip_tools: bool = False,
) -> ConcolicSeeds:
    """The whole ``concolic-seeds.json`` payload. Pure."""
    functions = uncovered_functions(coverage)
    if not functions:
        return ConcolicSeeds(
            status="skipped",
            skippedReason=(
                "coverage.json is absent. Run coverage-dashboard first; the "
                "functions it reports as unreached are the walls to solve past"
                if not coverage else
                "the coverage dashboard reports no unreached function, so there "
                "is no wall to solve past. Note this is only as good as the "
                "campaign that produced it: a suite that never ran reports no "
                "gaps either"
            ),
        )

    constraints = constraints_for(sources or [], functions)
    if not constraints:
        return ConcolicSeeds(
            status="skipped",
            uncoveredFunctions=functions,
            skippedReason=(
                f"{len(functions)} function(s) are unreached but none carries a "
                f"guard comparing one parameter against a literal, which is the "
                f"only shape the interval reduction can witness. These are "
                f"unreached for some other reason (an access check, a state "
                f"precondition) and need a handler, not a seed"
            ),
        )

    if coverage_history is None:
        return ConcolicSeeds(
            status="no-history",
            uncoveredFunctions=functions,
            candidateBranches=[c.branch for c in constraints],
            skippedReason=(
                "no coverage history was supplied, and a plateau is a fact "
                "about a series. Nothing in the pipeline records a per-round "
                "coverage series, so pass one (--coverage-history) after two or "
                "more fuzz rounds. This is NOT the same as 'coverage is still "
                "growing': nobody has said either way"
            ),
        )

    result = fuzz_then_solve(
        constraints, list(coverage_history), bits=bits, skip_tools=skip_tools)
    by_branch = {c.branch: c for c in constraints}
    return ConcolicSeeds(
        status="run" if result.plateaued else "still-growing",
        plateaued=result.plateaued,
        coverageHistory=list(coverage_history),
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
    bits: int = 256,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> ConcolicSeeds:
    """Solve the coverage walls and write ``concolic-seeds.json``. The shell."""
    _log("solving for inputs that cross the fuzzer's uncrossed guards")
    result = build_concolic_seeds(
        coverage, sources, coverage_history=coverage_history,
        bits=bits, skip_tools=skip_tools)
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
