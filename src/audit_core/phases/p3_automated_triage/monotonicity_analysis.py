"""Phase 3.2.7 — the monotonicity domain over each contract's transition relation.

A reward index that only grows, a `lastUpdateTime` that never rewinds, a nonce
that only increments, a mint-only supply: these are unusually informative
invariants, because the expected direction is frequently exactly what a bug
breaks. `logic/absint/monotonicity.py` (#3101) decided them statically and was
imported by nothing, so the whole family was reachable only through
`invariant_synth.monotonic`, which catches a rewindable index only if the fuzzer
happened to produce the decreasing sequence. (#3367)

Monotonicity is a property of a **transition**, not of a state, so what the
domain abstracts is the transition relation itself: per storage variable a
four-point lattice joined across every entry point. This orchestrator supplies
what that needs, per contract: the typed IR of **every** function (not only the
external ones — a write inside an internal helper is still a transition, and a
join over a subset reports a direction the contract does not have) and the
declared state variables.

`checked_arithmetic` is read from the pragma. Under a pre-0.8 pragma an addition
wraps, so no direction survives an overflow and the whole contract is skipped
with that reason rather than reporting directions that hold only until one.

The three outputs go to three different places, which is why this is one
producer and not three:

* **candidates** join the Houdini pool as `monotonic` invariants, carrying the
  entry points the direction was read off as provenance.
* **reviewLeads** are p4 questions: a variable whose *name* promises growth that
  the analysis cannot back. Not a fuzz target — a reviewer question.
* **monitorSeeds** lower to p10 per-block monitors through the #2115 path.

Functional core / imperative shell: :func:`build_monotonicity` is pure and
:func:`run_monotonicity` does the I/O. Pure Python; no binary to degrade on.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.frontend import parse_sources
from audit_core.logic.absint.monotonicity import analyze
from audit_core.logic.typed_ir import lower_function
from audit_core.models import ContractMonotonicity, Monotonicity
from audit_core.runner import log

PHASE = "3.2.7"

#: A pragma whose lower bound is 0.8 or later. Below that an addition wraps
#: silently, and a direction that holds only until an overflow is not a
#: direction. `^0.8` and `>=0.8.x` both qualify; a bare `>=0.7` does not.
_CHECKED_RE = re.compile(r"pragma\s+solidity[^;]*?(?:\^|>=|=)\s*0\.(\d+)")


def _log(msg: str) -> None:
    log(PHASE, msg)


def checked_arithmetic(text: str) -> bool:
    """Whether the source's pragma gives checked arithmetic. Pure.

    Conservative in the direction that matters: an unreadable or absent pragma
    reads as UNCHECKED, so the domain skips rather than reporting directions
    that an overflow would break.
    """
    minor = [int(m.group(1)) for m in _CHECKED_RE.finditer(text or "")]
    return bool(minor) and min(minor) >= 8


def build_monotonicity(sources: list[tuple[str, str]] | None) -> Monotonicity:
    """The whole ``monotonicity.json`` payload. Pure."""
    # `parse_sources` raises on a non-str body, and a malformed row must degrade
    # to "this file contributed nothing" rather than sink the whole phase.
    clean = [
        (p, t) for p, t in (sources or [])
        if isinstance(p, str) and isinstance(t, str)
    ]
    units = parse_sources(clean)
    contracts: list[ContractMonotonicity] = []
    by_path = dict(clean)
    for unit in units:
        text = by_path.get(unit.path, "")
        checked = checked_arithmetic(text)
        for contract in unit.contracts:
            if not contract.functions and not contract.state_vars:
                continue
            state_names = {v.name for v in contract.state_vars}
            typed = [lower_function(fn, state_names) for fn in contract.functions]
            result = analyze(
                typed, list(contract.state_vars), checked_arithmetic=checked)
            payload = result.to_dict()
            contracts.append(ContractMonotonicity(
                contract=contract.name,
                file=unit.path,
                checkedArithmetic=checked,
                status=payload.get("status", "skipped"),
                skippedReason=payload.get("skippedReason", ""),
                entryPoints=payload.get("entryPoints", []),
                variables=payload.get("variables", []),
                candidates=payload.get("candidates", []),
                reviewLeads=payload.get("reviewLeads", []),
                monitorSeeds=payload.get("monitorSeeds", []),
                withheld=payload.get("withheld", []),
                notes=payload.get("notes", ""),
            ))

    if not contracts:
        return Monotonicity(
            status="skipped",
            skippedReason=(
                "no Solidity contract was parsed, so there is no transition "
                "relation to abstract. This is UNKNOWN about the target's "
                "monotonicity, not a target with none"
            ),
        )

    decided = [c for c in contracts if c.status == "run"]
    return Monotonicity(
        status="run",
        contractsAnalyzed=len(contracts),
        contracts=contracts,
        candidates=[c for row in decided for c in row.candidates],
        reviewLeads=[lead for row in decided for lead in row.reviewLeads],
        monitorSeeds=[seed for row in decided for seed in row.monitorSeeds],
        wrappingArithmetic=[
            c.contract for c in contracts if not c.checkedArithmetic],
        notes=(
            "a direction is relative to the function set it was joined over, so "
            "a write in a function outside the parsed contract is not accounted "
            "for. A variable nothing writes stays `const` and emits NO "
            "candidate, because 'nothing writes it' is also the shape an "
            "incomplete function list takes"
        ),
    )


def run_monotonicity(
    sources: list[tuple[str, str]] | None = None,
    *,
    output_dir: Path | None = None,
) -> Monotonicity:
    """Abstract every contract's transition relation and write the artefact."""
    _log("abstracting the transition relation per storage variable")
    result = build_monotonicity(sources)
    if result.status == "skipped":
        _log(f"skipped: {result.skippedReason}")
    else:
        _log(
            f"{len(result.candidates)} candidate invariant(s), "
            f"{len(result.reviewLeads)} p4 lead(s), "
            f"{len(result.monitorSeeds)} monitor seed(s) across "
            f"{result.contractsAnalyzed} contract(s)"
        )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "monotonicity.json",
            json.dumps(result.to_dict(), indent=2) + "\n",
        )
    return result
