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

#: The version in a pragma, with any comparator in front of it optional.
#:
#: The comparator used to be REQUIRED (`(?:\^|>=|=)`), so a bare exact
#: `pragma solidity 0.8.4;` — the dominant spelling in 2021-era contest
#: snapshots, and what every in-scope file of one target declared — matched
#: nothing, `checked_arithmetic` fell through to its unchecked default, and all
#: 19 contracts were skipped with "pragma <0.8 without SafeMath". Both halves of
#: that reason were false. The pass excluded itself from a target whose confirmed
#: High is a checked-arithmetic monotonicity violation: a matured-branch
#: checkpoint that must stay bounded by `maturityRate`, is not, and therefore
#: underflows permanently under 0.8. (#3508)
_CHECKED_RE = re.compile(
    r"pragma\s+solidity[^;]*?(?:[\^~><=]+\s*)?(\d+)\.(\d+)")


def _log(msg: str) -> None:
    log(PHASE, msg)


def checked_arithmetic(text: str) -> bool:
    """Whether the source's pragma gives checked arithmetic. Pure.

    Conservative in the direction that matters: an unreadable or absent pragma
    reads as UNCHECKED, so the domain skips rather than reporting directions
    that an overflow would break.

    The LOWEST version any pragma in the file admits decides it: a range
    `>=0.7.0 <0.9.0` compiles under 0.7, where an addition wraps.
    """
    versions = [
        (int(m.group(1)), int(m.group(2)))
        for m in _CHECKED_RE.finditer(text or "")
    ]
    if not versions:
        return False
    major, minor = min(versions)
    return major > 0 or minor >= 8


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
        # Skipping EVERY contract is a total self-exclusion, and reporting it as
        # `run` with all counts at zero is indistinguishable from "this target
        # has no monotonic variables". Had the artefact said "detected pragma
        # <0.8" out loud, the pragma misdetection above would have been obvious
        # immediately, so this is the more valuable half of #3508: it converts a
        # silent wrong answer into a loud one, for that bug and for whatever
        # else trips the same path.
        status="run" if decided else "skipped",
        skippedReason="" if decided else _all_skipped_reason(contracts),
        contractsAnalyzed=len(contracts),
        contracts=contracts,
        candidates=[c for row in decided for c in row.candidates],
        reviewLeads=[lead for row in decided for lead in row.reviewLeads],
        monitorSeeds=[seed for row in decided for seed in row.monitorSeeds],
        wrappingArithmetic=[
            c.contract for c in contracts
            if not c.checkedArithmetic or _has_unchecked_write(c)],
        preCheckedArithmeticPragma=[
            c.contract for c in contracts if not c.checkedArithmetic],
        notes=(
            "a direction is relative to the function set it was joined over, so "
            "a write in a function outside the parsed contract is not accounted "
            "for. A variable nothing writes stays `const` and emits NO "
            "candidate, because 'nothing writes it' is also the shape an "
            "incomplete function list takes"
        ),
    )


def _has_unchecked_write(contract: ContractMonotonicity) -> bool:
    """Whether the domain treated any write in *contract* as wrapping. (#3652)

    The evidence is already in the artefact — every such entry carries the
    `_UNCHECKED` reason — it just never reached the field named after it.
    """
    from audit_core.logic.absint.monotonicity import _UNCHECKED

    for var in contract.variables:
        if not isinstance(var, dict):
            continue
        for entry in var.get("entries") or []:
            if isinstance(entry, dict) and entry.get("reason") == _UNCHECKED:
                return True
    return False


def _all_skipped_reason(contracts: list[ContractMonotonicity]) -> str:
    """Why not one of *contracts* was decided, with the reasons counted. (#3508)"""
    tally: dict[str, int] = {}
    for c in contracts:
        reason = (c.skippedReason or "no reason recorded").strip()
        tally[reason] = tally.get(reason, 0) + 1
    ranked = sorted(tally.items(), key=lambda kv: (-kv[1], kv[0]))
    detail = "; ".join(f"{count} contract(s): {reason}" for reason, count in ranked)
    unchecked = sum(1 for c in contracts if not c.checkedArithmetic)
    pragma_note = (
        f" {unchecked} of {len(contracts)} were read as PRE-0.8 from their "
        f"pragma; check that reading before accepting the result."
        if unchecked else ""
    )
    return (
        f"all {len(contracts)} parsed contract(s) were skipped, so no direction "
        f"was decided anywhere. {detail}.{pragma_note} This is UNKNOWN about "
        f"the target's monotonicity, not a target with none"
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
