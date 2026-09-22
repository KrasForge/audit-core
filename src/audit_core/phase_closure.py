"""The phase-order gate: a phase cannot be entered while an earlier one is open.

``phase_inputs`` gates a *consumer* on the specific artifacts it declares. That
is a real check and it is not the same as sequencing the pipeline: it covers 11
of the 214 phase-tagged tools, and an undeclared tool — which is almost all of
them — has nothing standing between it and a phase that never ran. Driving a
real audit, the p3 detectors ran, ``triage-output`` never did, and the whole of
phase 4 proceeded on a triage queue that did not exist. Nothing refused,
nothing warned; the gap only surfaced in a hand-read of the artifacts.

The rule here is the coarse one the pipeline actually needs, stated once:

    **no tool of phase N may run while any phase < N still has an unaccounted
    tool.**

"Accounted for" is deliberately broad, because the point is a *recorded
decision*, not a forced run of all 214 tools:

``ran``       the tool completed and wrote its artifact.
``skipped``   it ran and no-op'd because its external binary — or a capability
              of that binary, such as a ``solc`` built without an SMT solver —
              is absent: the framework's graceful-degradation contract,
              recorded, not hidden.
``degraded``  it ran and produced analysis over PART of its surface: either on
              an incomplete upstream, stamping itself (see
              :mod:`audit_core.phase_inputs`), or with some of its own analyzers
              dead while others succeeded. The user asked for degraded to count
              as finished, and it does — ``validate`` still refuses to call such
              a run clean, and Phase 8 reads every non-``ran`` ledger status
              into ``coverageLimitations``.
``waived``    an operator recorded it N/A for this target, with a reason.

Anything else — never invoked, or invoked and raised — leaves the phase open.
That is the whole design: a tool that did not run is a *decision* somebody made
and can be shown, or it is a gap that stops the pipeline.

Those four grade whether a tool is **accounted for**. They cannot express
whether it **decided anything**, and closure counted the two as the same thing:
``differential_harness`` reported "no divergence" on a campaign whose every
generated test aborted in setup before it compared anything, ``taint_scan``
reports ``flows: 0`` which is UNDECIDED rather than clean, and both closed their
phase as ordinary ``ran``. So a run also carries ``decided``/``undecidedReason``
(see :func:`note_artifact_decision`), and :class:`PhaseClosure` reports
``decidedNothing`` — a phase may still close, and how much of it decided nothing
is now a number somebody can read instead of a silence. It is deliberately NOT
part of :data:`ACCOUNTED`: a tool that legitimately has nothing to decide on
this target would otherwise become unclosable. (#3697)

The ledger lives at ``<audit-output>/phase-ledger.json`` and is written by both
entrypoints at their dispatch layer, so a phase closed from the CLI is closed
for the MCP server and vice versa.

Off switch: ``AUDIT_CORE_PHASE_GATE=off`` in the environment, or the CLI's
``--allow-open-phases``. Both are per-invocation escape hatches for a
deliberate partial run; neither suppresses a degrade stamp, and neither is
recorded as closure — the phase stays open for the next command.

Diagnostic mode: ``AUDIT_CORE_DIAGNOSTIC=1``. The gate does not apply to a
scratch tree that exists for two minutes to isolate a framework bug, and every
artifact such a run writes carries ``diagnostic: true`` so it can never be read
as engagement output. See :func:`diagnostic_mode`. (#3505)
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from audit_core.phase_inputs import PHASE_DIRS, audit_root
from audit_core.phase_surface import SATISFIED_BY, TOOLS

#: Ledger file name, at the audit-output root (not inside a phase directory, so
#: it is never mistaken for an artifact by ``validate`` or ``list_artifacts``).
LEDGER_NAME = "phase-ledger.json"

#: Phase ids in pipeline order: ``p0`` … ``p10``.
PHASES: tuple[str, ...] = tuple(d.split("_", 1)[0] for d in PHASE_DIRS)

#: Statuses that account for a tool. A failed call records nothing at all, so an
#: exception can never close a phase.
ACCOUNTED: frozenset[str] = frozenset({"ran", "skipped", "degraded", "waived"})

#: Deliberately **not** in :data:`ACCOUNTED`. A producer whose own analyzers ALL
#: failed — it decided nothing — leaves the phase open until it is re-run or the
#: gap is waived.
ERRORED = "errored"

#: In :data:`ACCOUNTED`, and distinct from ``ran``. A producer that analysed part
#: of its surface and lost the rest. See :func:`_classify_rows` for why this is
#: not the same claim as :data:`ERRORED`.
DEGRADED = "degraded"

#: In :data:`ACCOUNTED`. A producer that no-op'd because a binary or a capability
#: is absent, and said so in ``skippedReason``.
SKIPPED = "skipped"

#: Producers whose artefact-level ``degraded`` flag means *their own* analyzer
#: surface partly failed, rather than an upstream artefact being thin. Only for
#: these does ``degraded`` block: elsewhere the flag is a normal, expected state
#: (``sim_harness`` is structurally degraded on every target, ``zk_provenance``
#: whenever there are no circuits), and gating on it would refuse to let any
#: audit proceed.
#: Each maps to the artefact whose ``degraded`` flag reports its coverage. They
#: all fold into the one static-analysis artefact.
COVERAGE_CRITICAL: dict[str, str] = {
    "standard_static_analyzers": "p3_automated_triage/static-analysis.json",
    "custom_pattern_matching": "p3_automated_triage/static-analysis.json",
    "mythril_analysis": "p3_automated_triage/static-analysis.json",
    "scan_all": "p3_automated_triage/static-analysis.json",
}

#: Tools whose failure evidence is their **own run row**, not the artefact-level
#: ``degraded`` flag: ``{tool: (artefact, runs[].tool)}``.
#:
#: :data:`COVERAGE_CRITICAL` reads one boolean for the whole file, which is right
#: for the aggregate analyzer passes but wrong for a single detector sharing the
#: artefact: ``degraded: true`` set by a failing slither would mark an unrelated
#: tool ERRORED, and a tool that recorded its own failure only in its row would
#: still close as ``ran``. ``smtcheck`` is the second kind: it folds one row into
#: ``static-analysis.json`` carrying its own ``status``/``error`` and
#: deliberately never sets the shared ``degraded`` flag. (#3313)
RUN_SCOPED: dict[str, tuple[str, str]] = {
    "smtcheck": ("p3_automated_triage/static-analysis.json", "smtchecker"),
}

#: Producer → the ``runs[].tool`` names it OWNS, for the aggregate passes that
#: share one artefact: ``{producer: (artefact, (tool, …))}``.
#:
#: :data:`COVERAGE_CRITICAL` maps all four p3 aggregates to the SAME file and
#: reads the SAME file-level `degraded` boolean, so once any producer set it,
#: every one of the four that ran AFTERWARDS was recorded ERRORED regardless of
#: its own outcome. The order-dependence proves it: on the Mochi run `scan_all`
#: ran at 20:28 and is `ran`; `standard_static_analyzers` ran at 20:31 and set
#: `degraded: true`; `custom_pattern_matching` (289 findings) and
#: `mythril_analysis` ran after and are `errored`. Same tool, same target, same
#: outcome, different verdict depending on when it ran.
#:
#: `ERRORED` is deliberately outside `ACCOUNTED`, so p3 reported `expected 92 ·
#: accounted 85 · open 7` on a run where ~85 of 92 tools succeeded — and an
#: uninformative gate gets waived by habit. The mechanism to fix it already
#: existed for `smtcheck` (#3313), applied to one tool of four. (#3585)
RUN_OWNED: dict[str, tuple[str, tuple[str, ...]]] = {
    "standard_static_analyzers": (
        "p3_automated_triage/static-analysis.json",
        ("slither", "slitherin", "aderyn", "wake", "solhint", "4naly3er",
         "c4udit", "pyrometer", "olympix", "cargo-audit", "cargo-clippy",
         "semgrep-rust"),
    ),
    "custom_pattern_matching": (
        "p3_automated_triage/static-analysis.json",
        ("semgrep", "semgrep-custom", "codeql"),
    ),
    "mythril_analysis": (
        "p3_automated_triage/static-analysis.json", ("mythril",),
    ),
}

#: ``scan_all`` is deliberately absent from the table above: it does not own a
#: FIXED list of rows, it owns whatever ``scan_all._PASSES`` runs today, and a
#: hardcoded copy of that list is how it came to be missed. #3585 fixed the p3
#: aggregates by hand, three of four, and the one left out was the one whose
#: membership changes every time a detector is added. So it is resolved from the
#: producer itself and a new detector joins its ownership set with no edit here.
#:
#: The miss cost exactly what the mechanism exists to prevent: on a run where all
#: 64 of ``scan_all``'s own rows were ``ok``, ``4naly3er`` aborting inside
#: ``standard_static_analyzers`` set the SHARED file-level ``degraded: true``,
#: ``scan_all`` was graded ERRORED, and since ERRORED is outside :data:`ACCOUNTED`
#: the aggregate-credit path in :func:`_phase_closure` never ran — so the ~65
#: detectors ``scan_all`` satisfies stayed open too and p3 reported
#: ``accounted 26 · open 66`` on a phase whose work had demonstrably happened.
#: (#3743)
_SCAN_ALL_ARTEFACT = "p3_automated_triage/static-analysis.json"


def run_owned(tool: str) -> tuple[str, tuple[str, ...]] | None:
    """:data:`RUN_OWNED` for *tool*, with ``scan_all`` resolved from ``_PASSES``.

    The import is lazy because this module sits under both dispatch layers and
    is imported on every invocation, while ``scan_all`` pulls in the p3 detector
    stack. If it cannot be imported the answer is ``None``, which falls back to
    the file-level flag of :data:`COVERAGE_CRITICAL` — the conservative reading,
    not a clean bill of health.
    """
    if tool == "scan_all":
        try:
            from audit_core.phases.p3_automated_triage.scan_all import registered_tools

            return _SCAN_ALL_ARTEFACT, tuple(registered_tools())
        except Exception:  # noqa: BLE001 - fall back to the shared degraded flag
            return None
    return RUN_OWNED.get(tool)


def _row_errored(run: dict) -> bool:
    """Whether one analyzer row represents a FAILURE. (#3650)

    The test was ``status == "error" or run.get("error")``, and the second
    disjunct ignored the status entirely — so a sub-tool that is correctly
    skipped and polite enough to explain itself in two fields was graded the
    same as a crashed one. `codeql` sets `status: "skipped"` with an `error`
    duplicating its `skippedReason`, and the reason is that **no Solidity
    extractor for CodeQL exists**: the condition is permanent by construction,
    so `custom_pattern_matching` was graded `errored` on every run despite
    contributing 50 findings, the phase-order gate held p4 on it, and the only
    exit was a waiver recording a false N/A.

    The `error`-text disjunct still catches the shape #2580 fixed — a row that
    sets `error` and forgets `status` — it just no longer overrides a status
    that was set deliberately.
    """
    status = str(run.get("status") or "")
    if status == "error":
        return True
    return bool(run.get("error")) and status not in ("skipped", "ok")


def _row_partial(run: dict) -> bool:
    """Whether a FAILED row nonetheless analysed part of its target set. (#3692)

    The row has to make the claim positively, and the claim has to be a partial
    one: ``0 < analysedTargets < totalTargets``. Both halves matter.

    ``analysedTargets`` is "successes, not attempts" by contract (#3416), but
    not every producer honours it — ``pyrometer`` reports ``20 of 20`` on the
    run where it panicked. Requiring ``analysedTargets < totalTargets`` excludes
    exactly those rows: a producer claiming FULL coverage while erroring is
    treated as having decided nothing, which is the conservative reading.
    ``_sa_merge.annotate_source_coverage`` stamps ``analysed == total`` on the
    rows it touches, so a stamped row can never be read as partial either.
    """
    analysed = run.get("analysedTargets")
    total = run.get("totalTargets")
    if not isinstance(analysed, int) or not isinstance(total, int):
        return False
    if isinstance(analysed, bool) or isinstance(total, bool):
        return False
    return 0 < analysed < total


def _classify_rows(rows: list[dict], default: str) -> str:
    """The ledger status implied by a producer's own analyzer rows. (#3692)

    This used to be two-valued — any failed row made the whole producer
    :data:`ERRORED`, and everything else was ``ran`` — while the ledger's
    vocabulary has four states and the run's reality has three:

    * **it decided nothing.** Every row it owns failed. :data:`ERRORED`, still
      outside :data:`ACCOUNTED`, still holding the phase open. This is #3311's
      contract and the case that must never be relaxed: a pass whose analyzers
      all died writes zero findings that look exactly like a clean scan.
    * **it decided something, and lost part of its surface.** Some rows
      succeeded, or a failed row reports partial coverage. :data:`DEGRADED` —
      accounted, so the phase can close, and *not* ``ran``, so ``validate`` and
      the Phase-8 tools appendix both still report the gap. Grading this
      ERRORED made "9 of 11 analyzers, 1204 findings" indistinguishable from
      "nothing ran", and since the two dead analyzers fail identically on every
      re-run, the only exit was a waiver — which records a false N/A.
    * **it no-op'd because a capability is absent.** Nothing failed and nothing
      succeeded; the rows say ``skipped``. :data:`SKIPPED`, the graceful
      degradation contract, which must not read as an error and must not read
      as a clean run either.
    """
    failures = [r for r in rows if _row_errored(r)]
    if not failures:
        statuses = {str(r.get("status") or "") for r in rows}
        if "skipped" in statuses and "ok" not in statuses:
            return SKIPPED
        return default
    produced = any(str(r.get("status") or "") == "ok" for r in rows)
    if produced or any(_row_partial(r) for r in failures):
        return DEGRADED
    return ERRORED


def status_after_run(tool: str, output_dir: Path, default: str = "ran") -> str:
    """The ledger status for a completed *tool*, read from what it wrote.

    A static analyzer that exits non-zero examines nothing, yet its zero
    findings land in ``static-analysis.json`` shaped exactly like a clean scan.
    The artefact said so — ``degraded: true``, with the dead tools named in
    ``notes`` — but nothing acted on it: the run was recorded ``ran``, the phase
    closed, and manual review proceeded over a codebase six of its analyzers had
    never successfully read. Recording it as :data:`ERRORED` leaves the phase
    open, so the operator either re-runs the analyzer or waives the gap on the
    record — exactly what the phase-order gate already requires of a tool that
    never ran at all.

    Read from disk rather than from the tool's return value so both entrypoints
    agree: the CLI recorder never sees a result, and under ``AUDIT_CORE_MCP_TERSE``
    the MCP one sees a digest rather than the artefact. (#3311)
    """
    key = canonical_tool(tool)
    scoped = RUN_SCOPED.get(key or "")
    owned = run_owned(key or "")
    relative = (
        scoped[0] if scoped
        else owned[0] if owned
        else COVERAGE_CRITICAL.get(key or "")
    )
    if relative is None:
        return default
    try:
        raw = (Path(output_dir) / relative).read_text(encoding="utf-8", errors="replace")
        body = json.loads(raw)
    except (OSError, ValueError):
        return default
    if not isinstance(body, dict):
        return default
    if scoped:
        rows = [r for r in (body.get("runs") or [])
                if isinstance(r, dict) and r.get("tool") == scoped[1]]
        return _classify_rows(rows, default) if rows else default
    if owned:
        # A producer is errored when ITS OWN rows failed, never when the shared
        # artefact carries a flag someone else set. When it wrote NO rows at
        # all, there is no per-producer evidence, so the file-level flag is the
        # only signal there is and #3311's contract still applies. (#3585)
        mine = set(owned[1])
        rows = [r for r in (body.get("runs") or [])
                if isinstance(r, dict) and r.get("tool") in mine]
        if not rows:
            return ERRORED if body.get("degraded") is True else default
        return _classify_rows(rows, default)
    if body.get("degraded") is True:
        return ERRORED
    return default

#: What THIS tool call's artifact writes said about whether it decided anything:
#: ``[(artifact file name, reason)]``. Process-local and drained per call.
#:
#: Both entrypoints funnel every artifact through one write helper, which is the
#: only place that sees what a tool actually produced: the CLI recorder never
#: sees a return value at all, and under ``AUDIT_CORE_MCP_TERSE`` the MCP one
#: sees a digest. Reading it here is what lets the two agree.
_DECISIONS: list[tuple[str, str]] = []


def reset_decisions() -> None:
    """Start a fresh tool call. Called at both dispatch seams. (#3697)

    The MCP server is one long-lived process running hundreds of calls, so
    without this the previous tool's undecidedness would be attributed to the
    next one.
    """
    _DECISIONS.clear()


def note_artifact_decision(name: str, data: object) -> None:
    """Record what an artifact write says about the producer's decision. (#3697)

    ``skippedReason`` is the framework's existing "I decided nothing" channel —
    an absent binary, an empty fact base, a campaign whose every test aborted
    before it compared anything — and every producer that has learned to be
    honest writes it. ``decided: false`` is the explicit form for a producer
    whose emptiness needs no other explanation.
    """
    if not isinstance(data, dict):
        return
    reason = str(data.get("skippedReason") or "").strip()
    if not reason and data.get("decided") is False:
        reason = str(data.get("undecidedReason") or "").strip() or (
            "the producer recorded decided: false")
    if reason:
        _DECISIONS.append((str(name), reason))


def undecided_reason(result: object = None) -> str:
    """Why this call decided nothing, or ``""`` when it decided something.

    *result* is the tool's return value where the caller has one; a tool that
    reports its skip in the return but writes a shared artefact (the p3 scan
    fleet folds ~70 producers into one file) is caught by that half.
    """
    reasons = [f"{name}: {why}" for name, why in _DECISIONS]
    if isinstance(result, dict):
        own = str(result.get("skippedReason") or "").strip()
        if own and not any(own in r for r in reasons):
            reasons.append(own)
    return "; ".join(reasons)


_ENV = "AUDIT_CORE_PHASE_GATE"

#: Waiver wildcard: close out every remaining tool of a phase in one decision.
ALL = "*"


def _by_tool() -> dict[str, str]:
    return {tool: phase for tool, _cli, phase in TOOLS}


def _by_cli() -> dict[str, str]:
    return {cli: tool for tool, cli, _phase in TOOLS if cli}


TOOL_PHASE: dict[str, str] = _by_tool()
CLI_TO_TOOL: dict[str, str] = _by_cli()


def phase_of_tool(name: str) -> str | None:
    """The phase a tool belongs to, or ``None`` for an ungated core utility.

    Accepts either spelling — the MCP tool name (``surface_scan``) or the CLI
    subcommand (``surface-scan``) — so the two entrypoints write and read the
    same ledger keys.
    """
    if name in TOOL_PHASE:
        return TOOL_PHASE[name]
    tool = CLI_TO_TOOL.get(name)
    return TOOL_PHASE.get(tool) if tool else None


def canonical_tool(name: str) -> str | None:
    """The ledger key for *name* (the MCP tool name), or ``None`` if ungated."""
    if name in TOOL_PHASE:
        return name
    return CLI_TO_TOOL.get(name)


def expected_tools(phase: str) -> frozenset[str]:
    """Every tool whose run (or waiver) phase *phase* needs to be closed."""
    return frozenset(t for t, _c, p in TOOLS if p == phase)


def gate_enabled() -> bool:
    """False when ``AUDIT_CORE_PHASE_GATE`` is set to an off-ish value."""
    return os.environ.get(_ENV, "on").strip().lower() not in {
        "0", "off", "false", "no", "",
    }


#: Opt into diagnostic mode: no phase gate, and every artifact self-identifies.
_DIAGNOSTIC_ENV = "AUDIT_CORE_DIAGNOSTIC"

#: Stamped onto every artifact a diagnostic run writes.
DIAGNOSTIC_KEY = "diagnostic"


def diagnostic_mode() -> bool:
    """Whether this invocation is a throwaway diagnostic, not an engagement.

    Isolating a framework bug wants the cheapest possible technique: run the
    same tool on the same bytes at a different path and see whether the
    directory name alone changed the result. Two of the defects filed from one
    run were confirmed exactly that way. The phase gate refused every such run
    (``p0: not started; 13 open``) — correct for an engagement, wrong for a
    two-minute scratch tree with no intent to produce artifacts anyone will
    read. The available workaround, ``phase_waive(phase="p0", tool="*")``,
    writes a waiver into a phase ledger — a real audit record — for a directory
    that is about to be deleted. (#3505)

    ``AUDIT_CORE_DIAGNOSTIC`` set to an on-ish value is the whole trigger. It is
    deliberately explicit rather than inferred from the target's path: "under
    the system temp directory" describes a scratch tree, but it also describes
    a CI checkout and this repo's own test fixtures, and a heuristic that
    silently disables the gate for those is a worse failure than the one it
    fixes.

    The gate exists to stop phase N+1 running on an unfinished phase N and it
    stays. What changes is that skipping it is no longer free: every artifact a
    diagnostic run writes carries ``diagnostic: true``, so its output can never
    be mistaken for engagement output, and this cannot become a quiet way to
    skip phases on a real target.
    """
    value = os.environ.get(_DIAGNOSTIC_ENV, "").strip().lower()
    return bool(value) and value not in {"0", "off", "false", "no"}


def stamp_diagnostic(data: dict) -> dict:
    """Mark *data* as diagnostic output when this run is one. (#3505)

    A no-op outside diagnostic mode, and a no-op for a non-``dict`` payload, so
    it is safe to call from the artifact-write choke point unconditionally.
    """
    if not isinstance(data, dict) or not diagnostic_mode():
        return data
    if data.get(DIAGNOSTIC_KEY) is True:
        return data
    out = dict(data)
    out[DIAGNOSTIC_KEY] = True
    return out


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def ledger_path(output_dir: Path) -> Path:
    return audit_root(Path(output_dir)) / LEDGER_NAME


def load_ledger(output_dir: Path) -> dict:
    """The ledger under *output_dir*, or an empty one.

    An unreadable ledger reads as empty rather than raising: a corrupt bookkeeping
    file must not make the tools themselves unreachable.
    """
    path = ledger_path(output_dir)
    if not path.is_file():
        return {"version": 1, "runs": {}, "waivers": {}}
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {"version": 1, "runs": {}, "waivers": {}}
    if not isinstance(data, dict):
        return {"version": 1, "runs": {}, "waivers": {}}
    data.setdefault("runs", {})
    data.setdefault("waivers", {})
    return data


def _save(output_dir: Path, data: dict) -> None:
    from audit_core.artifact_io import atomic_write_text

    path = ledger_path(output_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


def record_run(
    output_dir: Path,
    tool: str,
    *,
    via: str = "",
    status: str = "ran",
    reason: str = "",
    undecided: str = "",
) -> None:
    """Record that *tool* is accounted for. No-op for an ungated core utility.

    Read-modify-write under the shared artifact lock: phase 4 dispatches its
    lanes in parallel, and an unlocked ledger would lose exactly the entries
    that prove the phase closed.

    Skipped entirely when the gate is switched off, because the ledger exists to
    serve the gate: with ``AUDIT_CORE_PHASE_GATE=off`` the feature is off, not
    half-on writing bookkeeping nobody reads. A waiver is still honoured — that
    is an explicit operator decision, not automatic bookkeeping.
    """
    from audit_core.filelock import artifact_lock

    if not gate_enabled():
        return
    key = canonical_tool(tool)
    if key is None:
        return
    path = ledger_path(output_dir)
    with artifact_lock(path):
        data = load_ledger(output_dir)
        entry: dict[str, object] = {
            "phase": TOOL_PHASE[key], "status": status, "at": _now()}
        if via:
            entry["via"] = via
        # Only on a non-clean status: a reason beside "ran" is noise. (#3617)
        if reason and status != "ran":
            entry["reason"] = str(reason)
        # The dimension the four statuses cannot express: a tool that ran, wrote
        # its artefact and DECIDED NOTHING. `differential_harness` reported "no
        # divergence" on a campaign where all three generated tests aborted in
        # setup before comparing anything; `taint_scan` reports `flows: 0`,
        # which is UNDECIDED and not clean. Both were `ran`, both closed their
        # phase, and the closure report said nothing. Recorded, never gating:
        # this is a coverage fact for the reader, and turning it into a blocker
        # would make a legitimately-N/A tool unclosable. (#3697)
        if undecided:
            entry["decided"] = False
            entry["undecidedReason"] = str(undecided)
        data["runs"][key] = entry
        _save(output_dir, data)


#: How a phase's specialist lane was covered. (#3697)
#:
#: `dispatched` the lead spawned the specialist and it did the work.
#: `lead`       the lead did that specialist's work ITSELF. A legitimate call —
#:              budget, a thin surface, a lane that is two files — and the only
#:              thing wrong with it before was that it was invisible.
#: `not_applicable` the target has no surface for that lane, with a reason.
SPECIALIST_STATES = ("dispatched", "lead", "not_applicable")

#: States that account for a specialist lane. All of them: the point is a
#: RECORDED decision, exactly as with :data:`ACCOUNTED` for tools. A lane with no
#: record at all is the one thing that reads as unaccounted.
SPECIALIST_ACCOUNTED: frozenset[str] = frozenset(SPECIALIST_STATES)


def record_specialist(
    output_dir: Path,
    phase: str,
    specialist: str,
    *,
    status: str = "dispatched",
    note: str = "",
    via: str = "",
) -> dict:
    """Record how one specialist lane of *phase* was covered. (#3697)

    Phase 5 dispatched two of its four specialists and absorbed the other two,
    and the phase closed clean: nothing in the pipeline could tell a fanned-out
    phase from a lead working alone, so the narrowing was only found because a
    human asked. Phase 4 could already answer it — every finding carries a
    ``lane`` — and this is that fact generalised to the phases whose output has
    no natural per-lane field.

    Recording is never gating. A lane with no record leaves ``specialistsClosed``
    false and shows up in ``phase_status``; it does not hold the phase-order
    gate, because a fan-out record is a description of how the work was done,
    not a tool that did or did not run. Making it a blocker would also wedge
    every ledger written before this existed.
    """
    from audit_core.filelock import artifact_lock
    from audit_core.phase_specialists import SPECIALISTS

    if phase not in PHASES:
        raise ValueError(f"unknown phase: {phase} (expected one of {', '.join(PHASES)})")
    if status not in SPECIALIST_STATES:
        raise ValueError(
            f"unknown specialist status: {status} "
            f"(expected one of {', '.join(SPECIALIST_STATES)})")
    known = SPECIALISTS.get(phase, ())
    if specialist not in known:
        raise ValueError(
            f"{specialist!r} is not a specialist of {phase}: "
            f"{', '.join(known) or '(none)'}")
    if status == "not_applicable" and not note.strip():
        raise ValueError(
            "an N/A specialist lane needs a reason, the same way a tool waiver "
            "does. Without one it is indistinguishable from a lane nobody ran")

    path = ledger_path(output_dir)
    with artifact_lock(path):
        data = load_ledger(output_dir)
        data.setdefault("specialists", {})[specialist] = {
            "phase": phase, "status": status, "at": _now(),
            **({"note": note.strip()} if note.strip() else {}),
            **({"via": via} if via else {}),
        }
        _save(output_dir, data)
    return {"phase": phase, "specialist": specialist, "status": status,
            "note": note.strip()}


def _specialist_closure(data: dict, phase: str) -> dict:
    """The fan-out half of a phase's reconciliation. (#3697)

    Degrades to a closed, empty report for a phase with no roster, so nothing
    here can make a phase unclosable.
    """
    from audit_core.phase_specialists import CONDITIONAL, LEADS, SPECIALISTS

    roster = SPECIALISTS.get(phase, ())
    records = data.get("specialists", {})
    mine = {
        name: rec for name, rec in records.items()
        if isinstance(rec, dict) and rec.get("phase") == phase
        and rec.get("status") in SPECIALIST_ACCOUNTED
    }
    def by(state: str) -> tuple[str, ...]:
        return tuple(sorted(
            n for n, rec in mine.items() if rec.get("status") == state))

    open_lanes = tuple(sorted(set(roster) - set(mine)))
    return {
        "lead": LEADS.get(phase, ""),
        "expected": len(roster),
        "accounted": len(set(roster) & set(mine)),
        "dispatched": by("dispatched"),
        "performedByLead": by("lead"),
        "notApplicable": by("not_applicable"),
        "unaccounted": open_lanes,
        # A lane its own brief marks target-conditional is not a standing gap.
        "conditionalUnaccounted": tuple(
            n for n in open_lanes if n in CONDITIONAL),
        "closed": not open_lanes,
    }


#: A derived invariant's terminal state. The point is the same as
#: :data:`ACCOUNTED` for tools and :data:`SPECIALIST_ACCOUNTED` for lanes: a
#: RECORDED decision. `holds` and `violated` are the two ways a property gets
#: decided; `undecidable` is the honest third, and it is the analogue of a tool
#: waiver — the property could not be decided and the BLOCKER is named.
#: The phase that derives and checks invariants, and therefore the only one
#: that carries property debt.
PROPERTY_PHASE = "p5"

PROPERTY_STATES = ("holds", "violated", "undecidable")

#: Every state accounts for a property. A registered invariant with no record is
#: the one thing that reads as undecided, which is exactly the gap this closes.
PROPERTY_ACCOUNTED: frozenset[str] = frozenset(PROPERTY_STATES)

#: Where the invariant set is read from when seeding the denominator, most
#: specific first. You cannot enforce "every invariant was decided" without
#: knowing how many there are.
PROPERTY_SOURCES = (
    "p5_dynamic_analysis/invariants-consolidated.json",
    "p2_threat_modeling/invariants.json",
)


def discover_properties(output_dir: Path) -> tuple[str, tuple[str, ...]]:
    """The invariant ids this run must decide, and where they came from.

    Reads the consolidated p5 set when it exists and falls back to the raw p2
    categories. Returns ``("", ())`` when neither is present — a run that has
    not derived invariants yet owes nothing.
    """
    import json

    for rel in PROPERTY_SOURCES:
        path = output_dir / rel
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        ids: list[str] = []
        if isinstance(data, dict):
            invs = data.get("invariants")
            if isinstance(invs, list):
                ids = [str(i.get("id")) for i in invs
                       if isinstance(i, dict) and i.get("id")]
            else:
                # p2 shape: one list per category.
                for value in data.values():
                    if isinstance(value, list):
                        ids.extend(
                            str(i.get("id")) for i in value
                            if isinstance(i, dict) and i.get("id"))
        if ids:
            return rel, tuple(sorted(dict.fromkeys(ids)))
    return "", ()


def property_aliases(output_dir: Path) -> dict[str, str]:
    """Origin invariant id → the consolidated id it was merged into. (#3733)

    ``consolidate_invariants`` renumbers everything it merges to ``INV-001…N``
    and keeps each contributing id in ``sources[].id``. Without this map a
    decision recorded against the id the auditor actually reasoned about
    (``INV-AC-07``, ``INV-LIQ-01`` — the semantic ids p2 derived and every
    harness and report uses) never matches the consolidated denominator: it
    lands as an orphan, the property it decided stays "undecided", and the gate
    fires on a property somebody did decide. Recording must key on the id the
    human used, not the one the merge assigned.
    """
    import json

    path = output_dir / PROPERTY_SOURCES[0]
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    out: dict[str, str] = {}
    for inv in (data.get("invariants") or []) if isinstance(data, dict) else []:
        if not isinstance(inv, dict) or not inv.get("id"):
            continue
        canonical = str(inv["id"])
        for src in inv.get("sources") or ():
            if isinstance(src, dict) and src.get("id"):
                # First writer wins: an origin id merged into two consolidated
                # records resolves to the first, and the second still closes on
                # its own id.
                out.setdefault(str(src["id"]), canonical)
    return out


def seed_properties(
    output_dir: Path, *, ids: tuple[str, ...] = (), source: str = "",
) -> dict:
    """Register the invariant set p5 must decide. Idempotent.

    Called with no ids it discovers them. Re-seeding UNIONS rather than
    replaces, so a later consolidation that adds invariants cannot silently
    shrink the denominator a phase is measured against.
    """
    from audit_core.filelock import artifact_lock

    if not ids:
        source, ids = discover_properties(output_dir)
    path = ledger_path(output_dir)
    with artifact_lock(path):
        data = load_ledger(output_dir)
        reg = data.setdefault("propertyRegistry", {})
        known = set(reg.get("ids", ())) | set(ids)
        reg["ids"] = sorted(known)
        reg["total"] = len(known)
        if source:
            reg["source"] = source
        reg["seededAt"] = _now()
        _save(output_dir, data)
    return {"total": len(known), "source": source}


def record_property(
    output_dir: Path,
    invariant: str,
    *,
    state: str,
    evidence: str = "",
    blocker: str = "",
) -> dict:
    """Record how one derived invariant was decided.

    Measured across ten engagements, 983 invariants carried 2 expressions and
    `invariant_suite` encoded 0 of 2705 properties, so every fuzz campaign that
    ran decided nothing — and the phase still closed, because closure counted
    TOOLS. A tool tally cannot see the difference between a campaign that
    checked 174 properties and one that emitted 174 `revert("not implemented")`
    stubs. This is the property half of the same contract the tool ledger
    already enforces.

    Unlike a specialist record, this one GATES: see :func:`_property_closure`.
    An undecided invariant is an untested one, and letting p5 close over it is
    how "0 violations" gets read as "clean".
    """
    from audit_core.filelock import artifact_lock

    if state not in PROPERTY_STATES:
        raise ValueError(
            f"unknown property state: {state} "
            f"(expected one of {', '.join(PROPERTY_STATES)})")
    if state == "undecidable" and not blocker.strip():
        raise ValueError(
            "an undecidable property needs a named blocker, the same way an N/A "
            "tool needs a reason. Without one it is indistinguishable from a "
            "property nobody tried to decide")
    if state == "violated" and not evidence.strip():
        raise ValueError(
            "a violated property needs its counterexample recorded as evidence")

    # Which consolidated record this decision covers, resolved once at write
    # time and stored on the record so closure stays a pure function of the
    # ledger. Keyed by the id the AUDITOR used, never by the resolution:
    # `consolidate_invariants` merges many semantic invariants into one record
    # (all seven INV-AC-* landed on one), so keying by the resolution made each
    # write clobber the last — and a later `holds` silently replaced an earlier
    # `violated`, which is the exact loss this whole ledger exists to prevent.
    resolved = property_aliases(output_dir).get(invariant, invariant)

    path = ledger_path(output_dir)
    with artifact_lock(path):
        data = load_ledger(output_dir)
        data.setdefault("properties", {})[invariant] = {
            "state": state, "at": _now(),
            **({"resolvesTo": resolved} if resolved != invariant else {}),
            **({"evidence": evidence.strip()} if evidence.strip() else {}),
            **({"blocker": blocker.strip()} if blocker.strip() else {}),
        }
        # A property decided before anyone seeded the set still counts toward
        # the denominator, so recording can never shrink what is owed.
        reg = data.setdefault("propertyRegistry", {})
        known = set(reg.get("ids", ())) | {resolved}
        reg["ids"] = sorted(known)
        reg["total"] = len(known)
        _save(output_dir, data)
    return {"invariant": invariant, "state": state,
            **({"resolvesTo": resolved} if resolved != invariant else {})}


def _property_closure(data: dict) -> dict:
    """The property half of p5's reconciliation. (#3733)

    Degrades to closed and empty when no invariant set was ever registered: a
    run that derived no invariants owes no decisions, and this must not wedge
    ledgers written before it existed.
    """
    registry = data.get("propertyRegistry", {})
    known = tuple(registry.get("ids", ()) or ())
    records = data.get("properties", {})
    mine = {
        pid: rec for pid, rec in records.items()
        if isinstance(rec, dict) and rec.get("state") in PROPERTY_ACCOUNTED
    }

    def by(state: str) -> tuple[str, ...]:
        return tuple(sorted(p for p, r in mine.items() if r.get("state") == state))

    # A decision covers the consolidated record it resolves to, and its own id.
    covered: set[str] = set()
    per_record: dict[str, set[str]] = {}
    for pid, rec in mine.items():
        target = str(rec.get("resolvesTo") or pid)
        covered.add(target)
        covered.add(pid)
        per_record.setdefault(target, set()).add(str(rec.get("state")))

    # One consolidated record carrying both a violation and a pass is not a
    # tie to be broken by write order — it is a real disagreement, and the
    # violation is the half that must survive.
    conflicts = tuple(sorted(
        t for t, states in per_record.items()
        if "violated" in states and len(states) > 1
    ))

    undecided = tuple(sorted(set(known) - covered))
    return {
        "expected": len(known),
        "decided": len(set(known) & covered),
        "holds": by("holds"),
        "violated": by("violated"),
        "undecidable": by("undecidable"),
        "undecided": undecided,
        "conflicting": conflicts,
        "source": registry.get("source", ""),
        "closed": not undecided,
    }


#: A waiver's kind. Two very different decisions used to land in the same shape.
#:
#: `not_applicable` is the legitimate one the completeness contract asks for:
#: "this tool does not apply to this target". `ordering_override` is "I am
#: getting past a phase-ordering constraint because phase N is still running",
#: which defeats the gate's entire purpose. `PhaseClosure.waived` was a flat
#: name list and `phase_status` reported both as accounted for, so the only
#: signal was prose in `reason` — the one field the agent writing the waiver
#: controls. The completeness contract depends on a reader distinguishing "we
#: decided this does not apply" from "we needed to get past this". (#3590)
WAIVER_NOT_APPLICABLE = "not_applicable"
WAIVER_ORDERING_OVERRIDE = "ordering_override"
WAIVER_KINDS = (WAIVER_NOT_APPLICABLE, WAIVER_ORDERING_OVERRIDE)


def record_waiver(
    output_dir: Path,
    phase: str,
    tools: tuple[str, ...],
    reason: str,
    *,
    via: str = "",
    kind: str = WAIVER_NOT_APPLICABLE,
) -> dict:
    """Record *tools* as N/A for this target, with *reason*.

    ``tools=("*",)`` waives whatever is still open in *phase* at the moment of
    the call — the honest "I accept this gap" lever. A waiver always carries a
    reason: the point of the gate is that an unrun tool is a decision somebody
    can show, and a blank reason is not one.

    *kind* separates a genuine N/A from an ordering override. ``"*"`` is
    refused for an ordering override: resolving it against whatever happens to
    be open closes out another agent's IN-FLIGHT work — on the reported run it
    would have waived all 24 open p5 tools, including the fuzzing and formal
    work the p5 agent was in the middle of, without telling it. (#3590)
    """
    from audit_core.filelock import artifact_lock

    if phase not in PHASES:
        raise ValueError(f"unknown phase: {phase} (expected one of {', '.join(PHASES)})")
    if not reason.strip():
        raise ValueError("a waiver needs a reason, which is the whole point of it")
    if kind not in WAIVER_KINDS:
        raise ValueError(
            f"unknown waiver kind: {kind} (expected one of {', '.join(WAIVER_KINDS)})")
    if kind == WAIVER_ORDERING_OVERRIDE and ALL in tools:
        raise ValueError(
            "'*' is too blunt for an ordering override: it resolves against "
            "whatever is open at this instant, which closes out another "
            "session's in-flight work. Name the tools"
        )

    path = ledger_path(output_dir)
    with artifact_lock(path):
        data = load_ledger(output_dir)
        if ALL in tools:
            targets = sorted(_phase_closure(data, phase).open_tools)
        else:
            targets = []
            for raw in tools:
                key = canonical_tool(raw)
                if key is None or TOOL_PHASE[key] != phase:
                    raise ValueError(f"{raw!r} is not a tool of phase {phase}")
                targets.append(key)
        for key in targets:
            data["waivers"][key] = {
                "phase": phase, "reason": reason.strip(), "at": _now(),
                "kind": kind,
                **({"via": via} if via else {}),
            }
        _save(output_dir, data)
    return {
        "phase": phase, "waived": targets, "reason": reason.strip(),
        "kind": kind,
    }


@dataclass(frozen=True)
class PhaseClosure:
    """What phase *phase* still owes before a later phase may run."""

    phase: str
    expected: int
    accounted: int
    open_tools: tuple[str, ...] = ()
    degraded: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    errored: tuple[str, ...] = ()
    attempted: int = 0
    #: Accounted tools that ran and DECIDED NOTHING — the coverage fact the four
    #: statuses cannot carry. Reported, never gating. (#3697)
    undecided: tuple[str, ...] = ()
    waived: tuple[str, ...] = ()
    #: The subset of `waived` recorded to get past phase ordering rather than
    #: because the tool does not apply. Surfaced separately so a reader, and
    #: `validate`, can see it. (#3590)
    orderingOverrides: tuple[str, ...] = ()
    #: The fan-out half: which of the phase's specialist lanes were dispatched,
    #: which the lead ran itself, and which nothing accounts for. See
    #: :func:`_specialist_closure`. Never affects :meth:`closed`. (#3697)
    specialists: dict = field(default_factory=dict)
    #: The property half, for the phase that derives and checks invariants.
    #: Unlike `specialists` this DOES gate: an invariant nobody decided is an
    #: untested one, and a tool tally cannot see it. (#3733)
    properties: dict = field(default_factory=dict)
    started: bool = False

    def closed(self) -> bool:
        if self.open_tools:
            return False
        # Only the phase that owns invariant checking carries this debt; every
        # other phase gets an empty, already-closed report.
        return bool(self.properties.get("closed", True))

    def to_dict(self) -> dict:
        return {
            "phase": self.phase,
            "expected": self.expected,
            "accounted": self.accounted,
            "open": list(self.open_tools),
            "degraded": list(self.degraded),
            "skipped": list(self.skipped),
            "errored": list(self.errored),
            "attempted": self.attempted,
            "neverRun": [t for t in self.open_tools if t not in self.errored],
            # "accounted for" and "decided something" are different claims, and
            # only the first was ever reported. (#3697)
            "undecided": list(self.undecided),
            "decidedNothing": len(self.undecided),
            "waived": list(self.waived),
            # Separately, so an ordering override is visible rather than
            # indistinguishable from a considered N/A call. (#3590)
            "orderingOverrides": list(self.orderingOverrides),
            # A phase where the lead did two of four specialists' work itself
            # used to be indistinguishable from one that fanned out fully.
            # (#3697)
            "specialists": {
                k: (list(v) if isinstance(v, tuple) else v)
                for k, v in self.specialists.items()
            },
            "specialistsClosed": bool(self.specialists.get("closed", True)),
            # "the campaign ran" and "the properties were decided" are different
            # claims, and only the first was ever reported. (#3733)
            "properties": {
                k: (list(v) if isinstance(v, tuple) else v)
                for k, v in self.properties.items()
            },
            "propertiesClosed": bool(self.properties.get("closed", True)),
            "started": self.started,
            "closed": self.closed(),
        }


def _phase_closure(data: dict, phase: str) -> PhaseClosure:
    expected = expected_tools(phase)
    runs = data.get("runs", {})
    waivers = data.get("waivers", {})

    satisfied: set[str] = set()
    for tool, entry in runs.items():
        if not isinstance(entry, dict) or entry.get("status") not in ACCOUNTED:
            continue
        satisfied.add(tool)
        # An aggregate runner closes out what it ran (``scan_all`` → every p3
        # detector). Without this the surface CLAUDE.md tells you to run with a
        # single command could never close its own phase.
        satisfied.update(SATISFIED_BY.get(tool, ()))
    satisfied.update(t for t in waivers if isinstance(waivers.get(t), dict))

    accounted = expected & satisfied
    return PhaseClosure(
        phase=phase,
        expected=len(expected),
        accounted=len(accounted),
        open_tools=tuple(sorted(expected - satisfied)),
        degraded=tuple(sorted(
            t for t in accounted
            if isinstance(runs.get(t), dict) and runs[t].get("status") == "degraded"
        )),
        skipped=tuple(sorted(
            t for t in accounted
            if isinstance(runs.get(t), dict) and runs[t].get("status") == SKIPPED
        )),
        undecided=tuple(sorted(
            t for t in accounted
            if isinstance(runs.get(t), dict) and runs[t].get("decided") is False
        )),
        waived=tuple(sorted(t for t in accounted if t in waivers)),
        orderingOverrides=tuple(sorted(
            t for t in accounted
            if isinstance(waivers.get(t), dict)
            and waivers[t].get("kind") == WAIVER_ORDERING_OVERRIDE
        )),
        specialists=_specialist_closure(data, phase),
        properties=_property_closure(data) if phase == PROPERTY_PHASE else {},
        errored=tuple(sorted(t for t in expected
                             if isinstance(runs.get(t), dict)
                             and runs[t].get("status") == ERRORED)),
        attempted=len(expected & set(runs)),
        started=bool(accounted or expected & set(runs)),
    )


def closure(output_dir: Path) -> list[PhaseClosure]:
    """Per-phase closure for the whole pipeline, in order."""
    data = load_ledger(output_dir)
    return [_phase_closure(data, p) for p in PHASES]


def open_before(output_dir: Path, phase: str) -> list[PhaseClosure]:
    """Every phase strictly before *phase* that is not closed."""
    if phase not in PHASES:
        return []
    limit = PHASES.index(phase)
    data = load_ledger(output_dir)
    out = []
    for earlier in PHASES[:limit]:
        rep = _phase_closure(data, earlier)
        if not rep.closed():
            out.append(rep)
    return out


@dataclass
class GateReport:
    """The decision for one attempted call, and why."""

    tool: str
    phase: str
    blocked_by: list[PhaseClosure] = field(default_factory=list)

    def ok(self) -> bool:
        return not self.blocked_by

    def message(self, *, cli: bool = False) -> str:
        """Actionable text: what is open, and how to close or waive it."""
        lines = [
            f"error: phase {self.phase} is gated: {self.tool} cannot run while "
            f"an earlier phase is unfinished",
            "",
        ]
        for rep in self.blocked_by:
            shown = rep.open_tools[:12]
            more = len(rep.open_tools) - len(shown)
            state = "not started" if not rep.started else (
                f"{rep.accounted}/{rep.expected} accounted for")
            lines.append(f"  {rep.phase}: {state}; {len(rep.open_tools)} open")
            lines.append(f"        {', '.join(shown)}{f' … (+{more} more)' if more else ''}")
        first = self.blocked_by[0].phase if self.blocked_by else self.phase
        waive = (
            f"audit-core phase-waive <repo> --phase {first} --tool <name> "
            f'--reason "..."'
            if cli else
            f'phase_waive(repo, phase="{first}", tool="<name>", reason="...")'
        )
        lines += [
            "",
            "Phases run IN ORDER. A waiver is for a tool that does not apply "
            "to this target, never for a phase that has not finished: if an "
            "earlier phase is still running in another session, wait for it "
            "rather than waiving its work out from under it. (#3590)",
            "",
            "Close the phase by running what is open, or record what does not "
            "apply to this target:",
            f"  {waive}",
            '  (use --tool "*" / tool="*" to waive everything still open in a phase)',
        ]
        if cli:
            lines.append("  (override for one command: --allow-open-phases)")
        else:
            lines.append(f"  (override for the session: {_ENV}=off in the server env)")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "error": f"phase {self.phase} is gated on an unfinished earlier phase",
            "tool": self.tool,
            "phase": self.phase,
            "blockedBy": [r.to_dict() for r in self.blocked_by],
            "message": self.message(),
        }


def check_phase_order(tool: str, output_dir: Path) -> GateReport | None:
    """The gate. ``None`` when *tool* is ungated, disabled, or clear to run.

    Cheap by construction — one small JSON read — because it runs before every
    single tool call on both entrypoints.
    """
    if not gate_enabled() or diagnostic_mode():
        return None
    phase = phase_of_tool(tool)
    if phase is None or phase == PHASES[0]:
        return None
    try:
        blocked = open_before(Path(output_dir), phase)
    except OSError:
        return None
    if not blocked:
        return None
    return GateReport(tool=canonical_tool(tool) or tool, phase=phase,
                      blocked_by=blocked)
