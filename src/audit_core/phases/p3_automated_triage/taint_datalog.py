"""Phase 3 — Inter-procedural taint as Datalog over Slither IR (#1988).

Source→sink reachability across call boundaries expressed as ~4 recursive rules
(``logic/rules/taint.dl``) instead of a hand-rolled worklist. Facts come from a
real IR — Slither's ``--print data-dependency`` (already parsed into ``DfgFact``
by ``graph_analysis.parse_slither_data_dependency``) — via a thin adapter, so the
analysis reasons over a sound-ish dependency graph rather than regex proximity.

Graceful degradation is the contract: when Slither is absent the orchestrator
no-ops with a ``skippedReason``. The rule evaluation itself is pure and testable
with hand-authored facts (no toolchain needed).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from audit_core.logic import Datalog
from audit_core.logic.datalog import Const
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset
from audit_core.models import DfgFact, TaintFlowRow, TaintScan
from audit_core.runner import run, slither_compile_flags, which

RULESET = "taint"

# Fact predicates the ruleset consumes. A caller passes any subset.
_FACT_PREDS = ("source", "assign", "passes_to", "param_of", "sink")


@dataclass(frozen=True, slots=True)
class TaintFlow:
    """A tainted value reaching a sink, with the facts along the way (provenance)."""

    variable: str
    sink: str
    path: list[str] = field(default_factory=list)


def assign_facts_from_dfg(dfg_facts: list[DfgFact]) -> list[tuple[Const, ...]]:
    """Convert Slither data-dependency facts into ``assign(Var, Dep)`` rows.

    A ``DfgFact(variable=V, dependsOn=[U1, U2])`` means V's value derives from each
    Ui — exactly the local-flow edge ``assign(V, Ui)`` the taint rules follow.
    Variables are qualified by contract.function so identically-named locals in
    different functions do not collide.
    """
    out: list[tuple[Const, ...]] = []
    for f in dfg_facts:
        scope = f"{f.contract}.{f.function}" if f.function else f.contract
        v = f"{scope}:{f.variable}" if scope else f.variable
        for dep in f.dependsOn:
            u = f"{scope}:{dep}" if scope else dep
            out.append((v, u))
    return out


def taint_flows(
    facts: dict[str, list[tuple[Const, ...]]], *, ruleset_text: str | None = None,
) -> list[TaintFlow]:
    """Run the taint rules over *facts* and return the flagged source→sink flows."""
    engine = Datalog().add_rules(ruleset_text or load_ruleset(RULESET))
    for pred in _FACT_PREDS:
        for row in facts.get(pred) or []:
            engine.add_fact(pred, row)
    model = engine.run(provenance=True)

    flows: list[TaintFlow] = []
    for v, label in model.query("flags"):
        proof = model.why("flags", (v, label))
        flows.append(TaintFlow(
            variable=str(v), sink=str(label), path=leaf_facts(proof)))
    flows.sort(key=lambda fl: (fl.sink, fl.variable))
    return flows


def _expand_against_graph(
    facts: list[tuple[Const, ...]] | None, graph_vars: set[str],
) -> tuple[list[tuple[Const, ...]], set[str]]:
    """Resolve caller-supplied variable names against the dependency graph.

    ``assign_facts_from_dfg`` qualifies every variable as
    ``Contract.function:name`` so identically-named locals cannot collide. A
    caller, though, knows ``amount`` — not
    ``ATokenYieldSource.supplyTokenTo:amount``. Feeding the bare name straight in
    produces ``taint("amount")``, which joins with nothing, so the pass returns
    ``flows: 0`` and the newly-exposed parameter would be as useless as not having
    it: exactly the "empty reads as clean" failure this is meant to remove.

    So an unqualified name expands to **every** graph variable whose local part
    matches it (a name may legitimately occur in several functions), while an
    already-qualified name is used as given. Returns the expanded facts and the
    names that matched nothing — a typo must not look like a clean result. (#3301)
    """
    if not facts:
        return [], set()
    out: list[tuple[Const, ...]] = []
    unmatched: set[str] = set()
    for row in facts:
        if not row:
            continue
        name = str(row[0])
        rest = tuple(row[1:])
        if name in graph_vars:
            out.append(row)
            continue
        matches = [v for v in graph_vars if v.rsplit(":", 1)[-1] == name]
        if not matches:
            unmatched.add(name)
            continue
        out.extend((m, *rest) for m in sorted(matches))
    return out, unmatched


def run_taint_analysis(
    repo: Path,
    *,
    sources: list[tuple[Const, ...]] | None = None,
    sinks: list[tuple[Const, ...]] | None = None,
    skip_tools: bool = False,
) -> dict:
    """Drive Slither data-dependency → taint facts → flagged flows for *repo*.

    Builds ``assign`` facts from Slither's data-dependency IR; *sources* and
    *sinks* (which variables are attacker-influenced / security-sensitive) are
    supplied by the caller (a later pass can derive them from the value-flow /
    control-plane artefacts). No-ops with a ``skippedReason`` when Slither is
    absent — the rule evaluation is covered directly by :func:`taint_flows`.
    """
    repo = Path(repo)
    result: dict = {"tool": "slither (data-dependency)", "ran": False,
                    "skippedReason": "", "flows": []}
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which("slither"):
        result["skippedReason"] = "slither not found on PATH"
        return result

    proc = run(
        ["slither", ".", "--print", "data-dependency", *slither_compile_flags(repo)],
        cwd=repo, timeout=600,
    )
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        parse_slither_data_dependency,
    )

    dfg = parse_slither_data_dependency(text)
    assign = assign_facts_from_dfg(dfg)
    graph_vars = {str(v) for row in assign for v in row}
    src_facts, src_unmatched = _expand_against_graph(sources, graph_vars)
    sink_facts, sink_unmatched = _expand_against_graph(sinks, graph_vars)
    facts = {
        "assign": assign,
        "source": src_facts,
        "sink": sink_facts,
    }
    flows = taint_flows(facts)
    result["ran"] = True
    result["flows"] = [
        {"variable": f.variable, "sink": f.sink, "path": f.path} for f in flows]
    # A name that matched nothing in the graph is the difference between "no flow
    # exists" and "you named a variable this analysis never saw". Reporting it
    # stops a typo from reading as a clean result.
    if src_unmatched or sink_unmatched:
        result["unmatchedNames"] = {
            "sources": sorted(src_unmatched), "sinks": sorted(sink_unmatched),
        }
    # The graph's size is what tells a NAMING mismatch from an EMPTY graph, and
    # it is in hand right here. Without it the unmatched-name message blamed the
    # calling convention on a run where slither had compiled 0 contracts, so no
    # name could have matched — bare, qualified or otherwise — and the operator
    # was sent to rewrite arguments that were already correct. (#3516)
    result["graphSize"] = len(graph_vars)
    result["graphSample"] = sorted(graph_vars)[:8]
    return result


DEFAULT_SINK_LABEL = "sensitive"


class TaintSpecError(ValueError):
    """A source/sink specification that cannot be turned into facts."""


def normalise_taint_spec(spec: object) -> tuple[
    list[tuple[Const, ...]], list[tuple[Const, ...]],
]:
    """Turn a caller's source/sink spec into ``source(V)`` / ``sink(V, Label)`` facts.

    ``run_taint_scan`` has always accepted *sources* and *sinks*, but **neither
    the CLI nor the MCP tool exposed them**, so every real invocation ran the
    Slither dependency graph and then had nothing to join — the pass reported
    ``flows: 0`` and could not, even in principle, flag anything. Exposing the
    parameters is the fix; deriving them from the p1 artefacts is deliberately
    *not*, because ``value-flow.json``/``actors.json`` are site-level while the
    join needs variable names, and bridging that is an inference pass whose
    output would read as evidence (see :func:`run_taint_scan`, #3280). (#3301)

    Accepted shapes, so a hand-written file and an inline MCP argument agree:

    .. code-block:: json

        {"sources": ["amount", "recipient"],
         "sinks": [{"variable": "balances", "label": "state-write"},
                   ["target", "external-call"],
                   "owner"]}

    A bare list is read as *sources*. A sink given as a bare name gets
    :data:`DEFAULT_SINK_LABEL`, because a label is only how the flow is reported —
    omitting it should not be an error that costs the caller the whole run.
    """
    if spec is None:
        return [], []
    if isinstance(spec, list):
        spec = {"sources": spec}
    if not isinstance(spec, dict):
        raise TaintSpecError(
            f"taint spec must be an object or a list of source names, "
            f"got {type(spec).__name__}"
        )

    def _name(v: object, what: str) -> str:
        if not isinstance(v, str) or not v.strip():
            raise TaintSpecError(f"{what} must be a non-empty string, got {v!r}")
        return v.strip()

    sources: list[tuple[Const, ...]] = [
        (_name(s, "source"),) for s in (spec.get("sources") or [])
    ]
    sinks: list[tuple[Const, ...]] = []
    for raw in spec.get("sinks") or []:
        if isinstance(raw, str):
            sinks.append((_name(raw, "sink"), DEFAULT_SINK_LABEL))
        elif isinstance(raw, dict):
            var = _name(raw.get("variable") or raw.get("var"), "sink variable")
            label = raw.get("label") or DEFAULT_SINK_LABEL
            sinks.append((var, _name(label, "sink label")))
        elif isinstance(raw, list | tuple) and len(raw) in (1, 2):
            var = _name(raw[0], "sink variable")
            label = raw[1] if len(raw) == 2 else DEFAULT_SINK_LABEL
            sinks.append((var, _name(label, "sink label")))
        else:
            raise TaintSpecError(
                f"sink must be a name, [name, label], or "
                f'{{"variable": ..., "label": ...}}, got {raw!r}'
            )
    return sources, sinks



def unmatched_name_note(
    un_src: list, un_sink: list,
    graph_size: object = None, graph_sample: list | None = None,
) -> str:
    """Why the supplied names matched nothing, branching on the GRAPH. (#3516)

    The calling convention here is strict and easy to get wrong, which makes a
    convention-blaming message extremely credible -- and it is exactly what an
    operator acts on. On a run where slither compiled 0 contracts they rewrite
    correct arguments, try both forms, and still get UNDECIDED, because the
    graph is empty for an unrelated reason two phases upstream. An empty graph
    and a naming mismatch are trivially distinguishable, and the graph's size is
    in hand at the point the message is written.
    """
    if not (un_src or un_sink):
        return ""
    parts = []
    if un_src:
        parts.append(f"sources {list(un_src)}")
    if un_sink:
        parts.append(f"sinks {list(un_sink)}")
    subject = " and ".join(parts)
    if graph_size == 0:
        return (
            f"{subject} matched nothing because the dependency graph is EMPTY: "
            f"slither compiled 0 contracts, so no name could have matched, "
            f"whatever its form. This is not a naming problem. Check that "
            f"in-scope sources were collected (scope.json inScope vs the paths "
            f"the sources live under) and that slither's --filter-paths did not "
            f"exclude them"
        )
    # The old text named `Contract.function:var`, a third form that does not
    # work -- it cost three attempts on a real run to discover the actual
    # convention. State both forms and give a correct example. (#3324)
    from audit_core.phases.p3_automated_triage.taint_default_spec import (
        SPEC_CONVENTION,
    )

    note = (
        f"{subject} matched no variable in the dependency graph, so those names "
        f"decided nothing. {SPEC_CONVENTION}"
    )
    sample = [str(s) for s in (graph_sample or [])]
    if sample:
        # Showing the available names turns a guess into a lookup.
        note += f" The graph does contain, for example: {', '.join(sample)}."
    return note


def run_taint_scan(
    repo: Path,
    *,
    sources: list[tuple[Const, ...]] | None = None,
    sinks: list[tuple[Const, ...]] | None = None,
    skip_tools: bool = False,
    derive_default: bool = True,
) -> TaintScan:
    """Phase 3 — drive the taint analysis and return a serialisable artefact.

    Thin wrapper over :func:`run_taint_analysis` that maps its result onto the
    :class:`~audit_core.models.TaintScan` artefact. Sources/sinks (which variables
    are attacker-influenced / security-sensitive) are caller-supplied; without
    them Slither still runs and builds the dependency graph but no flow can be
    flagged, and the run reports ``status: skipped`` with a reason rather than a
    clean-looking empty result. No-ops the same way when Slither is absent.

    **Why they are not derived from the p1 artefacts.** The obvious wiring —
    ``value-flow.json`` and ``actors.json`` — does not fit: both are *site*-level
    (``{file, line, externalCall}``, and trust boundaries as prose strings) while
    the reachability join needs *variable* names from Slither's data-dependency
    graph. Mapping one to the other is a real inference pass, not a parameter
    hand-off, so it is left undone rather than approximated into flows that would
    read as evidence. (#3280)

    **A default spec is derived when none is supplied** (``derive_default``, on
    by default). That objection does not apply to the AST: parameter names are
    read directly rather than inferred from site-level facts, and the
    value-holding state is already selected by type. So the common case —
    entrypoint parameters as bare sources, value state as qualified sinks —
    makes the run *decidable* instead of UNDECIDED. An explicit spec always
    wins, and the artefact records which was used. (#3324)
    """
    derived = ""
    # Derivation needs a readable tree; without one there is nothing to read
    # parameter names out of, and the run stays undecided for the existing
    # reason rather than failing.
    can_derive = False
    if derive_default and not sources and not sinks and repo is not None:
        try:
            can_derive = Path(repo).is_dir()
        except TypeError:
            can_derive = False
    if can_derive:
        from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
        from audit_core.phases.p3_automated_triage.taint_default_spec import (
            derive_default_spec,
        )

        spec = derive_default_spec(gather_sources(Path(repo)))
        if spec.decidable:
            sources = [(n,) for n in spec.sources]
            sinks = [(n,) for n in spec.sinks]
            derived = spec.derivedFrom
        else:
            derived = (
                "no default spec could be derived ("
                f"{len(spec.sources)} source(s), {len(spec.sinks)} sink(s): the "
                "join needs both), so this run is undecided for want of a spec, "
                "not for want of flows"
            )

    raw = run_taint_analysis(
        repo, sources=sources, sinks=sinks, skip_tools=skip_tools)
    rows = [
        TaintFlowRow(variable=f["variable"], sink=f["sink"], path=list(f["path"]))
        for f in raw.get("flows", [])
    ]
    ran = bool(raw.get("ran"))
    skipped_reason = str(raw.get("skippedReason", ""))
    unmatched = raw.get("unmatchedNames") or {}
    un_src = list(unmatched.get("sources") or [])
    un_sink = list(unmatched.get("sinks") or [])
    # Names the caller supplied that the dependency graph never contained. If
    # *every* name on one side is unmatched the join has nothing to join again,
    # so the run is as undecided as one with no spec at all — reporting
    # `status: "run", flowCount: 0` there would recreate the exact ambiguity
    # this pass is supposed to remove. (#3301)
    all_src_unmatched = bool(sources) and len(un_src) == len(
        {str(s[0]) for s in (sources or []) if s})
    all_sink_unmatched = bool(sinks) and len(un_sink) == len(
        {str(s[0]) for s in (sinks or []) if s})
    undecided = ran and (
        not (sources or sinks) or all_src_unmatched or all_sink_unmatched
    )
    unmatched_note = unmatched_name_note(
        un_src, un_sink, raw.get("graphSize"), raw.get("graphSample"))
    if not ran:
        note = skipped_reason
    elif derived and not (sources or sinks):
        # The default derivation itself came up empty: say so, rather than
        # letting it read as "no spec was supplied".
        note = derived
        skipped_reason = derived
    elif all_src_unmatched or all_sink_unmatched:
        note = (
            f"{unmatched_note}. Every supplied "
            f"{'source' if all_src_unmatched else 'sink'} was unmatched, so the "
            f"reachability join had nothing to join: this result is UNDECIDED, "
            f"not clean"
        )
        skipped_reason = note
    elif undecided:
        # Without a source/sink pair the reachability join has nothing to join,
        # so this pass cannot produce a flow — ever. Reporting `status: "run"`,
        # `ran: true`, `skippedReason: ""` and `flowCount: 0` made a pass that
        # decided nothing indistinguishable from one that found nothing, with
        # the disclaimer in a `notes` string the terse digest truncates. Say it
        # in the fields the coverage reconciliation actually reads. (#3280)
        from audit_core.phases.p3_automated_triage.taint_default_spec import (
            SPEC_CONVENTION,
        )

        note = ("no sources/sinks supplied, so the reachability join has nothing "
                "to join and this pass cannot flag a flow. An empty result here "
                "is UNDECIDED, not clean. Pass derive_default=True (CLI: omit "
                "--source/--sink) to derive one from the AST, or supply a spec: "
                + SPEC_CONVENTION)
        skipped_reason = note
    else:
        note = f"{len(rows)} source-to-sink flow(s)"
        if derived:
            note = f"{note} (spec derived: {derived})"
        if unmatched_note:
            # A partially-unmatched spec still decided something, but the caller
            # must know which half of their spec was inert.
            note = f"{note}; {unmatched_note}"
    return TaintScan(
        status="run" if (ran and not undecided) else "skipped",
        tool=str(raw.get("tool", "")),
        ran=ran,
        skippedReason=skipped_reason,
        flows=rows,
        flowCount=len(rows),
        notes=note,
    )
