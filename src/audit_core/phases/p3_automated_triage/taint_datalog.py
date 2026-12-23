"""Phase 3 — Inter-procedural taint as Datalog over Slither IR (#1988).

Source→sink reachability across call boundaries expressed as ~4 recursive rules
(``logic/rules/taint.dl``) instead of a hand-rolled worklist. Facts come from a
real IR — Slither's ``--print data-dependency`` (already parsed into ``DfgFact``
by ``graph_analysis.parse_slither_data_dependency``) — via a thin adapter, so the
analysis reasons over a sound-ish dependency graph rather than regex proximity.

The same facts are also read from the source (``logic/fact_extraction.py``). They are the
whole graph when Slither is missing or compiles nothing, and otherwise add the writes its
printer leaves out, such as ``balances[a][b] += amount``. The rule evaluation itself is pure and testable
with hand-authored facts (no toolchain needed).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

from audit_core.logic import Datalog
from audit_core.logic.datalog import Const
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset
from audit_core.models import DfgFact, TaintFlowRow, TaintScan
from audit_core.runner import (
    run,
    slither_compile_flags,
    stale_cache_retry_argv,
    which,
)

RULESET = "taint"

# Fact predicates the ruleset consumes. A caller passes any subset.
_FACT_PREDS = (
    "source", "assign", "passes_to", "param_of", "returns_to", "sink")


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


#: A call site: `callee(a, b)`. The negative lookbehind keeps `x.f(...)` and
#: `Lib.f(...)` out — only a same-contract call has a body whose parameters we
#: can name.
_CALLSITE_RE = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\(")

#: `uint256 shares = ` / `shares = ` immediately before a call site.
_LHS_RE = re.compile(
    r"(?:^|[;{}])\s*(?:[\w\[\]]+(?:\s+(?:memory|storage|calldata))?\s+)?"
    r"([A-Za-z_]\w*)\s*=(?!=)\s*$")

#: A bare identifier argument. A composite expression (`a + b`, `f(x)`) is not
#: emitted: the argument-position join needs one variable, and guessing which
#: sub-term carries the taint would be an invention rather than a fact.
_BARE_ARG_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*$")


def _split_args(text: str, open_paren: int) -> tuple[list[str], int]:
    """The top-level comma-separated arguments of the call at *open_paren*."""
    depth = 0
    args: list[str] = []
    cur: list[str] = []
    i = open_paren
    while i < len(text):
        ch = text[i]
        if ch in "([{":
            depth += 1
            if depth == 1:
                i += 1
                continue
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append("".join(cur))
                return ([a for a in args if a.strip()], i)
        elif ch == "," and depth == 1:
            args.append("".join(cur))
            cur = []
            i += 1
            continue
        if depth >= 1:
            cur.append(ch)
        i += 1
    return ([], len(text))


def call_facts_from_sources(
    sources: list[tuple[str, str]],
) -> dict[str, list[tuple[Const, ...]]]:
    """``param_of`` / ``passes_to`` / ``returns_to`` facts from the AST. (#3648)

    `taint.json` is titled "Inter-procedural Taint" and `taint.dl` carries an
    inter-procedural rule, and **no real invocation could ever fire it**: the
    Slither adapter built `assign` / `source` / `sink` and nothing else, so the
    only rule that crosses a call boundary had an empty premise on every run.
    Every flow the pass could report was a parameter reaching a state write
    inside the same function — nine admin setters on the reported run, and zero
    coverage of the share ledger the whole protocol's accounting rests on.

    The scoping made it structural rather than merely missing: both sides of an
    `assign` edge get the same `Contract.function:` prefix (correctly, #3301 —
    identically-named locals must not collide), so an `assign` edge cannot
    connect two functions even in principle. `passes_to` / `param_of` were the
    only available mechanism and they were never built.

    They are read from audit-core's own frontend rather than from a Slither
    printer: `--print call-graph` gives edges but not argument positions, and
    the AST has the parameter list in hand. Variables are qualified exactly as
    :func:`assign_facts_from_dfg` qualifies them, so the two fact sets join.

    `returns_to(Lhs, Callee)` is the fourth edge shape the ruleset needed:
    `taint.dl` had no rule for a callee's return flowing back to the caller's
    LHS, and that is precisely the edge `shares = _tokensToShares(amount, rate)`
    needs before `totalGlobalShares += shares` can ever be reached.
    """
    from audit_core.frontend import parse_sources
    from audit_core.kernel import strip_noncode

    param_of: list[tuple[Const, ...]] = []
    passes_to: list[tuple[Const, ...]] = []
    returns_to: list[tuple[Const, ...]] = []
    try:
        units = list(parse_sources(sources))
    except (ValueError, TypeError):
        return {"param_of": [], "passes_to": [], "returns_to": []}
    for unit in units:
        for contract in unit.contracts:
            callees = {
                fn.name: fn for fn in contract.functions
                if fn.name and fn.kind in ("function", "modifier")
            }
            for fn in callees.values():
                key = f"{contract.name}.{fn.name}"
                for i, p in enumerate(fn.params):
                    if p.name:
                        param_of.append((key, str(i), f"{key}:{p.name}"))
            for fn in contract.functions:
                if not fn.name or not fn.body.strip():
                    continue
                scope = f"{contract.name}.{fn.name}"
                body = strip_noncode(fn.body)
                for m in _CALLSITE_RE.finditer(body):
                    name = m.group(1)
                    target = callees.get(name)
                    if target is None or name == fn.name:
                        continue
                    args, _end = _split_args(body, m.end() - 1)
                    for i, arg in enumerate(args):
                        bare = _BARE_ARG_RE.match(arg)
                        if bare:
                            passes_to.append(
                                (f"{scope}:{bare.group(1)}", str(i),
                                 f"{contract.name}.{name}"))
                    lhs = _LHS_RE.search(body[:m.start(1)])
                    if lhs:
                        returns_to.append(
                            (f"{scope}:{lhs.group(1)}",
                             f"{contract.name}.{name}"))
    return {"param_of": param_of, "passes_to": passes_to,
            "returns_to": returns_to}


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


#: How many sources the per-file dependency pass will compile. The fallback
#: only fires on a tree `slither .` could not compile at all, which is small by
#: construction; the cap is recorded in the note rather than applied silently.
_PER_FILE_LIMIT = 60


def _first_party_first(rels: list[Path]) -> list[Path]:
    """*rels* with vendored dependency trees moved to the back. (#3732)

    The per-file fallback has a fixed budget, and it spent the whole of it on
    code nobody asked about: the reported target's first 60 sources in path
    order hold 35 stock OpenZeppelin files under
    ``contracts/<project>/@openzeppelin/``, so the graph that came back was
    ``Address.functionCall`` and friends, and not one contract of the audited
    protocol. Ordering is the whole fix — nothing is dropped, so a repo whose
    sources are ALL vendored still gets the same budget spent the same way.

    A path-shape test rather than the engagement scope: ``gather_sources`` reads
    ``inScope`` only as an override and never applies ``outOfScope``, and its
    auto-discovery still looks in ``<repo>/audit-output`` while the default
    output dir has been the sibling since #3509 — a separate defect, filed, and
    not one to fix from inside this fallback.
    """
    from audit_core.phases.p0_scoping.scope_recon import is_npm_scope_dir

    vendored_dirs = {"lib", "node_modules", "vendor", "dependencies"}

    def is_vendored(rel: Path) -> bool:
        return any(
            part in vendored_dirs or is_npm_scope_dir(part)
            for part in rel.parts[:-1]
        )

    return [r for r in rels if not is_vendored(r)] + [
        r for r in rels if is_vendored(r)]


class DependencyGraph(NamedTuple):
    """The dependency IR for a repo, and WHICH of its roots it came from. (#3776)

    The graph used to come back as ``(facts, note)``, where *note* was the only
    record of coverage — prose, written for a human, and read by nobody
    downstream. So a graph unioned from 3 of 11 project roots and a graph from
    all 11 were the same value to :func:`run_taint_scan`, and a zero-flow
    result over the first was reported as ``status: "run"``: analysed and
    clean. Naming the covered and uncovered roots as *data* is what lets the
    caller tell "no tainted flow exists" from "8 of these packages were never
    looked at".
    """

    facts: list[DfgFact]
    note: str
    #: Every Solidity project root under the repo, as the repo labels it.
    roots: tuple[str, ...] = ()
    #: The roots that actually contributed at least one fact — whole-project
    #: or via the per-file fallback.
    analysedRoots: tuple[str, ...] = ()

    @property
    def uncoveredRoots(self) -> tuple[str, ...]:
        """Roots that contributed nothing: UNKNOWN, never clean."""
        covered = set(self.analysedRoots)
        return tuple(r for r in self.roots if r not in covered)

    @property
    def partial(self) -> bool:
        """Whether any root went unanalysed."""
        return bool(self.uncoveredRoots)


def slither_dependency_graph(repo: Path) -> DependencyGraph:
    """Slither's data-dependency IR for *repo*, and how it was obtained. (#3701)

    ``slither .`` is one invocation of one solc over the whole tree, and there
    are two ways that yields nothing to reason over:

    * crytic-compile detects no build system, so the compilation unit is empty
      and the printer emits no table at all;
    * the tree mixes incompatible pragmas (0.6.9, 0.6.11 and ^0.8 in one flat
      folder), so no single compiler can build it.

    Either way the parsed graph comes back EMPTY, every sink the caller named is
    unmatched, and the run reports UNDECIDED while blaming the caller's naming.
    Falling back to one invocation per in-scope source — each with the compiler
    its own pragma admits — recovered a 550-edge graph and 6 flows on a target
    that had reported none.

    Per file *only as a fallback*: on a project with a working build config the
    whole-project unit is both faster and better (it sees cross-file
    inheritance), so it is tried first and kept whenever it produced anything.
    Returns ``(facts, note)`` where *note* is empty when the whole-project run
    was enough.

    **Once per project root, not once per repo.** ``slither .`` from the repo
    root asks one compilation unit to be the whole engagement, and a staged
    multi-project target has no such unit: the reported repo holds 26
    independent Solidity projects under ``contracts/``, each with its own
    remappings and its own vendored ``@openzeppelin/`` at its own version. The
    root run compiled nothing, the fallback then spent its 60-file budget on the
    first few trees in path order, and the graph never reached the perps
    ``Vault`` every sink named — so all 20 sinks came back unmatched and the run
    reported UNDECIDED. Same defect and same shape as #3729 in
    ``standard_static_analyzers`` and #3729/mythril; this was its third copy.
    A single-root repo runs exactly one ``slither .`` from that root, as before.
    (#3732)
    """
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        parse_slither_data_dependency,
    )
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        _find_solidity_project_roots,
        _root_label,
    )

    repo = Path(repo)
    roots = _find_solidity_project_roots(repo) or [repo]
    merged: dict[tuple[str, str, str], DfgFact] = {}
    compiled_roots: list[str] = []
    blank_roots: list[Path] = []
    for root in roots:
        cmd = ["slither", ".", "--print", "data-dependency",
               *slither_compile_flags(root)]
        proc = run(cmd, cwd=root, timeout=600)
        # The same one-shot recovery every `run_slither_json` caller has had
        # since #3474. This path shells slither for a PRINTER, so it never went
        # through that wrapper and never got the retry: a build cache poisoned
        # by a coverage run makes crytic-compile die with `InvalidCompilation`,
        # and this loop read the empty output as "the printer had nothing to
        # say" and moved on. Same run, same tree: `slither` reported 9 of 9
        # roots, `taint_scan` reported 3 of 11. (#3776)
        retry = stale_cache_retry_argv(cmd, root, proc)
        if retry is not None:
            proc = run(retry, cwd=root, timeout=600)
        text = (proc.stdout or "") + "\n" + (proc.stderr or "")
        facts = parse_slither_data_dependency(text)
        if facts:
            compiled_roots.append(_root_label(repo, root))
            for fact in facts:
                merged.setdefault(
                    (fact.contract, fact.function, fact.variable), fact)
        else:
            blank_roots.append(root)

    # A root holding no Solidity at all is not "unanalysed": there is nothing
    # in it to analyse, and counting it would make the coverage warning fire on
    # every run of a target that has one. The reported monorepo's `api` package
    # carries a `hardhat.config.ts` and zero `.sol` files, and a warning that
    # is always on is a warning nobody reads. (#3776)
    coverable = tuple(
        _root_label(repo, r) for r in roots
        if r not in blank_roots or _has_sources(r)
    )
    if merged and not blank_roots:
        return DependencyGraph(list(merged.values()), "", coverable, coverable)

    per_file, fallback_note, reached = _per_file_dependency_graph(
        repo, blank_roots)
    analysed = tuple(
        label for label in coverable
        if label in set(compiled_roots) | set(reached)
    )
    uncovered = [label for label in coverable if label not in set(analysed)]
    for key, fact in per_file.items():
        merged.setdefault(key, fact)
    if not merged:
        return DependencyGraph([], fallback_note or (
            "`slither .` produced no data-dependency output in any of the "
            f"{len(coverable)} project root(s), so the dependency graph is EMPTY"
        ), coverable, analysed)
    if not uncovered and not fallback_note:
        # Every root that HAS Solidity in it produced a table. The blank roots
        # were the Solidity-less ones, and a root with nothing in it to analyse
        # is not a caveat: saying "the graph is INCOMPLETE and nothing is known
        # about " with an empty list is worse than saying nothing. (#3776)
        return DependencyGraph(list(merged.values()), "", coverable, analysed)
    if not fallback_note:
        return DependencyGraph(list(merged.values()), (
            f"{len(compiled_roots)} of {len(coverable)} project root(s) produced "
            f"a data-dependency table ({', '.join(compiled_roots)}); the rest "
            f"produced none and no source of theirs compiled individually "
            f"either, so the graph is INCOMPLETE and nothing is known about "
            f"{', '.join(uncovered)}"
        ), coverable, analysed)
    note = fallback_note
    if compiled_roots:
        note = (
            f"{len(compiled_roots)} of {len(coverable)} project root(s) compiled "
            f"as a whole project ({', '.join(compiled_roots)}); for the rest, "
            f"{note}"
        )
    if uncovered:
        # The count alone left a reader unable to act: "for the rest, `slither
        # .` produced no output" names the three roots that WORKED and leaves
        # the eight that did not to be inferred by subtraction from a list the
        # artefact does not carry. (#3776)
        note = (
            f"{note}. Slither says nothing about {', '.join(uncovered)}, "
            f"which is UNKNOWN rather than clean"
        )
    return DependencyGraph(list(merged.values()), note, coverable, analysed)


def _has_sources(root: Path) -> bool:
    """Whether *root* holds any in-scope Solidity source at all. (#3776)"""
    from audit_core.phases.p1_fingerprinting.fork_delta import iter_source_paths

    return bool(iter_source_paths(root))


def _per_file_dependency_graph(
    repo: Path, blank_roots: list[Path],
) -> tuple[dict[tuple[str, str, str], DfgFact], str, set[str]]:
    """The per-file fallback, over the roots whose project run produced nothing.

    The ``_PER_FILE_LIMIT`` budget is shared across those roots round-robin, so
    one large tree cannot consume it before a later one is reached — the failure
    that left 21 of 26 roots untouched. Within a root, first-party sources go
    first (:func:`_first_party_first`). (#3732)

    Returns the facts, the note, and the LABELS of the roots the fallback
    actually got something out of. Without that third element the caller can
    count how many roots compiled as a project and no more, so a root the
    fallback rescued and a root nothing ever reached are indistinguishable to
    it. (#3776)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import iter_source_paths
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        parse_slither_data_dependency,
    )
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        _root_label,
        slither_solcs_select_args,
    )

    if not blank_roots:
        return {}, "", set()
    per_root = [_first_party_first(iter_source_paths(root)) for root in blank_roots]
    total = sum(len(r) for r in per_root)
    queued: list[tuple[Path, Path]] = []
    for i in range(max((len(r) for r in per_root), default=0)):
        for root, rels in zip(blank_roots, per_root, strict=True):
            if i < len(rels):
                queued.append((root, rels[i]))
    capped = queued[:_PER_FILE_LIMIT]
    if not capped:
        return {}, "", set()
    merged: dict[tuple[str, str, str], DfgFact] = {}
    reached: set[str] = set()
    compiled = 0
    for root, rel in capped:
        per = run(
            ["slither", rel.as_posix(), "--print", "data-dependency",
             "--solc-disable-warnings", *slither_solcs_select_args(root / rel)],
            cwd=root, timeout=600,
        )
        per_text = (per.stdout or "") + "\n" + (per.stderr or "")
        facts = parse_slither_data_dependency(per_text)
        if not facts:
            continue
        compiled += 1
        reached.add(_root_label(repo, root))
        for fact in facts:
            # A flat file inlines its dependencies, so the same contract's table
            # is printed by several units. Keyed on where the variable lives,
            # which is what makes it the same node.
            merged.setdefault((fact.contract, fact.function, fact.variable), fact)
    if not merged:
        return {}, (
            f"`slither .` produced no data-dependency output and neither did "
            f"any of the {len(capped)} in-scope source(s) analysed "
            f"individually, so the dependency graph is EMPTY"
        ), set()
    note = (
        f"`slither .` produced no data-dependency output, so the graph was "
        f"unioned from {compiled} of {len(capped)} in-scope source(s) analysed "
        f"individually"
    )
    if total > len(capped):
        note += (
            f". Only {len(capped)} of {total} sources were analysed, so the "
            f"graph is INCOMPLETE"
        )
    return merged, note, reached


def _join(
    dfg: list[DfgFact], in_scope: list[tuple[str, str]],
    sources: list[tuple[Const, ...]] | None, sinks: list[tuple[Const, ...]] | None,
) -> tuple[dict[str, list[tuple[Const, ...]]], set[str], set[str]]:
    """The facts for the rules, and the source and sink names that match nothing."""
    assign = assign_facts_from_dfg(dfg)
    # The inter-procedural half. Without it `taint.dl`'s third rule has an empty
    # premise and the pass is a LOCAL dataflow analysis wearing an
    # inter-procedural name. (#3648)
    calls = call_facts_from_sources(in_scope)
    graph_vars = {str(v) for row in assign for v in row}
    graph_vars |= {str(row[2]) for row in calls["param_of"]}
    src_facts, src_unmatched = _expand_against_graph(sources, graph_vars)
    sink_facts, sink_unmatched = _expand_against_graph(sinks, graph_vars)
    facts = {"assign": assign, "source": src_facts, "sink": sink_facts, **calls}
    return facts, src_unmatched, sink_unmatched


def flows_in_source(in_scope: list[tuple[str, str]]) -> dict[str, list[str]]:
    """``variable -> path`` for the default sources and sinks, with no external tool."""
    from audit_core.logic.fact_extraction import dependency_facts
    from audit_core.phases.p3_automated_triage.taint_default_spec import derive_default_spec

    spec = derive_default_spec(in_scope)
    facts, _, _ = _join(
        dependency_facts(in_scope), in_scope, [(n,) for n in spec.sources],
        [(n, DEFAULT_SINK_LABEL) for n in spec.sinks])
    return {f.variable: f.path for f in taint_flows(facts)}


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
    control-plane artefacts). The same facts read from the source are added, and
    are all there is when Slither is absent. No-ops with a ``skippedReason`` when
    neither gives an edge.
    """
    repo = Path(repo)
    result: dict = {"tool": "slither (data-dependency)", "ran": False,
                    "skippedReason": "", "flows": []}
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    from audit_core.logic.fact_extraction import dependency_facts
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    in_scope = gather_sources(repo)
    from_source = dependency_facts(in_scope)
    if which("slither"):
        graph = slither_dependency_graph(repo)
    elif from_source:
        graph = DependencyGraph([], "slither not found on PATH")
    else:
        result["skippedReason"] = "slither not found on PATH"
        return result
    dfg, dfg_note = graph.facts, graph.note
    if from_source and not dfg:
        dfg_note += (
            ". The graph was read from the source instead, which does not follow assembly "
            "or values that travel through another contract"
        )
    facts, src_unmatched, sink_unmatched = _join(
        [*dfg, *from_source], in_scope, sources, sinks)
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
    #
    # Counted over the DEPENDENCY graph alone. `graph_vars` also holds the
    # AST-derived `param_of` names, and those are always there — they need no
    # compiler — so an empty Slither graph still measured in the hundreds and
    # the #3516 branch could not fire on the very run it was written for. A
    # state-variable sink can only ever match a dependency-graph name. (#3701)
    dfg_vars = {str(v) for row in facts["assign"] for v in row}
    result["graphSize"] = len(dfg_vars)
    result["graphSample"] = sorted(dfg_vars)[:8]
    result["graphSource"] = dfg_note or (
        "slither . --print data-dependency, and the assignments in the source")
    if dfg_note:
        result["coverageLimitation"] = dfg_note
    # Which project roots reached the graph, as data rather than as prose. This
    # is what lets `run_taint_scan` refuse to call a zero-flow run clean when
    # most of the codebase never entered the graph at all. (#3776)
    #
    # A root Slither could not compile still counts when its source gave
    # dependencies: those are in the graph the join ran over.
    read = {
        root for root in graph.uncoveredRoots
        if dependency_facts([(p, t) for p, t in in_scope
                             if root == "." or p.startswith(f"{root}/")])
    }
    result["rootCoverage"] = {
        "total": len(graph.roots),
        "analysed": [r for r in graph.roots if r in read or r in graph.analysedRoots],
        "uncovered": [r for r in graph.uncoveredRoots if r not in read],
    }
    if read:
        result["coverageLimitation"] = (
            f"{result.get('coverageLimitation', '')}. Slither gave nothing for "
            f"{', '.join(sorted(read))}, so only the source was read there"
        ).lstrip(". ")
    # An operator reading "Inter-procedural Taint ... 9 flows" had no way to
    # know the ceiling. State how many cross-call edges the run actually had:
    # zero means every reported flow is same-function, whatever the title says.
    result["interproceduralFacts"] = {
        "passesTo": len(facts["passes_to"]),
        "paramOf": len(facts["param_of"]),
        "returnsTo": len(facts["returns_to"]),
    }
    if not facts["passes_to"] and not facts["returns_to"]:
        interprocedural = (
            "no inter-procedural fact was extracted, so no flow could cross a "
            "call boundary. Every flow reported here is a same-function edge, "
            "and absence of a cross-call flow is UNKNOWN rather than clean"
        )
        existing = str(result.get("coverageLimitation", ""))
        result["coverageLimitation"] = (
            f"{existing}; {interprocedural}" if existing else interprocedural)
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
            f"slither produced no data-dependency table, so no name could have "
            f"matched, whatever its form. This is NOT a naming problem and "
            f"rewriting the spec cannot fix it. The graph is built by "
            f"`slither --print data-dependency`; check that it compiles the "
            f"in-scope sources at all (a tree with no build config, or one "
            f"mixing incompatible pragmas, compiles to nothing as a whole "
            f"project), and that scope.json inScope names the paths the "
            f"sources actually live under"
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
            # The rule joins `sink(V, Label)`: without a label no flow is ever reported.
            sinks = [(n, DEFAULT_SINK_LABEL) for n in spec.sinks]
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
    # A zero-flow result is only clean if the codebase was actually looked at.
    # On an 11-root monorepo where 8 roots never reached the dependency graph,
    # `status: "run", flowCount: 0` is a statement about 3 packages presented
    # as a statement about the protocol — the coverage was in a prose
    # `coverageLimitation` no consumer reads. Flows that WERE found still stand
    # (a found flow is a found flow, however partial the graph), so only the
    # empty result is demoted. (#3776)
    coverage = raw.get("rootCoverage") or {}
    uncovered_roots = [str(r) for r in (coverage.get("uncovered") or [])]
    covered_roots = [str(r) for r in (coverage.get("analysed") or [])]
    partial_coverage = ran and not rows and bool(uncovered_roots)
    undecided = ran and (
        not (sources or sinks)
        or all_src_unmatched
        or all_sink_unmatched
        or partial_coverage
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
    elif partial_coverage:
        # Reported ahead of the unmatched-name branch on purpose: when a root
        # never reached the graph, the names declared in it CANNOT match, so
        # blaming the caller's naming convention there sends them to rewrite
        # arguments that were already right. The coverage is the explanation
        # and the unmatched list is its symptom. (#3776)
        total = int(coverage.get("total") or 0)
        note = (
            f"no source-to-sink flow was found, but only {len(covered_roots)} "
            f"of {total} Solidity project root(s) reached the dependency graph "
            f"({', '.join(covered_roots) or 'none'}). Nothing entered it from "
            f"{', '.join(uncovered_roots)}, so no flow through those could have "
            f"been found even in principle: this result is UNDECIDED, not clean"
        )
        if unmatched_note:
            note = f"{note}. {unmatched_note}"
        skipped_reason = note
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
        # Name the sinks the flows actually REACHED. Without them the note read
        # "18 source-to-sink flow(s); sinks ['FastPriceFeed.prices', …] matched
        # no variable" — a flow count and a list of sink names joined by a
        # semicolon, where the list is the UNMATCHED half. Two phase leads read
        # that list as the sinks the taint reached and drew opposite conclusions
        # about coverage from it. The reached set is in hand right here. (#3775)
        note = f"{len(rows)} source-to-sink flow(s)"
        # `row.sink` is the datalog LABEL ("sensitive"), not the variable the
        # flow reached — naming it would have replaced one useless list with
        # another. The reached node is `row.variable`, scoped
        # `Contract.function:Contract.stateVar`; the part after the colon is
        # the `Contract.stateVar` form the spec's sinks are written in, which
        # is what makes "reached" and "unmatched" comparable at a glance.
        reached = sorted({
            str(r.variable).rsplit(":", 1)[-1] for r in rows if r.variable
        })
        if reached:
            note = f"{note} reaching sink(s) {reached}"
        if derived:
            note = f"{note} (spec derived: {derived})"
        if unmatched_note:
            # A partially-unmatched spec still decided something, but the caller
            # must know which half of their spec was inert — and must not read
            # the inert half as the reached half.
            note = (
                f"{note}. SEPARATELY, and NOT among the sink(s) reached above: "
                f"{unmatched_note}"
            )
    # The three fields that tell a naming mistake from a degenerate graph were
    # computed by `run_taint_analysis` and then dropped on the floor here, so
    # the artefact carried the accusation ("your sinks matched nothing") without
    # any of the evidence that would refute it. A caller reading taint.json
    # could not see that the graph had 0 nodes. (#3701)
    return TaintScan(
        status="run" if (ran and not undecided) else "skipped",
        tool=str(raw.get("tool", "")),
        ran=ran,
        skippedReason=skipped_reason,
        flows=rows,
        flowCount=len(rows),
        notes=note,
        graphSize=int(raw.get("graphSize") or 0),
        graphSample=[str(v) for v in (raw.get("graphSample") or [])],
        graphSource=str(raw.get("graphSource", "")),
        unmatchedNames={"sources": un_src, "sinks": un_sink},
        coverageLimitation=str(raw.get("coverageLimitation", "")),
    )
