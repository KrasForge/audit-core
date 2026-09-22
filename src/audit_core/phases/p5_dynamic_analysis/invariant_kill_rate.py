"""Phase 5.10b — mutation kill-rate of audit-core's *generated invariants*. (#3372)

``mutation_testing`` (#5.10) measures **the target's test-suite adequacy**: it
seeds mutants and reports which the *target's tests* fail to kill.  It says
nothing about whether audit-core's own derivation stack — ``invariant_library``,
``invariant_families``, the miner, the #3351-#3366 methods — would catch them.

That second measure is the stronger claim about the derivation layer, and it is
the one the repo has never had.  Corpus recall (#3305) depends entirely on
corpus coverage (92 of 102 Web3Bugs targets unrun) and is noisy.  **Mutation
kill-rate does not**: seed a fault, ask whether a derived invariant catches it.
"our invariants kill 78% of the mutants in this contract" is a statement about
the invariants, on any target, with no labelled ground truth required.

So this points the mutants at the *generated* harness instead of the target's
suite.  Same plan, same patch-run-restore (``mutation_testing.applied_mutant``,
extracted rather than reimplemented — two copies of "patch, run, restore" is one
too many when the second one's whole job is to be comparable to the first), a
different thing under test:

- **Baseline first.**  A property that does not HOLD on the unmutated tree
  cannot distinguish a mutant from the original, so it is excluded from scoring
  and recorded with the reason.  Without that gate a permanently-red property
  "kills" every mutant and the score is a number about nothing — the same trap
  ``_forge_suite_is_green`` exists to close for the adequacy score.
- **Per-mutant attribution.**  Which invariants killed each mutant, not just how
  many, because "which" is what tells you whether a *method* is pulling weight.
- **A mutant nothing kills is a gap in the DERIVATION**, not in the target's
  tests.  It is a lead to add a family or a manual invariant, and it is reported
  as such.
- **Cross-check against discharge (#3369).**  A candidate discharge calls a
  *tautology* checks nothing, so it must kill **zero** mutants.  A tautology that
  kills, or a contingent that kills nothing, is a bug in one of the two passes,
  and which one is not decidable from here — so it is flagged, not resolved.

**The gate.**  #3304 established "no new family ships without a measured
false-positive rate first."  Kill-rate is the complement: no new derivation
method ships without a measured kill-rate, so every method carries both a
FP-rate (does it fire on correct code?) and a kill-rate (does it catch injected
bugs?).  ``gate`` names the methods that have one and the methods that do not.

**Offline-first.**  With no ``forge``, no compiled harness or no mutants, the
plan and the list of invariants that *would* run are still emitted, the score
stays ``None`` (unmeasured, never zero) and ``skippedReason`` says which.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from audit_core import runner
from audit_core.models import (
    CampaignIntensity,
    DischargeCrossCheck,
    InvariantKillRate,
    InvariantKillScore,
    MethodKillScore,
    Mutant,
    MutantKill,
)

PHASE = "invariant-kill-rate"

#: How many mutants are executed by default.  Each one is a full `forge test`
#: over the harness, so the whole plan is hours on a real target.  0 = census.
DEFAULT_MAX_MUTANTS = 60

#: Per-run ceiling for a harness `forge test`, seconds — the same constant
#: ``mutation_testing`` carried, with the same defect, so it derives from the
#: same helper instead of being a second copy of the number.
#: ``run_timeout(None)`` is the BASELINE's ceiling: the baseline harness runs
#: unmutated, so it cannot be hung by a mutation, and capping it at a hang
#: detector's threshold reported a large suite as one that "executed 0 tests".
#: Each mutant is then bounded by a multiple of what the baseline actually
#: took, which is a hang detector calibrated against this tree. (#3880)
def _test_timeout(baseline_seconds: float | None = None) -> int:
    from audit_core.phases.p5_dynamic_analysis.mutation_testing import run_timeout

    return run_timeout(baseline_seconds)


#: The whole campaign's wall-clock ceiling.
_CAMPAIGN_TIMEOUT = 3600

#: Properties whose evidence marks them as already-known-false.  They are
#: emitted as a fix-branch regression gate and are SUPPOSED to fail on the
#: audited commit, so counting their failures as kills would score the
#: derivation layer on properties a PoC already proved violable.
_EXPECTED_RED_EVIDENCE = "proven-violable"

#: Discharge verdicts and what each predicts about kills.
_VERDICT_TAUTOLOGY = "tautology"
_VERDICT_CONTINGENT = "contingent"


# ── pure core ───────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class HarnessProperty:
    """One generated invariant compiled into a runnable harness function."""

    id: str
    function: str
    evidence: str = ""
    methods: tuple[str, ...] = ()


def parse_forge_test_status(raw: str) -> dict[str, str]:
    """``forge test --json`` output in, ``{function name: pass|fail}`` out.

    Keyed by the bare function name (``invariant_foo``), because that is what
    ties a harness result back to the property that generated it — the JSON key
    carries the signature (``invariant_foo()``) and, for a fuzz test, its
    parameter types.

    Unparseable output yields ``{}``: a mutant whose run produced nothing
    readable is *not measured*, and inventing "no invariant killed it" from a
    parse failure would inflate the derivation-gap list with phantoms.
    """
    if not raw or not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, str] = {}
    for suite in data.values():
        if not isinstance(suite, dict):
            continue
        results = suite.get("test_results")
        rows: list[tuple[str, object]] = []
        if isinstance(results, dict):
            rows = list(results.items())
        elif isinstance(results, list):
            rows = [
                (str(r.get("test") or r.get("name") or ""), r)
                for r in results if isinstance(r, dict)
            ]
        for key, value in rows:
            if not isinstance(value, dict):
                continue
            name = str(value.get("test") or value.get("name") or key)
            name = name.split("(")[0].strip()
            if not name:
                continue
            status = str(value.get("status") or "")
            out[name] = "pass" if status == "Success" else "fail"
    return out


def method_labels(
    consolidated: Mapping | None, derivation: Mapping | None,
) -> dict[str, tuple[str, ...]]:
    """``{invariant id: derivation methods}`` from the consolidated artefact.

    An invariant's method is the artefact that stated it.  For the p5 derivation
    engine that is too coarse to gate on — every #3351-#3366 method lands in the
    same file — so a derivation-sourced entry is labelled with its taxonomy
    *family* as well, which is what actually distinguishes one method from the
    next.
    """
    families: dict[str, str] = {}
    if isinstance(derivation, Mapping):
        for cand in derivation.get("candidateInvariants") or []:
            if isinstance(cand, Mapping) and cand.get("id"):
                families[str(cand["id"])] = str(cand.get("family") or "")

    out: dict[str, tuple[str, ...]] = {}
    if not isinstance(consolidated, Mapping):
        return out
    for entry in consolidated.get("invariants") or []:
        if not isinstance(entry, Mapping) or not entry.get("id"):
            continue
        labels: list[str] = []
        for src in entry.get("sources") or []:
            if not isinstance(src, Mapping):
                continue
            artefact = str(src.get("artifact") or "")
            base = artefact.rsplit("/", 1)[-1].removesuffix(".json")
            if not base:
                continue
            family = families.get(str(src.get("id") or ""))
            labels.append(f"{base}:{family}" if base ==
                          "invariant-derivation" and family else base)
        out[str(entry["id"])] = tuple(dict.fromkeys(labels)) or ("unattributed",)
    return out


def harness_properties(
    suite: Mapping | None, methods: Mapping[str, tuple[str, ...]],
) -> list[HarnessProperty]:
    """The compiled properties this pass can score, in artefact order."""
    if not isinstance(suite, Mapping):
        return []
    out: list[HarnessProperty] = []
    for prop in suite.get("properties") or []:
        if not isinstance(prop, Mapping):
            continue
        pid = str(prop.get("id") or "")
        fn = str(prop.get("function") or "")
        if not fn:
            continue
        out.append(HarnessProperty(
            id=pid or fn,
            function=fn,
            evidence=str(prop.get("evidence") or ""),
            methods=tuple(methods.get(pid, ("unattributed",))),
        ))
    return out


def scorable_properties(
    props: Sequence[HarnessProperty], baseline: Mapping[str, str],
) -> tuple[list[HarnessProperty], list[dict]]:
    """Split the properties into "holds on the original" and "cannot score".

    Three exclusions, each with a reason recorded rather than a silent drop:

    * ``proven-violable`` — emitted as a fix-branch regression gate and expected
      to FAIL on the audited commit.  Counting those failures as kills would
      score the derivation layer on properties a PoC already proved false.
    * fails on the unmutated tree — it cannot distinguish a mutant from the
      original, so every mutant would read as killed.
    * never ran in the baseline — no evidence either way, and a property with no
      baseline observation must not be credited with kills.
    """
    keep: list[HarnessProperty] = []
    excluded: list[dict] = []
    for p in props:
        if p.evidence == _EXPECTED_RED_EVIDENCE:
            excluded.append({
                "id": p.id, "function": p.function,
                "reason": ("regression property: already proven violable, so it "
                           "is expected to fail on the audited commit and its "
                           "failure is not a kill"),
            })
            continue
        status = baseline.get(p.function)
        if status is None:
            excluded.append({
                "id": p.id, "function": p.function,
                "reason": "did not run in the baseline, so it has no observation to score against",
            })
            continue
        if status != "pass":
            excluded.append({
                "id": p.id, "function": p.function,
                "reason": ("does not hold on the unmutated tree, so it cannot "
                           "distinguish a mutant from the original"),
            })
            continue
        keep.append(p)
    return keep, excluded


def killers(
    props: Sequence[HarnessProperty], mutant_status: Mapping[str, str],
) -> list[str]:
    """Which of *props* killed this mutant.

    A kill is "fails on the mutant" — the property held on the original by
    construction (:func:`scorable_properties` guarantees it), so a failure here
    is the mutant and nothing else.  A property that did not run against the
    mutant is not a kill: a harness that failed to compile under the mutation
    reports nothing, and reading silence as a kill would score the derivation
    layer for the compiler's work.
    """
    return [p.id for p in props if mutant_status.get(p.function) == "fail"]


def score_methods(
    props: Sequence[HarnessProperty],
    kills_by_prop: Mapping[str, int],
    scored: int,
) -> list[MethodKillScore]:
    """Per-derivation-method kill-rate: the number a new method must report."""
    by_method: dict[str, list[str]] = {}
    for p in props:
        for m in p.methods or ("unattributed",):
            by_method.setdefault(m, []).append(p.id)
    out: list[MethodKillScore] = []
    for method, ids in sorted(by_method.items()):
        killed = sum(kills_by_prop.get(i, 0) for i in ids)
        out.append(MethodKillScore(
            method=method,
            invariants=len(ids),
            mutantsKilled=killed,
            killRate=round(killed / scored, 4) if scored else None,
        ))
    return out


def cross_check_discharge(
    discharge: Mapping | None,
    kills_by_prop: Mapping[str, int],
    scored: int,
) -> list[DischargeCrossCheck]:
    """Compare each discharge verdict against the measured kills. (#3369)

    Mutation score is an *independent* confirmation of the discharge verdict, so
    a disagreement is evidence of a bug in one of the two passes.  Which one is
    not decidable from here, and pretending otherwise would turn a useful signal
    into a wrong accusation — so the divergence is flagged with both numbers and
    left for a human.
    """
    if not isinstance(discharge, Mapping) or not scored:
        return []
    out: list[DischargeCrossCheck] = []
    for row in discharge.get("verdicts") or []:
        if not isinstance(row, Mapping):
            continue
        inv = str(row.get("id") or row.get("invariantId") or "")
        verdict = str(row.get("verdict") or "")
        if not inv or inv not in kills_by_prop:
            continue
        killed = kills_by_prop.get(inv, 0)
        if verdict == _VERDICT_TAUTOLOGY and killed:
            out.append(DischargeCrossCheck(
                invariantId=inv, verdict=verdict, mutantsKilled=killed,
                divergence=True,
                note=("discharge proved this checks nothing, yet it killed "
                      f"{killed} mutant(s). One of the two passes is wrong: "
                      "either the abstraction dropped a constraint or the "
                      "harness function does not encode this invariant"),
            ))
        elif verdict == _VERDICT_CONTINGENT and not killed:
            out.append(DischargeCrossCheck(
                invariantId=inv, verdict=verdict, mutantsKilled=0,
                divergence=True,
                note=("discharge called this a genuine property, yet it killed "
                      "no mutant. Either no mutant reached its state, or it is "
                      "weaker than the discharge abstraction suggests"),
            ))
        else:
            out.append(DischargeCrossCheck(
                invariantId=inv, verdict=verdict, mutantsKilled=killed,
                divergence=False,
            ))
    return out


def build_gate(methods: Sequence[MethodKillScore]) -> dict:
    """The #3304-parallel gate payload: which methods carry a measured number.

    A method with a ``None`` kill-rate is **unmeasured**, which is exactly the
    state the gate exists to refuse — reporting it as 0% would let a method ship
    on a number nobody produced.
    """
    measured = [m.method for m in methods if m.killRate is not None]
    unmeasured = [m.method for m in methods if m.killRate is None]
    return {
        "rule": ("no new derivation method ships without a measured mutant "
                 "kill-rate, mirroring the #3304 false-positive-rate rule"),
        "methodsMeasured": measured,
        "methodsUnmeasured": unmeasured,
        "satisfied": bool(measured) and not unmeasured,
    }


def bench_metric(result: Mapping | None) -> dict | None:
    """The corpus-independent bench metric, for folding beside #3305 recall.

    ``None`` when nothing was measured, so an unrun pass contributes no number
    rather than a zero.
    """
    if not isinstance(result, Mapping):
        return None
    rate = result.get("invariantKillRate")
    if rate is None:
        return None
    return {
        "metric": "invariantKillRate",
        "value": rate,
        "mutantsScored": result.get("mutantsScored", 0),
        "mutantsKilled": result.get("mutantsKilled", 0),
        "invariantsScored": result.get("invariantsScored", 0),
        # The point of the metric: it needs no labelled ground truth, so it is
        # measurable on the 92 of 102 corpus targets that have never been run
        # and on every target that is not in the corpus at all.
        "corpusIndependent": True,
        "labelledBugsRequired": False,
        "byMethod": [
            {"method": m.get("method", ""), "killRate": m.get("killRate")}
            for m in (result.get("perMethod") or []) if isinstance(m, Mapping)
        ],
    }


# ── shell ───────────────────────────────────────────────────────────────────


def _mutants_from(mutation: Mapping | None) -> list[Mutant]:
    """Rebuild the plan's mutants from ``mutation-test.json``."""
    if not isinstance(mutation, Mapping):
        return []
    out: list[Mutant] = []
    for row in mutation.get("mutants") or []:
        if not isinstance(row, Mapping):
            continue
        try:
            line = int(row.get("line") or 0)
        except (TypeError, ValueError):
            continue
        mut = Mutant(
            file=str(row.get("file") or ""),
            line=line,
            operator=str(row.get("operator") or ""),
            original=str(row.get("original") or ""),
            mutated=str(row.get("mutated") or ""),
            snippet=str(row.get("snippet") or ""),
        )
        mut.id = str(row.get("id") or "")
        if mut.file and mut.original:
            out.append(mut)
    return out


def _binder_paths(repo: Path) -> list[Path]:
    """Every Solidity file under the Foundry test root that binds the suite.

    Sorted with the *implemented* binders first: audit-core's own generated
    ``ConsolidatedInvariantsBound`` reverts in ``_deployTarget()`` until someone
    writes the fixture, so running it would measure the revert rather than the
    invariants.  When an auditor has bound the suite for real somewhere else in
    the test tree, that file is the one with something to score.

    The "is this concrete?" question is answered by
    :func:`invariant_suite.binds_suite_concretely`, not by a second regex here:
    the abstract harness carries a NatSpec example of its own binding, so a
    reader that does not strip comments finds the file it is trying to avoid.
    And "is it IMPLEMENTED?" is now :func:`invariant_suite.binds_suite_runnably`
    for the same reason. This module had the right test — the ``BIND_REVERT``
    sentinel, which is content — while ``has_concrete_binding`` next door asked
    it by filename, so the two lanes disagreed about whether the same tree was
    bound. (#3874)
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
        binds_suite_concretely,
        binds_suite_runnably,
    )

    root = runner.foundry_test_dir(repo)
    if not root.is_dir():
        return []
    unbound: list[Path] = []
    bound: list[Path] = []
    for path in sorted(root.rglob("*.sol")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not binds_suite_concretely(text):
            continue
        (bound if binds_suite_runnably(text) else unbound).append(path)
    return bound + unbound


def _harness_match_path(repo: Path, suite: Mapping | None) -> tuple[str, str]:
    """``(--match-path for the RUNNABLE harness, why there is none)``.

    **Not** the ``engine: foundry`` file the suite lists.  ``render_foundry``
    emits ``ConsolidatedInvariants`` as an **abstract** contract over a
    ``_deployTarget()`` hook — deployment is the half a generator cannot guess —
    and ``forge test`` instantiates nothing abstract.  So ``--match-path`` on
    that file collected 0 tests on *every* target, the baseline gate refused,
    and the kill-rate was permanently unmeasurable on the one harness audit-core
    itself generates.  What has to run is the CONCRETE subclass: the generated
    ``ConsolidatedInvariantsBound.t.sol``, or whichever file in the Foundry test
    tree an auditor bound the suite in. (#3372)

    Deliberately still not the whole audit-core test subdir: the halmos and
    echidna files in it hold the same predicates under different entry points,
    so including them would double-count every kill.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
        FOUNDRY_CONTRACT,
    )

    test_dir = str((suite or {}).get("testDir") or "")
    if not test_dir:
        return "", "the invariant suite recorded no Foundry harness file to run"
    foundry = ""
    for f in (suite or {}).get("files") or []:
        if isinstance(f, Mapping) and f.get("engine") == "foundry":
            foundry = str(f.get("path") or "")
            break
    if not foundry:
        return "", "the invariant suite recorded no Foundry harness file to run"

    binders = _binder_paths(repo)
    if not binders:
        return "", (
            f"the generated suite `{FOUNDRY_CONTRACT}` is an abstract contract "
            f"and nothing in the Foundry test tree inherits it concretely, so "
            f"`forge test` instantiates it never and its properties are UNRUN. "
            f"Bind it with a concrete subclass implementing `_deployTarget()`"
        )
    try:
        return str(binders[0].relative_to(repo)), ""
    except ValueError:
        return str(binders[0]), ""


def _run_harness(
    repo: Path, match_path: str, timeout: int | None = None,
) -> tuple[dict[str, str], str, float]:
    """Run the invariant harness once.  Returns (per-test status, error, secs).

    The elapsed time is returned because the BASELINE's is what every mutant's
    ceiling is derived from: a mutant is hung relative to how long the same
    harness takes unmutated, not relative to a constant. (#3880)
    """
    cmd = ["forge", "test", "--match-path", match_path, "--json"]
    started = time.monotonic()
    try:
        proc = runner.run(
            cmd, cwd=repo,
            timeout=_test_timeout() if timeout is None else timeout,
        )
    except OSError as exc:
        return {}, f"{type(exc).__name__}: {exc}", time.monotonic() - started
    elapsed = time.monotonic() - started
    skip = runner.result_skip_reason(proc)
    if skip:
        return {}, skip, elapsed
    return parse_forge_test_status(getattr(proc, "stdout", "") or ""), "", elapsed


def run_invariant_kill_rate(
    repo: Path,
    *,
    mutation: Mapping | None = None,
    suite: Mapping | None = None,
    consolidated: Mapping | None = None,
    derivation: Mapping | None = None,
    discharge: Mapping | None = None,
    max_mutants: int = DEFAULT_MAX_MUTANTS,
    skip_tools: bool = False,
) -> InvariantKillRate:
    """Score the generated invariants by how many seeded mutants they kill.

    Every degradation keeps the plan and reports the reason, because "the plan
    exists and the score is unmeasured" and "the invariants killed nothing" are
    opposite conclusions that the same empty artefact would otherwise carry.
    """
    # This pass patches the same sources through the same context manager, so
    # it inherits the same crash exposure and the same repair: a mutant an
    # earlier SIGKILLed campaign left applied is undone before anything here
    # reads the tree. (#3790)
    from audit_core.build_roots import foundry_root_for_paths
    from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
        TEST_TIMEOUT_VAR,
        applied_mutant,
        campaign_intensity,
        intensity_note,
        mutation_sandbox,
        restore_pending_mutant,
        run_timeout,
    )

    repo = Path(repo).resolve()
    build_root, build_reason = foundry_root_for_paths(repo, [
        str((suite or {}).get("testDir") or ""),
        *[str(f.get("path") or "") for f in (suite or {}).get("files", [])
          if isinstance(f, Mapping)],
    ])
    # Keep the complete workspace in the sandbox for sibling dependencies;
    # only the compiler working directory moves to the owning build root.
    build_relative = build_root.relative_to(repo) if build_root else Path(".")
    recovery_note = restore_pending_mutant(repo)

    methods = method_labels(consolidated, derivation)
    props = harness_properties(suite, methods)
    mutants = _mutants_from(mutation)
    match_path, unbound_reason = _harness_match_path(build_root or repo, suite)

    plan = [
        MutantKill(mutantId=m.id, file=m.file, line=m.line, operator=m.operator,
                   snippet=m.snippet, status="not-run")
        for m in mutants
    ]

    def _unmeasured(
        status: str, reason: str, intensity: CampaignIntensity | None = None,
    ) -> InvariantKillRate:
        return InvariantKillRate(
            status=status, skippedReason=reason, degraded=True,
            invariantsPlanned=len(props), mutantsPlanned=len(mutants),
            campaignIntensity=intensity,
            perMutant=plan,
            perInvariant=[
                InvariantKillScore(invariantId=p.id, function=p.function,
                                   methods=list(p.methods))
                for p in props
            ],
            gate=build_gate(score_methods(props, {}, 0)),
            notes=(
                (f"RECOVERED: {recovery_note}. " if recovery_note else "")
                + f"NO invariant kill-rate: {reason}. The plan stands "
                f"({len(mutants)} mutant(s), {len(props)} generated invariant(s) "
                f"that WOULD run), and the derivation layer's kill-rate is "
                f"UNMEASURED, not zero."
            ),
        )

    if not props:
        return _unmeasured(
            "no-invariants",
            "no generated invariant compiled into a runnable harness function")
    if not mutants:
        return _unmeasured(
            "no-mutants",
            "the mutation plan is empty, so there is no seeded fault to catch")
    if skip_tools:
        return _unmeasured("planned", "tool execution was disabled (skip_tools)")
    if not runner.which("forge"):
        return _unmeasured("planned", "forge is not installed")
    if build_root is None:
        return _unmeasured("planned", build_reason)
    if not match_path:
        return _unmeasured("planned", unbound_reason)

    kills_by_prop: dict[str, int] = {}
    executed = 0
    stopped_early = ""

    # This pass seeds the same mutants as `mutation-test`, so it carries the
    # same hazard and takes the same cure: the campaign runs in an isolated copy
    # of the tree, so the sibling p5 lanes running CONCURRENTLY with it never
    # compile a seeded fault as the target's own source. The baseline runs in
    # the sandbox too — a baseline measured in one tree and mutants in another
    # would score every mutant against a build that is not theirs. (#3819)
    with mutation_sandbox(repo) as (tree, sandbox_note):
        if tree is None:
            return _unmeasured("planned", sandbox_note)

        # What the harness runs AT, read before anything is scored so a run
        # that never scores still says what it was attempted at. (#3880)
        execution_root = tree / build_relative
        intensity = campaign_intensity(execution_root, {})
        baseline, error, baseline_secs = _run_harness(execution_root, match_path)
        if error or not baseline:
            # The empty-baseline case IS the #3530 gate: a `--match-path` that
            # selects nothing leaves every mutant "passing", which would score as
            # 100% survival. Refusing here is what keeps that from reading as a
            # measured 0% kill-rate for the derivation layer.
            if error.startswith("timed out"):
                # An unmutated baseline cannot be hung by a mutation, so this is
                # a large harness, not a stuck one, and calling it "executed 0
                # tests" names the wrong cause. (#3880)
                return _unmeasured(
                    "planned",
                    f"the baseline harness run {error}, so no mutant has a "
                    f"baseline to be different FROM. It runs UNMUTATED, so this "
                    f"is a harness that is large rather than one that hangs: "
                    f"raise the ceiling with {TEST_TIMEOUT_VAR}=<seconds>",
                    intensity)
            return _unmeasured(
                "planned",
                "the baseline harness run executed 0 tests, so no mutant could be "
                "distinguished from the original and every one would read as "
                "surviving"
                + (f" ({error})" if error else
                   f" (`--match-path {match_path}` matched no test)"),
                intensity)

        scored_props, excluded = scorable_properties(props, baseline)
        if not scored_props:
            result = _unmeasured(
                "planned",
                "no generated invariant HOLDS on the unmutated tree, so none can "
                "distinguish a mutant from the original",
                intensity)
            result.excludedInvariants = excluded
            return result

        limit = len(mutants) if max_mutants <= 0 else max_mutants
        mutant_timeout = run_timeout(baseline_secs)
        deadline = time.monotonic() + _CAMPAIGN_TIMEOUT
        kills_by_prop = {p.id: 0 for p in scored_props}

        # Paired by position, not by mutant id: `plan` was built from `mutants` in
        # order, and a hand-edited mutation artefact can carry a blank or duplicated
        # id, which an id-keyed lookup would silently stamp onto the wrong row.
        for row, mut in zip(plan[:limit], mutants[:limit], strict=True):
            if time.monotonic() >= deadline:
                stopped_early = (
                    f"campaign stopped at the {_CAMPAIGN_TIMEOUT}s ceiling after "
                    f"{executed} mutant(s)"
                )
                break
            with applied_mutant(tree, mut) as ok:
                if not ok:
                    row.status = "unapplied"
                    continue
                status, _err, _secs = _run_harness(
                    execution_root, match_path, mutant_timeout)
            killed_by = killers(scored_props, status)
            executed += 1
            for pid in killed_by:
                kills_by_prop[pid] = kills_by_prop.get(pid, 0) + 1
            row.status = "killed" if killed_by else "survived"
            row.killedBy = killed_by

    killed = sum(1 for r in plan if r.status == "killed")
    rate = round(killed / executed, 4) if executed else None
    per_method = score_methods(scored_props, kills_by_prop, executed)

    notes = (
        f"generated invariants killed {killed} of {executed} executed mutant(s)"
        + (f" ({rate:.1%})" if rate is not None else "")
        + f"; {len(scored_props)} of {len(props)} invariant(s) were scorable"
        + f", over a baseline of {len(baseline)} executed harness test(s)"
    )
    if len(mutants) > executed:
        notes += (
            f". The plan holds {len(mutants)} mutant(s) and {executed} were "
            f"executed, so the rate is an estimate over that sample "
            f"(max_mutants=0 runs the census)"
        )
    notes += intensity_note(intensity)
    if stopped_early:
        notes += f". {stopped_early}"
    if sandbox_note:
        notes += f". {sandbox_note}"
    if recovery_note:
        notes = f"RECOVERED: {recovery_note}. " + notes
    unkilled = [r for r in plan if r.status == "survived"]
    if unkilled:
        notes += (
            f". {len(unkilled)} mutant(s) no invariant killed: each is a "
            f"coverage gap in the DERIVATION, not in the target's tests"
        )

    result = InvariantKillRate(
        status="run",
        degraded=bool(excluded) or executed < len(mutants),
        driver="audit-core invariant-harness campaign",
        invariantsPlanned=len(props),
        invariantsScored=len(scored_props),
        mutantsPlanned=len(mutants),
        mutantsScored=executed,
        mutantsKilled=killed,
        baselineTestsExecuted=len(baseline),
        invariantKillRate=rate,
        campaignIntensity=intensity,
        perMutant=plan,
        perInvariant=[
            InvariantKillScore(
                invariantId=p.id, function=p.function, methods=list(p.methods),
                mutantsKilled=kills_by_prop.get(p.id, 0),
                killRate=(round(kills_by_prop.get(p.id, 0) / executed, 4)
                          if executed else None),
            )
            for p in scored_props
        ],
        perMethod=per_method,
        unkilled=unkilled,
        dischargeCrossCheck=cross_check_discharge(
            discharge, kills_by_prop, executed),
        excludedInvariants=excluded,
        gate=build_gate(per_method),
        notes=notes,
    )
    runner.log(PHASE, notes)
    return result
