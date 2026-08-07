"""Phase 5B.8 — scenarios compiled into fuzz **seed sequences**. (#3320)

``scenario_harness_generator`` distils the accumulated threat-modelling
artifacts into test scenarios — 44 of them from 15 upstream artifacts on the
Connext run — and nothing compiles or runs them. Meanwhile the p5 fuzzer
explores **blind**: the generated ``Handler.sol`` drives randomly bounded calls
with no notion of the attack shapes p2 just enumerated.

That gap has a concrete cost. The hand-authored solvency invariant found the
Critical on that target in a **three-call sequence** — ``addLiquidity →
prepare(useHelper) → fulfill``. A scenario describes precisely that shape. A
seeded run reaches it deterministically; the blind run found it only because the
sequence happens to be short.

This module lowers each scenario to an **ordered call sequence** against the
generated handler, so it can be:

* replayed as a deterministic seed test alongside the invariant campaign, and
* reused by the differential harness (#3301), where the whole point is running
  *identical* sequences against different token mocks.

**A scenario that cannot be lowered is reported, never silently dropped.** That
is the failure mode that made the generated invariant suite vacuous: a property
nobody could encode looked exactly like one that passed.

**Reachability is part of the deliverable.** The first cut of this module shipped
complete and tested and *unwired*: no MCP tool, no CLI subcommand, no importer
outside its own tests. The p2 producer wrote ``scenario-harnesses.json`` and
nothing in the pipeline could lower it, so in a real run scenarios never
compiled. A new module with no registration does nothing, and "the code exists
and its tests pass" is not the same claim as "the pipeline can reach it". Hence
:func:`seeds_from_repo`, which both entrypoints call, and the ``signature``
carried on every step so the differential harness can replay the *same*
sequences against its token mocks. (#3320)
"""

from __future__ import annotations

import re
import textwrap
from collections.abc import Mapping
from dataclasses import dataclass, field

from audit_core.phases.p5_dynamic_analysis.codegen import splice

#: A step naming a call: "call fulfill(...)", "router calls prepare", "prepare()".
_CALL_IN_STEP = re.compile(
    r"\b(?:call|invoke|execute|then|user|router|attacker|actor)?\s*"
    r"\b([a-z_]\w{2,})\s*\(",
)
#: A bare verb-first step — "deposit 100 into the vault" — where the first token
#: is the function.
_LEADING_VERB = re.compile(r"^\s*(?:\d+[.)]\s*)?([a-z_]\w{2,})\b")

#: Words that are never a target function, so a prose step does not lower to a
#: call on `the` or `assert`.
_NOT_A_CALL = frozenset({
    "the", "then", "and", "with", "that", "this", "for", "from", "into", "when",
    "assert", "expect", "check", "verify", "ensure", "given", "should", "must",
    "let", "set", "have", "has", "are", "was", "will", "user", "actor", "router",
    "attacker", "alice", "bob", "deploy", "setup", "arrange",
})


@dataclass(frozen=True, slots=True)
class SeedStep:
    """One call in a seed sequence, with the prose it was lowered from.

    ``signature`` is the ABI signature of the driven function. It exists so a
    consumer that does *not* go through ``Handler.sol`` — the differential
    harness, which calls the target directly against two token mocks — can
    replay the identical sequence. Without it the only way to re-emit a step is
    to guess an ABI signature, and a low-level call to a guessed selector fails
    silently and looks exactly like a step that ran. (#3320)
    """

    function: str = ""
    fromStep: str = ""
    signature: str = ""


@dataclass(frozen=True, slots=True)
class SeedSequence:
    """A scenario lowered to an ordered call sequence."""

    id: str = ""
    title: str = ""
    category: str = ""
    severity: str = "medium"
    steps: tuple[SeedStep, ...] = ()
    sourceArtifact: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id, "title": self.title, "category": self.category,
            "severity": self.severity, "sourceArtifact": self.sourceArtifact,
            "steps": [
                {"function": s.function, "fromStep": s.fromStep,
                 "signature": s.signature}
                for s in self.steps
            ],
        }


@dataclass(frozen=True, slots=True)
class UnloweredScenario:
    """A scenario that could not be turned into a sequence, and why."""

    id: str = ""
    title: str = ""
    reason: str = ""

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "reason": self.reason}


#: Steps every generated scenario opens with. They describe the fixture, not a
#: call on the target, so counting them as "unmatched function names" made every
#: unlowered scenario look like a near-miss when it was never a candidate. The
#: `unmatched` list is the operator's evidence, so it has to carry real names.
#: (#3599)
_BOILERPLATE_STEP_RE = re.compile(
    r"^\s*(?:deploy|initiali[sz]e|configure|set\s?up|arrange|given|assume|fund|"
    r"mint\s+test|warp|roll)\b",
    re.IGNORECASE,
)


def is_boilerplate_step(step: str) -> bool:
    """Whether *step* describes the fixture rather than a call. Pure. (#3599)"""
    return bool(_BOILERPLATE_STEP_RE.match(str(step or "")))


def _steps_from_calls(
    scenario: dict, driven: frozenset[str], sigs: Mapping[str, str],
) -> tuple[list[SeedStep], list[str]]:
    """``(steps, functions the handler does not drive)`` from ``calls``. Pure.

    The machine-readable channel p2 now emits alongside the prose (#3599). It is
    authoritative when present: matching English against an ABI is the thing
    that will keep drifting, and it drifted all the way to 0 of 62.
    """
    rows = scenario.get("calls")
    if not isinstance(rows, list):
        return [], []
    steps: list[SeedStep] = []
    undriven: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        fn = str(row.get("function") or "").strip()
        if not fn:
            continue
        if fn not in driven:
            undriven.append(fn)
            continue
        steps.append(SeedStep(
            function=fn,
            fromStep=str(row.get("fromStep") or f"{fn}()")[:120],
            signature=sigs.get(fn, ""),
        ))
    return steps, undriven


def _candidate_function(step: str, known: frozenset[str]) -> str:
    """The driven function a prose step names, or ``""``.

    ``known`` is the set of functions the handler actually drives. A step naming
    something the handler cannot call is not lowerable — emitting it anyway would
    produce a sequence that does not compile, which is worse than reporting the
    gap.
    """
    for m in _CALL_IN_STEP.finditer(step):
        name = m.group(1)
        if name in known:
            return name
    m2 = _LEADING_VERB.match(step)
    if m2 and m2.group(1) in known and m2.group(1) not in _NOT_A_CALL:
        return m2.group(1)
    # Last resort: any known function mentioned as a whole word.
    for name in sorted(known, key=len, reverse=True):
        if re.search(rf"\b{re.escape(name)}\b", step):
            return name
    return ""


def lower_scenario(
    scenario: dict,
    driven: frozenset[str],
    signatures: Mapping[str, str] | None = None,
) -> SeedSequence | UnloweredScenario:
    """Lower one scenario to a call sequence. Pure.

    Setup steps then action steps, in order — assertion steps are the oracle, not
    part of the sequence, and including them would replay a check as a call.

    *signatures* maps a driven function to its ABI signature; absent, the step
    carries an empty one and a consumer that needs the ABI reports the gap
    rather than guessing a selector.
    """
    sigs = signatures or {}
    sid = str(scenario.get("id") or "")
    title = str(scenario.get("title") or "")
    if not driven:
        return UnloweredScenario(
            id=sid, title=title,
            reason="the handler drives no functions, so there is nothing to "
                   "lower a sequence against",
        )

    # The machine-readable channel wins outright when p2 supplied one. (#3599)
    steps, undriven = _steps_from_calls(scenario, driven, sigs)
    prose = [
        *(str(s) for s in (scenario.get("setupSteps") or [])),
        *(str(s) for s in (scenario.get("actionSteps") or [])),
    ]
    unmatched: list[str] = []
    if not steps:
        for step in prose:
            fn = _candidate_function(step, driven)
            if fn:
                steps.append(SeedStep(
                    function=fn, fromStep=step[:120], signature=sigs.get(fn, ""),
                ))
            elif step.strip() and not is_boilerplate_step(step):
                unmatched.append(step[:60])

    if not steps:
        if undriven:
            reason = (
                f"the scenario names {len(undriven)} call(s) the handler does "
                f"not drive: {', '.join(sorted(set(undriven))[:5])}"
            )
        elif unmatched:
            reason = (
                "no step names a function the handler drives (unmatched: "
                + "; ".join(unmatched[:3]) + ")"
            )
        else:
            # Every step was fixture boilerplate and p2 supplied no `calls`, so
            # there was never a candidate. That is a producer-side gap, and
            # saying so is what distinguishes it from a target with no
            # lowerable behaviour. (#3599)
            reason = (
                "the scenario carries no `calls` and every prose step describes "
                "the fixture rather than a call on the target, so there was "
                "nothing to lower"
            )
        return UnloweredScenario(id=sid, title=title, reason=reason)
    return SeedSequence(
        id=sid, title=title,
        category=str(scenario.get("category") or ""),
        severity=str(scenario.get("severity") or "medium"),
        steps=tuple(steps),
        sourceArtifact=str(scenario.get("sourceArtifact") or ""),
    )


def compile_seeds(
    harnesses: dict | None,
    driven_functions: list[str] | None,
    signatures: Mapping[str, str] | None = None,
) -> dict:
    """Compile ``scenario-harnesses.json`` into seed sequences. Pure."""
    driven = frozenset(driven_functions or ())
    rows = (harnesses or {}).get("scenarios")
    rows = [s for s in rows if isinstance(s, dict)] if isinstance(rows, list) else []

    seeds: list[SeedSequence] = []
    unlowered: list[UnloweredScenario] = []
    for scenario in rows:
        result = lower_scenario(scenario, driven, signatures)
        if isinstance(result, SeedSequence):
            seeds.append(result)
        else:
            unlowered.append(result)

    replayable = sum(
        1 for s in seeds if all(step.signature for step in s.steps)
    )
    uniform = _uniform_failure(rows, unlowered)
    return {
        "seeds": [s.to_dict() for s in seeds],
        # Reported, never silently dropped — the failure mode that made the
        # generated invariant suite vacuous.
        "unlowered": [u.to_dict() for u in unlowered],
        "drivenFunctions": sorted(driven),
        "summary": {
            "scenarios": len(rows),
            "lowered": len(seeds),
            "unloweredCount": len(unlowered),
            "longestSequence": max((len(s.steps) for s in seeds), default=0),
            # A sequence whose every step carries an ABI signature can be
            # replayed by a consumer that calls the target directly, i.e. the
            # differential harness. One that cannot is still a valid handler
            # sequence, so the two counts are reported separately.
            "abiReplayable": replayable,
            # A uniform failure is a different claim from N individual ones: it
            # says the INTERFACE is wrong, not that the target is unusual. 62
            # identical reasons read as 62 near-misses. (#3599)
            "uniformFailure": uniform,
            "note": (
                "no scenarios to compile: run scenario_harness_generator first"
                if not rows else
                f"{len(seeds)} of {len(rows)} scenario(s) lowered to a runnable "
                f"sequence; {len(unlowered)} could not be, each with a reason"
                + (f". {uniform}" if uniform else "")
            ),
        },
    }


def _uniform_failure(
    rows: list[dict], unlowered: list[UnloweredScenario],
) -> str:
    """A roll-up when EVERY scenario failed the same way, else ``""``. (#3599)"""
    if not rows or len(unlowered) != len(rows) or len(rows) < 2:
        return ""
    # Compare the reason's leading clause: the parenthetical names the specific
    # unmatched steps and differs per scenario, the clause before it is the
    # shared cause.
    heads = {u.reason.split(" (")[0].strip() for u in unlowered}
    if len(heads) != 1:
        return ""
    return (
        f"{len(rows)} of {len(rows)} failed for the same reason "
        f"({heads.pop()}), which points at the producer/consumer contract "
        f"rather than at this target"
    )


#: The suite file name. The *directory* follows foundry.toml's `test` key rather
#: than a hardcoded `test/`: a harness written where `forge test` does not
#: collect from still builds, so the failure hides as "no tests matched" instead
#: of surfacing. (#3313)
_SUITE_NAME = "Seeds.t.sol"

#: The generated handler the seed suite drives. Its absence is a hard stop, not
#: a degraded run: see the guard in :func:`run_scenario_seeds`.
_HANDLER_NAME = "Handler.sol"


def generate_seed_suite(
    *,
    target_contract: str,
    import_path: str,
    seeds: list[dict],
    pragma: str = "^0.8.0",
    test_import: str = 'import {Test} from "forge-std/Test.sol";',
) -> str:
    """Render the seeded replay suite. Pure.

    Each sequence becomes one deterministic test that drives the handler's calls
    in order. This is *not* a second fuzz campaign: it is the shape p2 enumerated,
    executed once, so a seeded run is distinguishable from an unseeded one in the
    results rather than being folded into the same numbers.
    """
    tests: list[str] = []
    for seed in seeds:
        ident = re.sub(r"[^A-Za-z0-9]", "_", str(seed.get("id") or "seed"))
        calls: list[str] = []
        for step in seed.get("steps") or []:
            fn = str(step.get("function") or "")
            if not fn:
                continue
            # Emitted at column 0: `splice` puts the block at the template's own
            # indentation, so a hardcoded indent here would be added on top.
            calls.append(
                f'// {str(step.get("fromStep") or "")[:90]}\n'
                f'(bool ok_{len(calls)}, ) = address(handler).call(\n'
                f'    abi.encodeWithSignature("h_{fn}(uint256,uint256)",\n'
                f'        uint256({len(calls)}), amount)\n'
                f');\n'
                f'ok_{len(calls)};'
            )
        if not calls:
            continue
        template = textwrap.dedent(f"""\
            /// @notice {str(seed.get("title") or "")[:100]}
            /// @dev seeded from {seed.get("sourceArtifact", "a p2 scenario")};
            /// deterministic replay, not a second fuzz campaign.
            function testSeed_{ident}(uint256 amount) public {{
                amount = (amount % 1e21) + 1e3;
                __CALLS__
            }}
            """)
        tests.append(splice(template, "__CALLS__", "\n".join(calls)))

    template = textwrap.dedent(f"""\
        // SPDX-License-Identifier: UNLICENSED
        // Auto-generated by audit-core (#3320): scenario seed sequences.
        //
        // The p5 fuzzer explores blind: it drives randomly bounded calls with no
        // notion of the attack shapes p2 enumerated. These are those shapes,
        // replayed deterministically, so a seeded run reaches a 3-call sequence
        // that a random walk finds only by luck.
        pragma solidity {pragma};

        {test_import}
        import {{{target_contract}}} from "{import_path}";
        import {{Handler}} from "./Handler.sol";

        contract SeedsTest is Test {{
            {target_contract} internal target;
            Handler internal handler;

            function setUp() public virtual {{
                target = new {target_contract}();
                handler = new Handler(target);
                try handler.fundActors() {{}} catch {{}}
            }}

            __TESTS__
        }}
        """)
    return splice(template, "__TESTS__", "\n".join(tests))


@dataclass  # mutable builder: assembled by run_scenario_seeds
class _SeedManifest:
    generated: bool = False
    suite: str = ""
    skippedReason: str = ""
    files: list[str] = field(default_factory=list)


def run_scenario_seeds(
    repo,
    *,
    harnesses: dict | None = None,
    driven_functions: list[str] | None = None,
    signatures: Mapping[str, str] | None = None,
    target_contract: str = "",
    import_path: str = "",
    pragma: str = "^0.8.0",
    output_dir=None,
) -> dict:
    """Compile the scenarios and write the seeded replay suite."""
    from pathlib import Path

    from audit_core.runner import audit_core_test_dir, audit_core_test_rel

    result = compile_seeds(harnesses, driven_functions, signatures)
    manifest = _SeedManifest()
    handler = audit_core_test_dir(Path(repo)) / _HANDLER_NAME
    if not result["seeds"]:
        manifest.skippedReason = result["summary"]["note"]
    elif not target_contract or not import_path:
        manifest.skippedReason = (
            "no target contract supplied. The sequences are compiled and "
            "reported, but nothing was written to the test tree"
        )
    elif not handler.is_file():
        # The suite imports the generated Handler.sol. Writing it before the
        # handler exists puts a file with an unresolvable import into the
        # target's own test tree, which fails `forge build` for the WHOLE
        # repository — how the generated invariant suite once broke a target.
        # A suite that breaks the build is worse than no suite. (#3320)
        manifest.skippedReason = (
            f"{audit_core_test_rel(Path(repo), _HANDLER_NAME)} does not exist "
            f"yet, and a seed suite importing it would fail forge build for the "
            f"whole repository. Run invariant-suite first. The sequences are "
            f"compiled and reported here either way"
        )
    else:
        suite = generate_seed_suite(
            target_contract=target_contract, import_path=import_path,
            seeds=result["seeds"], pragma=pragma,
        )
        path = audit_core_test_dir(Path(repo)) / _SUITE_NAME
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(suite)
        manifest.generated = True
        manifest.suite = audit_core_test_rel(Path(repo), _SUITE_NAME)
        manifest.files = [manifest.suite]

    result["generated"] = manifest.generated
    result["suite"] = manifest.suite
    result["skippedReason"] = manifest.skippedReason
    result["files"] = list(manifest.files)
    if output_dir is not None:
        _write_artifact(result, output_dir)
    return result


def _write_artifact(result: dict, output_dir) -> None:
    import json
    from pathlib import Path

    from audit_core.artifact_io import atomic_write_text

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        Path(output_dir) / "scenario-seeds.json",
        json.dumps(result, indent=2) + "\n",
    )


def seeds_from_repo(
    repo,
    sources,
    *,
    harnesses: dict | None = None,
    target_name: str | None = None,
    output_dir=None,
) -> dict:
    """Pick the same target the invariant suite picks, then lower against it.

    The one entry point both the CLI and the MCP tool call. Target selection is
    shared with the invariant and differential harnesses on purpose: the seed
    sequences have to name functions the *generated handler* drives, and a second
    subtly different target-picker is how two artifacts end up describing
    different contracts. (#3320)
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _compatible_pragma,
        _concrete_contracts,
        _driven_entry_points,
        extract_entry_points,
    )

    best: tuple[str, str, str, list] | None = None
    best_count = -1
    for path, text in sources:
        for contract in _concrete_contracts(text):
            if target_name and contract != target_name:
                continue
            eps = extract_entry_points(text, contract)
            driven = _driven_entry_points(eps)
            if len(driven) > best_count:
                best_count, best = len(driven), (path, contract, text, driven)

    if best is None or best_count <= 0:
        # No handler-drivable target: the sequences are still compiled and
        # reported (with the reason), because "no target" and "no scenarios" are
        # different answers and the artifact has to distinguish them.
        result = run_scenario_seeds(repo, harnesses=harnesses)
        cause = (
            "no contract with drivable entry points was found, so there is "
            "nothing to lower a sequence against"
        )
        # Prepended, not substituted: the compile note says how many scenarios
        # were seen, and the cause says why none of them lowered. Reporting only
        # one of the two leaves the reader guessing which half failed.
        result["skippedReason"] = (
            f"{cause}. {result['skippedReason']}".strip()
            if result["skippedReason"] else cause
        )
        if output_dir is not None:
            _write_artifact(result, output_dir)
        return result

    path, contract, text, driven = best
    return run_scenario_seeds(
        repo,
        harnesses=harnesses,
        driven_functions=[e.name for e in driven],
        signatures={e.name: f"{e.name}({','.join(e.param_types)})" for e in driven},
        target_contract=contract,
        import_path=path,
        pragma=_compatible_pragma(text),
        output_dir=output_dir,
    )
