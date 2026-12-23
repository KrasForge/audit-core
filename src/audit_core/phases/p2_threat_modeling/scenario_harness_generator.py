"""Phase 2.10 — Scenario Harness Generator.

Reads prior threat-modeling artifacts (assumption-liveness, oapp-integration,
config-interactions, message-lifecycle, vm-semantic-diff, state-machine,
attack trees + their ASP cut sets) and generates concrete test harness
scenarios that can be used in dynamic analysis.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.models import (
    HarnessScenario,
    ScenarioHarnessInput,
    ScenarioHarnessReport,
)

PHASE = "2.10"

_logger = logging.getLogger(__name__)


def _log(msg: str) -> None:
    _logger.info("[scenario-harness] %s", msg)


# ── Artifact loaders ────────────────────────────────────────────────────


def _load_artifact(path: str | Path) -> dict:
    p = Path(path)
    if not p.is_file():
        _log(f"Artifact not found: {p}")
        return {}
    try:
        data = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError):
        _log(f"Cannot parse artifact: {p}")
        return {}
    if not isinstance(data, dict):
        # A syntactically valid JSON file whose top level is an array or a
        # scalar (a raw analyzer dump handed to --prior-artifacts, which the
        # CLI help does not forbid) used to be appended to `artifacts` as-is,
        # and the first `art.get(...)` killed the whole phase with an
        # AttributeError. Degrade like an unparsable file instead — every
        # scenario list inside this module is already isinstance-guarded, only
        # the top-level payload was not. (#2553)
        _log(f"Artifact is not a JSON object, skipping: {p}")
        return {}
    return data


def _load_all_artifacts(paths: list[str]) -> list[dict]:
    results: list[dict] = []
    for p in paths:
        data = _load_artifact(p)
        if data:
            results.append(data)
    return results


# ── Scenario generators ─────────────────────────────────────────────────

_ScenarioGen = Callable[[list[dict], ScenarioHarnessInput], list[HarnessScenario]]
_GENERATORS: list[_ScenarioGen] = []


def _register(fn: _ScenarioGen) -> _ScenarioGen:
    _GENERATORS.append(fn)
    return fn


# ── Scenario-shape discriminators ────────────────────────────────────────
# assumption-liveness, oapp-integration-misuse and config-interaction reports
# all serialise their scenario lists under the *same* "scenarios" key, so a
# generator cannot tell them apart by key name. Route each scenario to the
# generator that owns its shape via fields unique to that report's dataclass
# (an ``asdict`` artefact always emits every field of its model). (#1809)
_OAPP_MARKERS = (
    "targetHook", "faultClass", "violatedAssumption",
    "protocolConsequence", "oappConsequence", "recommendedHarness",
)
_CONFIG_MARKERS = ("failureMode", "affectedModules", "invariantTest", "hypothesis")
# attack-scenarios.json (the ASP cut-set enumeration) is a *fourth* producer
# under the shared "scenarios" key. Its rows carry none of the markers above,
# so every cut set used to fall through to the liveness generator and become a
# harness titled "Harness: unknown" with id "H-unknown" — the same id for all
# of them, since AttackScenario has no `id` field. (#3292)
_ATTACK_SCENARIO_MARKERS = ("treeId", "rootGoal", "leaves")


def _has_any_key(sc: dict, keys: tuple[str, ...]) -> bool:
    """True if ``sc`` carries any of ``keys`` — used to route by scenario shape."""
    return any(k in sc for k in keys)


@_register
def _gen_from_liveness_scenarios(
    artifacts: list[dict],
    inp: ScenarioHarnessInput,
) -> list[HarnessScenario]:
    """Generate harnesses from assumption-liveness scenarios."""
    harnesses: list[HarnessScenario] = []
    for art in artifacts:
        scenarios = art.get("scenarios", [])
        if not isinstance(scenarios, list):
            # A malformed prior artifact ({"scenarios": null | 5}) must not
            # abort every generator — degrade like the five siblings. (#1809)
            continue
        for sc in scenarios:
            if not isinstance(sc, dict):
                continue
            # oapp-integration-misuse and config-interaction reports also
            # serialise under "scenarios"; route those to their own
            # generators instead of mislabeling them here. (#1809)
            if (_has_any_key(sc, _OAPP_MARKERS)
                    or _has_any_key(sc, _CONFIG_MARKERS)
                    or _has_any_key(sc, _ATTACK_SCENARIO_MARKERS)):
                continue
            sid = sc.get("id", "unknown")
            title = sc.get("title", sid)
            severity = sc.get("severity", "medium")
            category = sc.get("category", "")
            # focusCategories is applied centrally in
            # generate_scenario_harnesses so it governs every generator. (#993)
            tests = sc.get("recommendedTests", [])
            harnesses.append(HarnessScenario(
                id=f"H-{sid}",
                title=f"Harness: {title}",
                category=category,
                severity=severity,
                setupSteps=_build_setup(sc, inp),
                actionSteps=_build_actions(sc),
                assertionSteps=tests if tests else [f"Verify {title} is handled gracefully"],
                preConditions=sc.get("triggeringAssumptions", []),
                postConditions=sc.get("symptoms", []),
                sourcePhase="assumption-liveness",
                sourceArtifact=sid,
                framework=inp.framework,
            ))
    return harnesses


@_register
def _gen_from_oapp_misuse(
    artifacts: list[dict],
    inp: ScenarioHarnessInput,
) -> list[HarnessScenario]:
    """Generate harnesses from OApp integration misuse scenarios."""
    harnesses: list[HarnessScenario] = []
    for art in artifacts:
        # OAppIntegrationReport serialises its MisuseScenario list under the
        # shared "scenarios" key (models.py), so consume that key but keep only
        # oapp-shaped entries — an assumption-liveness scenario under the same
        # key must not become a mislabeled H-oapp-*. "hostileScenarios" is kept
        # as a back-compat alias (never emitted by producers). (#1809, #992)
        real = art.get("scenarios", [])
        legacy = art.get("hostileScenarios", [])
        for source, require_marker in ((real, True), (legacy, False)):
            if not isinstance(source, list):
                continue
            for sc in source:
                if not isinstance(sc, dict):
                    continue
                if require_marker and not _has_any_key(sc, _OAPP_MARKERS):
                    continue
                sid = str(sc.get("id", sc.get("title", "oapp-unknown")))
                title = sc.get("title", sid)
                severity = sc.get("severity", "medium")
                pre = sc.get("preconditions")
                if not isinstance(pre, list):
                    pre = sc.get("assumptions", [])
                if not isinstance(pre, list):
                    pre = []
                tests = sc.get("recommendedTests")
                if not isinstance(tests, list) or not tests:
                    harness = sc.get("recommendedHarness")
                    tests = ([harness] if isinstance(harness, str) and harness
                             else [f"Verify protocol rejects or handles: {title}"])
                harnesses.append(HarnessScenario(
                    id=f"H-oapp-{sid}",
                    title=f"Harness: {title}",
                    category="oapp-misuse",
                    severity=severity,
                    setupSteps=["Deploy OApp with test configuration",
                                f"Set up {inp.protocol or 'protocol'} endpoint mock"],
                    actionSteps=[f"Execute hostile scenario: {title}"],
                    assertionSteps=tests,
                    preConditions=pre,
                    sourcePhase="oapp-integration-misuse",
                    sourceArtifact=sid,
                    framework=inp.framework,
                ))
    return harnesses


@_register
def _gen_from_config_interactions(
    artifacts: list[dict],
    inp: ScenarioHarnessInput,
) -> list[HarnessScenario]:
    """Generate harnesses from config interaction conflicts."""
    harnesses: list[HarnessScenario] = []
    # Run-global counter so ids stay unique across artifacts that share a key
    # (per-artifact enumerate collided at H-cfg-0, H-cfg-1, ...). (#1809)
    idx = 0
    for art in artifacts:
        # ConfigInteractionReport serialises under "scenarios" +
        # "suspiciousTransitions" (models.py); "conflicts" is kept as a
        # back-compat alias. Route the shared "scenarios" key by shape. (#1809)
        rows: list[tuple[str, dict]] = []
        scenarios = art.get("scenarios", [])
        if isinstance(scenarios, list):
            for sc in scenarios:
                if isinstance(sc, dict) and _has_any_key(sc, _CONFIG_MARKERS):
                    rows.append(("scenario", sc))
        transitions = art.get("suspiciousTransitions", [])
        if isinstance(transitions, list):
            for tr in transitions:
                if isinstance(tr, dict):
                    rows.append(("transition", tr))
        conflicts = art.get("conflicts", [])
        if isinstance(conflicts, list):
            for cf in conflicts:
                if isinstance(cf, dict):
                    rows.append(("conflict", cf))

        for kind, row in rows:
            if kind == "transition":
                desc = str(row.get("risk") or row.get("changedSurface")
                           or row.get("inFlightImpact") or f"transition-{idx}")
            else:
                desc = str(row.get("description") or row.get("conflict")
                           or row.get("failureMode") or f"conflict-{idx}")
            severity = row.get("severity", "medium")
            src_id = str(row.get("id") or f"{kind}-{idx}")
            harnesses.append(HarnessScenario(
                id=f"H-cfg-{idx}",
                title=f"Harness: config conflict, {desc[:60]}",
                category="config-conflict",
                severity=severity,
                setupSteps=["Deploy contracts with initial config",
                            "Set up config surfaces under test"],
                actionSteps=[f"Trigger config conflict: {desc}"],
                assertionSteps=[f"Verify conflict is detected or handled: {desc}"],
                sourcePhase="config-interaction",
                sourceArtifact=src_id,
                framework=inp.framework,
            ))
            idx += 1
    return harnesses


def _norm_severity(value: object) -> str:
    """Lower-case a severity label read off an upstream artifact.

    message_lifecycle_analysis emits ``severityHypothesis`` title-cased
    ("Critical" / "High" / "Medium") while every other p2 producer emits lower
    case, so passing it through verbatim put both "High" and "high" in the same
    report and any consumer bucketing on the exact string (render's
    ``_SEVERITY_ORDER``, the severity rank ladders) split one band in two. A
    non-string or blank yields "" so the caller keeps its explicit default
    rather than inventing a band. (#2497)
    """
    if not isinstance(value, str):
        return ""
    return value.strip().lower()


@_register
def _gen_from_message_lifecycle(
    artifacts: list[dict],
    inp: ScenarioHarnessInput,
) -> list[HarnessScenario]:
    """Generate harnesses from message lifecycle edge cases."""
    harnesses: list[HarnessScenario] = []
    # Run-global counter so ids stay unique across multiple artifacts. (#1809)
    idx = 0
    for art in artifacts:
        # Only this generator's own key — no generic "scenarios" fallback that
        # would re-emit an assumption-liveness artifact as H-msg-*. (#992)
        edges = art.get("edgeCases") or []
        if not isinstance(edges, list):
            continue
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            # ``EdgeCaseScenario`` (models.py) carries `title` / `failureMode` /
            # `severityHypothesis` — it has no `description` and no `severity`,
            # so `.get("severity", "medium")` flattened *every* real
            # message-lifecycle edge case to medium and p5 harness
            # prioritisation saw a critical replay case as medium. Read the real
            # fields first; the legacy hand-built keys stay as a fallback. The
            # hypothesis is title-cased at the producer, so normalise it — an
            # unnormalised "Critical" is a different bucket from the "critical"
            # every other generator here emits. (#2506, #2497)
            desc = str(edge.get("description") or edge.get("title")
                       or edge.get("failureMode") or f"edge-{idx}")
            severity = (_norm_severity(edge.get("severity"))
                        or _norm_severity(edge.get("severityHypothesis"))
                        or "medium")
            src_id = str(edge.get("id") or f"edge-{idx}")
            harnesses.append(HarnessScenario(
                id=f"H-msg-{idx}",
                title=f"Harness: message edge, {desc[:60]}",
                category="message-lifecycle",
                severity=severity,
                setupSteps=["Deploy messaging contracts",
                            "Set up source and destination chain mocks"],
                actionSteps=[f"Trigger edge case: {desc}"],
                assertionSteps=[f"Verify message lifecycle handles: {desc}"],
                sourcePhase="message-lifecycle",
                sourceArtifact=src_id,
                framework=inp.framework,
            ))
            idx += 1
    return harnesses


def _severity_from_risk(score: object) -> str:
    """Map a ``SemanticMismatch.riskScore`` (0.0-1.0) onto a severity band.

    Uses vm_semantic_diff's own ``>= 0.8`` "high-risk" threshold rather than
    inventing a second scale. A missing / zero / non-numeric score yields "" so
    the caller keeps its explicit default instead of guessing a band. (#2506)
    """
    if not isinstance(score, (int, float)) or isinstance(score, bool):
        return ""
    if score >= 0.8:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low" if score > 0 else ""


@_register
def _gen_from_vm_diff(
    artifacts: list[dict],
    inp: ScenarioHarnessInput,
) -> list[HarnessScenario]:
    """Generate harnesses from VM semantic diff mismatches."""
    harnesses: list[HarnessScenario] = []
    # Run-global counter so ids stay unique across multiple artifacts. (#1809)
    idx = 0
    for art in artifacts:
        # `.get("diffs", ...)` returns the stored value for a present-but-null
        # "diffs" key, which then discarded the real "mismatches" list. (#2506)
        diffs = art.get("diffs") or art.get("mismatches") or []
        if not isinstance(diffs, list):
            continue
        for diff in diffs:
            if not isinstance(diff, dict):
                continue
            # ``SemanticMismatch`` (models.py) carries `difference` / `impact` /
            # `riskScore` — never `description`, `mismatch` or `severity`. The
            # old chain therefore fell through to the "diff-N" placeholder and a
            # flat "medium" on every real vm-semantic-diff artifact, dropping the
            # mismatch's whole content and its risk band. (#2506)
            desc = str(diff.get("description") or diff.get("mismatch")
                       or diff.get("difference") or f"diff-{idx}")
            impact = str(diff.get("impact") or "")
            severity = (_norm_severity(diff.get("severity"))
                        or _severity_from_risk(diff.get("riskScore"))
                        or "medium")
            src_id = str(diff.get("id") or f"diff-{idx}")
            # ``SemanticMismatch.testIdeas`` is the producer's own concrete
            # test list ("Fuzz address boundary values on both EVM and
            # Solana"); it was dropped entirely and p5 received the generic
            # "Verify consistent behavior across VMs" line instead, so the
            # harness said nothing about what to actually assert. (#2502)
            ideas = diff.get("testIdeas")
            if not isinstance(ideas, list):
                ideas = []
            assertions = [t.strip() for t in ideas
                          if isinstance(t, str) and t.strip()]
            if not assertions:
                assertions = [f"Verify consistent behavior across VMs: {desc}"]
            if impact:
                assertions.append(f"Assert the impact does not occur: {impact}")
            harnesses.append(HarnessScenario(
                id=f"H-vm-{idx}",
                title=f"Harness: VM mismatch, {desc[:60]}",
                category="vm-semantic-diff",
                severity=severity,
                setupSteps=["Deploy contracts targeting both VM environments"],
                actionSteps=[f"Exercise boundary: {desc}"],
                assertionSteps=assertions,
                sourcePhase="vm-semantic-diff",
                sourceArtifact=src_id,
                framework=inp.framework,
            ))
            idx += 1
    return harnesses


@_register
def _gen_from_state_machine(
    artifacts: list[dict],
    inp: ScenarioHarnessInput,
) -> list[HarnessScenario]:
    """Generate harnesses from state machine analysis risks."""
    harnesses: list[HarnessScenario] = []
    # Run-global counter so ids stay unique across multiple artifacts. (#1809)
    idx = 0
    for art in artifacts:
        risks = art.get("risks", [])
        if not isinstance(risks, list):
            continue
        for risk in risks:
            if not isinstance(risk, dict):
                continue
            cat = risk.get("category", "")
            sev = risk.get("severity", "medium")
            func = risk.get("function", "unknown")
            desc = risk.get("description", f"state-machine-risk-{idx}")
            from_st = risk.get("fromState", "*")
            to_st = risk.get("toState", "")
            contract = risk.get("contract", "")

            setup = [f"Deploy {contract}" if contract else "Deploy target contracts"]
            if from_st and from_st != "*":
                setup.append(f"Advance state machine to {from_st}")

            action = [f"Call {func}()"]
            if cat == "unguarded-transition":
                action.append(f"Attempt transition to {to_st} from any state")
            elif cat == "backward-transition":
                action.append(f"Attempt backward transition {from_st} to {to_st}")
            elif cat == "no-access-control":
                action.append(f"Call {func}() from unauthorized account")

            assertion = [f"Verify: {desc}"]
            if cat == "unguarded-transition":
                assertion.append("Assert state cannot be set from invalid starting states")
            elif cat == "no-access-control":
                assertion.append("Assert unauthorized caller is reverted")

            harnesses.append(HarnessScenario(
                id=f"H-sm-{idx}",
                title=f"Harness: state-machine {cat}, {func}",
                category="state-machine",
                severity=sev,
                setupSteps=setup,
                actionSteps=action,
                assertionSteps=assertion,
                # The one generator that holds a real function name rather than
                # prose about one. Handing it over machine-readably is what lets
                # p5 lower the scenario without matching English against an ABI.
                # (#3599)
                calls=(
                    [{"contract": contract, "function": func, "args": [],
                      "fromStep": action[0]}]
                    if func and func != "unknown" else []
                ),
                sourcePhase="state-machine-analysis",
                sourceArtifact=f"risk-{idx}",
                framework=inp.framework,
            ))
            idx += 1
    return harnesses


# ── Attack trees → harnesses ─────────────────────────────────────────────
# The attack tree is p2's statement of *what an attacker is trying to achieve*
# and which conjunctions of preconditions get them there — the one artifact
# that names an end-to-end objective rather than a local smell. Nothing
# consumed it, so the whole decomposition stopped at the threat model and p5
# never received a single goal-directed harness. (#3292)


def _slug(value: str) -> str:
    """Compact an attack-tree goal into an id fragment."""
    keep = [c.lower() if c.isalnum() else "-" for c in value]
    return "".join(keep).strip("-")[:40] or "goal"


def _covered_tree_ids(artifacts: list[dict]) -> set[str]:
    """Tree ids for which this run has ASP cut sets.

    A cut set is a strictly better harness than a root→leaf path: it carries
    the AND-conjunction that a path walk flattens away. So the tree generator
    only covers the trees clingo did *not* reach — absent solver, or a tree
    over ``attack_tree_asp``'s leaf cap (its ``truncated`` list).
    """
    covered: set[str] = set()
    for art in artifacts:
        rows = art.get("scenarios")
        if not isinstance(rows, list):
            continue
        truncated = art.get("truncated")
        skipped = {str(t) for t in truncated} if isinstance(truncated, list) else set()
        for row in rows:
            if not isinstance(row, dict) or not _has_any_key(row, _ATTACK_SCENARIO_MARKERS):
                continue
            tid = str(row.get("treeId") or "")
            if tid and tid not in skipped:
                covered.add(tid)
    return covered


@_register
def _gen_from_attack_scenarios(
    artifacts: list[dict],
    inp: ScenarioHarnessInput,
) -> list[HarnessScenario]:
    """Generate one harness per minimal attack-scenario cut set (#3292).

    Each cut set is a minimal conjunction of leaf preconditions that achieves
    a root goal, so it maps onto a harness directly: establish every leaf but
    the last, fire the last, assert the root goal is *not* reached.
    """
    harnesses: list[HarnessScenario] = []
    idx = 0
    for art in artifacts:
        rows = art.get("scenarios")
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict) or not _has_any_key(row, _ATTACK_SCENARIO_MARKERS):
                continue
            leaves = [str(x) for x in row.get("leaves") or [] if str(x).strip()]
            if not leaves:
                continue
            tree_id = str(row.get("treeId") or "tree")
            root = str(row.get("rootGoal") or tree_id)
            # `plausibility` is the weakest leaf's feasibility — the cut set's
            # own difficulty rating — so it is the severity signal here.
            severity = _norm_severity(row.get("plausibility")) or "medium"

            setup = [f"Deploy {inp.protocol} contracts in test environment"
                     if inp.protocol else "Deploy protocol contracts in test environment"]
            if inp.framework:
                setup.append(f"Initialize {inp.framework} test harness")
            # Everything up to the last leaf is state the attacker must reach
            # before the final move; the last leaf is the move itself.
            setup.extend(f"Establish precondition: {leaf}" for leaf in leaves[:-1])

            harnesses.append(HarnessScenario(
                id=f"H-atk-{idx}",
                title=f"Harness: attack path, {root} ({len(leaves)}-step)",
                category="attack-path",
                severity=severity,
                setupSteps=setup,
                actionSteps=[f"Execute: {leaves[-1]}"],
                assertionSteps=[
                    f"Assert the attacker goal is NOT achieved: {root}",
                    "Assert the step above reverts, or leaves protocol"
                    " accounting and authorization unchanged",
                ],
                preConditions=leaves,
                sourcePhase="attack-tree-asp",
                sourceArtifact=f"{tree_id}#{idx}",
                framework=inp.framework,
            ))
            idx += 1
    return harnesses


def _unmitigated_paths(
    node: dict,
    trail: tuple[str, ...] = (),
) -> list[tuple[tuple[str, ...], dict]]:
    """Walk an ``AttackTreeNode`` to every unmitigated leaf, carrying its path."""
    if not isinstance(node, dict):
        return []
    goal = str(node.get("goal") or "")
    # A leaf the trust-boundary pass already matched to a defense is not a
    # harness — asserting a mitigation you can point at is p4's job, not p5's.
    if node.get("mitigated"):
        return []
    here = trail + (goal,) if goal else trail
    children = node.get("children")
    if not isinstance(children, list) or not children:
        return [(here, node)] if goal else []
    paths: list[tuple[tuple[str, ...], dict]] = []
    for child in children:
        paths.extend(_unmitigated_paths(child, here))
    return paths


@_register
def _gen_from_attack_trees(
    artifacts: list[dict],
    inp: ScenarioHarnessInput,
) -> list[HarnessScenario]:
    """Generate harnesses from attack trees the cut-set solver did not cover.

    The fallback for a run without clingo (``attack_tree_asp`` no-ops) or for a
    tree it declared ``truncated`` — one harness per unmitigated root→leaf
    path, which loses the AND/OR structure but still hands p5 a goal.
    """
    covered = _covered_tree_ids(artifacts)
    harnesses: list[HarnessScenario] = []
    idx = 0
    for art in artifacts:
        trees = art.get("attackTrees")
        if not isinstance(trees, list):
            continue
        for tree in trees:
            if not isinstance(tree, dict):
                continue
            tree_id = str(tree.get("id") or "tree")
            if tree_id in covered:
                continue
            root_node = tree.get("root")
            if not isinstance(root_node, dict):
                continue
            root_goal = str(root_node.get("goal") or tree_id)
            for path, leaf in _unmitigated_paths(root_node):
                goal = str(leaf.get("goal") or "")
                severity = _norm_severity(leaf.get("feasibility")) or "medium"
                setup = [f"Deploy {inp.protocol} contracts in test environment"
                         if inp.protocol
                         else "Deploy protocol contracts in test environment"]
                # path[0] is the root goal, path[-1] is this leaf; the middle
                # is the sub-goal chain the attacker works through.
                setup.extend(f"Reach sub-goal: {step}" for step in path[1:-1])
                desc = str(leaf.get("description") or "")
                harnesses.append(HarnessScenario(
                    id=f"H-tree-{_slug(tree_id)}-{idx}",
                    title=f"Harness: {root_goal}, {goal[:60]}",
                    category="attack-path",
                    severity=severity,
                    setupSteps=setup,
                    actionSteps=[f"Attempt: {goal}"] + ([desc] if desc else []),
                    assertionSteps=[
                        f"Assert the attacker goal is NOT achieved: {root_goal}",
                        f"Assert the protocol prevents or detects: {goal}",
                    ],
                    preConditions=list(path[1:-1]),
                    sourcePhase="attack-tree",
                    sourceArtifact=f"{tree_id}/{_slug(goal)}",
                    framework=inp.framework,
                ))
                idx += 1
    return harnesses


# ── Build helpers ────────────────────────────────────────────────────────


def _build_setup(sc: dict, inp: ScenarioHarnessInput) -> list[str]:
    steps: list[str] = []
    if inp.protocol:
        steps.append(f"Deploy {inp.protocol} contracts in test environment")
    else:
        steps.append("Deploy protocol contracts in test environment")
    if inp.framework:
        steps.append(f"Initialize {inp.framework} test harness")
    triggers = sc.get("triggeringAssumptions", [])
    if triggers:
        steps.append(f"Configure state to violate: {', '.join(triggers[:3])}")
    return steps


def _build_actions(sc: dict) -> list[str]:
    rp = sc.get("recoveryPath", {})
    steps = rp.get("steps", []) if isinstance(rp, dict) else []
    if steps:
        return [f"Action: {s}" for s in steps]
    title = sc.get("title", "unknown scenario")
    return [f"Trigger condition: {title}"]


# ── Validation ───────────────────────────────────────────────────────────


def _validate_input(inp: ScenarioHarnessInput) -> list[str]:
    errs: list[str] = []
    if not inp.priorArtifacts:
        errs.append("No prior artifacts specified, so no scenarios can be generated")
    return errs


# ── Markdown rendering ───────────────────────────────────────────────────


def _render_markdown(report: ScenarioHarnessReport) -> str:
    lines: list[str] = ["# Scenario Harness Generator\n"]

    if report.validationErrors:
        lines.append("## Validation Errors\n")
        for e in report.validationErrors:
            lines.append(f"- {e}")
        lines.append("")

    lines.append("## Generated Harnesses\n")
    if report.scenarios:
        for sc in report.scenarios:
            lines.append(f"### {sc.id}: {sc.title}\n")
            lines.append(f"- **Category:** {sc.category}")
            lines.append(f"- **Severity:** {sc.severity}")
            lines.append(f"- **Source:** {sc.sourcePhase} / {sc.sourceArtifact}")
            if sc.framework:
                lines.append(f"- **Framework:** {sc.framework}")
            lines.append("")

            if sc.preConditions:
                lines.append("**Pre-conditions:**")
                for p in sc.preConditions:
                    lines.append(f"- {p}")
                lines.append("")

            if sc.setupSteps:
                lines.append("**Setup:**")
                for i, s in enumerate(sc.setupSteps, 1):
                    lines.append(f"{i}. {s}")
                lines.append("")

            if sc.actionSteps:
                lines.append("**Actions:**")
                for i, a in enumerate(sc.actionSteps, 1):
                    lines.append(f"{i}. {a}")
                lines.append("")

            if sc.assertionSteps:
                lines.append("**Assertions:**")
                for a in sc.assertionSteps:
                    lines.append(f"- {a}")
                lines.append("")

            if sc.postConditions:
                lines.append("**Expected symptoms:**")
                for p in sc.postConditions:
                    lines.append(f"- {p}")
                lines.append("")
    else:
        lines.append("No harness scenarios generated.\n")

    lines.append(f"\n**Summary:** {report.summary}\n")
    return "\n".join(lines)


# ── Main entry ───────────────────────────────────────────────────────────


def generate_scenario_harnesses(
    inp: ScenarioHarnessInput,
    *,
    output_dir: Path | None = None,
) -> ScenarioHarnessReport:
    """Run scenario harness generation and return the report."""
    _log("Starting scenario harness generation")

    errors = _validate_input(inp)

    artifacts = _load_all_artifacts(inp.priorArtifacts)
    _log(f"Loaded {len(artifacts)} prior artifacts")

    scenarios: list[HarnessScenario] = []
    # Per-generator counts. This is an INTRA-phase dependency the phase-order
    # gate does not model: the generator sits inside p2 and consumes p2
    # siblings, via a glob with no declared precondition. Run before the
    # producers it reads, it emitted `0 harness scenario(s) from 9 artifact(s)`
    # with empty notes and no skippedReason -- and the p5 seeded-fuzzing lane it
    # feeds silently never existed. Re-running the same code against the
    # finished directory yields 40 scenarios. `0 scenarios because 6 of 8 inputs
    # were absent` is a different statement from `0 scenarios`. (#3659)
    by_generator: list[dict] = []
    for gen in _GENERATORS:
        produced = list(gen(artifacts, inp))
        by_generator.append({
            "generator": getattr(gen, "__name__", "").removeprefix("_gen_from_"),
            "scenarios": len(produced),
        })
        scenarios.extend(produced)
    # Apply the focus-category filter centrally so it governs all generators,
    # not only liveness. (#993)
    if inp.focusCategories:
        focus = set(inp.focusCategories)
        scenarios = [s for s in scenarios if s.category in focus]
    _log(f"Generated {len(scenarios)} harness scenarios")

    summary = f"{len(scenarios)} harness scenario(s) from {len(artifacts)} artifact(s)"
    if errors:
        summary = f"{summary}; {len(errors)} validation error(s)"

    silent = [row["generator"] for row in by_generator if not row["scenarios"]]
    skipped_reason = ""
    if not scenarios:
        skipped_reason = (
            f"no generator found input: {len(silent)} of {len(by_generator)} "
            f"read nothing from the {len(artifacts)} p2 artifact(s) available "
            f"when this ran ({', '.join(silent[:8])}"
            + (" ..." if len(silent) > 8 else "")
            + "). This is a zero BY ABSENCE, not a target with no scenarios: "
            "re-run after the p2 producers this consumes have written theirs"
        )

    report = ScenarioHarnessReport(
        scenarios=scenarios,
        validationErrors=errors,
        summary=summary,
        byGenerator=by_generator,
        skippedReason=skipped_reason,
        degraded=bool(skipped_reason),
        notes=inp.notes,
    )

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = output_dir / "scenario-harnesses.json"
        write_text(json_path, json.dumps(report.to_dict(), indent=2))
        md_path = output_dir / "scenario-harnesses.md"
        write_text(md_path, _render_markdown(report))
        _log(f"Wrote artifacts to {output_dir}")

    return report
