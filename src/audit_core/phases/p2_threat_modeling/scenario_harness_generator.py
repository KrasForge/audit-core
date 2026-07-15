"""Phase 2.10 — Scenario Harness Generator.

Reads prior threat-modeling artifacts (assumption-liveness, oapp-integration,
config-interactions, message-lifecycle, vm-semantic-diff) and generates
concrete test harness scenarios that can be used in dynamic analysis.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable
from pathlib import Path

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
        return json.loads(p.read_text())
    except (json.JSONDecodeError, OSError):
        _log(f"Cannot parse artifact: {p}")
        return {}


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
            if _has_any_key(sc, _OAPP_MARKERS) or _has_any_key(sc, _CONFIG_MARKERS):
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
                title=f"Harness: config conflict — {desc[:60]}",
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
        edges = art.get("edgeCases", [])
        if not isinstance(edges, list):
            continue
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            desc = str(edge.get("description", edge.get("title", f"edge-{idx}")))
            severity = edge.get("severity", "medium")
            harnesses.append(HarnessScenario(
                id=f"H-msg-{idx}",
                title=f"Harness: message edge — {desc[:60]}",
                category="message-lifecycle",
                severity=severity,
                setupSteps=["Deploy messaging contracts",
                            "Set up source and destination chain mocks"],
                actionSteps=[f"Trigger edge case: {desc}"],
                assertionSteps=[f"Verify message lifecycle handles: {desc}"],
                sourcePhase="message-lifecycle",
                sourceArtifact=f"edge-{idx}",
                framework=inp.framework,
            ))
            idx += 1
    return harnesses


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
        diffs = art.get("diffs", art.get("mismatches", []))
        if not isinstance(diffs, list):
            continue
        for diff in diffs:
            if not isinstance(diff, dict):
                continue
            desc = str(diff.get("description", diff.get("mismatch", f"diff-{idx}")))
            severity = diff.get("severity", "medium")
            harnesses.append(HarnessScenario(
                id=f"H-vm-{idx}",
                title=f"Harness: VM mismatch — {desc[:60]}",
                category="vm-semantic-diff",
                severity=severity,
                setupSteps=["Deploy contracts targeting both VM environments"],
                actionSteps=[f"Exercise boundary: {desc}"],
                assertionSteps=[f"Verify consistent behavior across VMs: {desc}"],
                sourcePhase="vm-semantic-diff",
                sourceArtifact=f"diff-{idx}",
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
                action.append(f"Attempt backward transition {from_st} → {to_st}")
            elif cat == "no-access-control":
                action.append(f"Call {func}() from unauthorized account")

            assertion = [f"Verify: {desc}"]
            if cat == "unguarded-transition":
                assertion.append("Assert state cannot be set from invalid starting states")
            elif cat == "no-access-control":
                assertion.append("Assert unauthorized caller is reverted")

            harnesses.append(HarnessScenario(
                id=f"H-sm-{idx}",
                title=f"Harness: state-machine {cat} — {func}",
                category="state-machine",
                severity=sev,
                setupSteps=setup,
                actionSteps=action,
                assertionSteps=assertion,
                sourcePhase="state-machine-analysis",
                sourceArtifact=f"risk-{idx}",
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
        errs.append("No prior artifacts specified — no scenarios can be generated")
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
    for gen in _GENERATORS:
        scenarios.extend(gen(artifacts, inp))
    # Apply the focus-category filter centrally so it governs all generators,
    # not only liveness. (#993)
    if inp.focusCategories:
        focus = set(inp.focusCategories)
        scenarios = [s for s in scenarios if s.category in focus]
    _log(f"Generated {len(scenarios)} harness scenarios")

    summary = f"{len(scenarios)} harness scenario(s) from {len(artifacts)} artifact(s)"
    if errors:
        summary = f"{summary}; {len(errors)} validation error(s)"

    report = ScenarioHarnessReport(
        scenarios=scenarios,
        validationErrors=errors,
        summary=summary,
        notes=inp.notes,
    )

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = output_dir / "scenario-harnesses.json"
        json_path.write_text(json.dumps(report.to_dict(), indent=2))
        md_path = output_dir / "scenario-harnesses.md"
        md_path.write_text(_render_markdown(report))
        _log(f"Wrote artifacts to {output_dir}")

    return report
