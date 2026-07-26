"""Single source of truth for the upstream inputs each phase consumes.

The same audit historically produced *different* results depending on the
entrypoint, because ``cli.py`` and ``mcp_server.py`` assembled every phase's
inputs independently and drifted apart (#1259 p4 Soroban path lost via CLI,
#1260 p9A PoC re-exec skipped via MCP, #1261 p2 state-machine hypotheses
MCP-only, #1280 corpus / custom-rules). That is a whole class of
correctness-by-entrypoint bugs.

This module declares, in one place, exactly which upstream artifacts each
phase needs. Both entrypoints resolve their inputs through :func:`load_phase_artifacts`
so neither can silently omit an input, and ``tests/test_phase_inputs.py``
asserts the CLI handler and the MCP tool for every declared phase reference the
same artifact set — the parity test that keeps the two from diverging again.

Adding a new upstream input to a phase is therefore a single edit here; the
parity test then forces the same wiring into both entrypoints.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

# The eleven audit-pipeline phase directories, in order. An artifact may only
# be sourced from one of these (validated by the parity test).
PHASE_DIRS: tuple[str, ...] = (
    "p0_scoping",
    "p1_fingerprinting",
    "p2_threat_modeling",
    "p3_automated_triage",
    "p4_manual_review",
    "p5_dynamic_analysis",
    "p6_exploit_development",
    "p7_severity_triage",
    "p8_reporting",
    "p9_remediation",
    "p10_monitoring",
)


def audit_root(output_dir: Path) -> Path:
    """The audit-output **root**, given either the root or a phase directory.

    Phase 5 split the convention: ``gas_dos``, ``fork_testing``,
    ``mutation_testing``, ``incentive_simulation`` and ``formal_verify`` receive
    the root and append ``p5_dynamic_analysis/`` themselves, while ``test_prep``,
    ``test_workspace`` and ``test_results`` are handed the p5 directory and treat
    it as their base. A caller following the wrong one wrote to
    ``…/p5_dynamic_analysis/p5_dynamic_analysis/…`` or resolved a sibling phase
    from the wrong parent — and the write was then silently skipped by an
    ``if …parent.is_dir()`` guard, so the feedback never landed and no error
    surfaced. Normalising here makes either convention resolve to the same
    place. (#2290)
    """
    return output_dir.parent if output_dir.name in PHASE_DIRS else output_dir


def phase_output_dir(output_dir: Path, phase: str) -> Path:
    """``<audit-output root>/<phase>``, accepting either convention. (#2290)"""
    return audit_root(output_dir) / phase


@dataclass(frozen=True)
class Artifact:
    """One upstream artifact a phase consumes.

    ``param`` is the keyword argument the phase's ``run_*`` function receives,
    ``phase_dir`` is the upstream phase directory it is written to, and
    ``filename`` is the JSON artifact's file name within that directory.
    """

    param: str
    phase_dir: str
    filename: str


@dataclass(frozen=True)
class PhaseInputSpec:
    """The declarative input contract for a single phase entrypoint."""

    key: str
    output_phase: str
    output_file: str
    cli_handler: str
    mcp_tool: str
    artifacts: tuple[Artifact, ...]
    scalar_args: tuple[str, ...] = field(default_factory=tuple)

    def params(self) -> tuple[str, ...]:
        """The ordered set of artifact keyword arguments this phase receives."""
        return tuple(a.param for a in self.artifacts)

    def filenames(self) -> tuple[str, ...]:
        """The upstream artifact file names this phase consumes."""
        return tuple(a.filename for a in self.artifacts)


# ── The spec ────────────────────────────────────────────────────────────────
#
# Each entry names the CLI handler and MCP tool that implement the phase so the
# parity test can hold them to the same artifact set. Keep the artifact list in
# sync with the phase's ``run_*`` signature; the parity test enforces that both
# entrypoints reference every filename declared here. A new phase is a plain
# ``PhaseInputSpec(...)`` entry in this dict — there is no registration step to
# route it through; an unused identity helper ``_spec(spec) -> spec``, left over
# from a decorator design that was never adopted, used to imply otherwise. (#3218)

PHASE_INPUTS: dict[str, PhaseInputSpec] = {
    # Phase 2.11 — State machine analysis (#1261: MCP-only hypotheses were the
    # symptom of the two entrypoints assembling this input independently).
    "state_machine_analysis": PhaseInputSpec(
        key="state_machine_analysis",
        output_phase="p2_threat_modeling",
        output_file="state-machine-analysis.json",
        cli_handler="_cmd_state_machine_analysis",
        mcp_tool="state_machine_analysis",
        artifacts=(
            Artifact("graph_analysis", "p1_fingerprinting", "graph-analysis.json"),
        ),
    ),
    # Phase 4B — Semi-automated review (#1259: the Soroban review path is driven
    # by fingerprint.json, which the CLI used to drop).
    "review_workspace": PhaseInputSpec(
        key="review_workspace",
        output_phase="p4_manual_review",
        output_file="review-workspace.json",
        cli_handler="_cmd_review_workspace",
        mcp_tool="review_workspace",
        artifacts=(
            Artifact("review_prep", "p4_manual_review", "review-prep.json"),
            Artifact("value_flow", "p1_fingerprinting", "value-flow.json"),
            Artifact("invariants", "p2_threat_modeling", "invariants.json"),
            Artifact("provenance", "p0_scoping", "provenance.json"),
            Artifact("target_profile", "p0_scoping", "target-profile.json"),
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json"),
            Artifact("attack_surface", "p1_fingerprinting", "attack-surface.json"),
            Artifact("triage", "p3_automated_triage", "triage.json"),
            Artifact("actors", "p1_fingerprinting", "actors.json"),
            Artifact("coverage_analysis", "p3_automated_triage", "coverage-analysis.json"),
            Artifact("graph_analysis", "p1_fingerprinting", "graph-analysis.json"),
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json"),
            Artifact("code_scan", "p2_threat_modeling", "cross-chain-code-scan.json"),
            Artifact("phase3_synthesis", "p3_automated_triage", "phase3-synthesis.json"),
            Artifact("environment", "p1_fingerprinting", "environment.json"),
            Artifact("scope", "p0_scoping", "scope.json"),
        ),
        scalar_args=("skip_tools",),
    ),
    # Phase 9A — Remediation verification (#1260: validated-findings.json carries
    # the PoCs re-executed by verify_fixes; the MCP path used to skip it).
    "remediation_check": PhaseInputSpec(
        key="remediation_check",
        output_phase="p9_remediation",
        output_file="remediation.json",
        cli_handler="_cmd_remediation_check",
        mcp_tool="remediation_check",
        artifacts=(
            Artifact("report", "p8_reporting", "report.json"),
            Artifact("findings", "p4_manual_review", "findings.json"),
            Artifact("test_results", "p5_dynamic_analysis", "test-results.json"),
            Artifact("triage_results", "p7_severity_triage", "triaged-findings.json"),
            Artifact("validated_findings", "p6_exploit_development", "validated-findings.json"),
            Artifact("existing_remediation", "p9_remediation", "remediation.json"),
        ),
        scalar_args=("fix_branch", "base_branch", "skip_tools"),
    ),
    # Phase 9B — Fix-diff review. Declared so the parity test covers it: the two
    # entrypoints had drifted — only the CLI fell back to p3 triage.json (which
    # `detect_incomplete_fix` has dedicated handling and tests for) and to a
    # repo-root scope.json, so incomplete-fix detection went dark and
    # `upgradeable` was misdetected on the MCP path. (#2230)
    "remediation_review": PhaseInputSpec(
        key="remediation_review",
        output_phase="p9_remediation",
        output_file="remediation-review.json",
        cli_handler="_cmd_remediation_review",
        mcp_tool="remediation_review",
        artifacts=(
            Artifact("remediation", "p9_remediation", "remediation.json"),
            Artifact("findings", "p4_manual_review", "findings.json"),
            Artifact("triage", "p7_severity_triage", "triaged-findings.json"),
            Artifact("scope", "p0_scoping", "scope.json"),
        ),
        scalar_args=("skip_tools",),
    ),
    # Phase 9C — Finalisation. `status-overrides.json` is auditor-authored
    # *input* that lives in an output directory, and is the sole manual lever of
    # the manual tier; the MCP tool never read it. (#2230, #1228)
    "remediation_finalize": PhaseInputSpec(
        key="remediation_finalize",
        output_phase="p9_remediation",
        output_file="remediation.json",
        cli_handler="_cmd_remediation_finalize",
        mcp_tool="remediation_finalize",
        artifacts=(
            Artifact("remediation", "p9_remediation", "remediation.json"),
            Artifact("review", "p9_remediation", "remediation-review.json"),
            Artifact("findings", "p4_manual_review", "findings.json"),
            Artifact("scope", "p0_scoping", "scope.json"),
            Artifact("status_overrides", "p9_remediation", "status-overrides.json"),
            Artifact("rootcause_verdicts", "p9_remediation", "rootcause-verdicts.json"),
        ),
    ),
    # Phase 10 — Monitoring setup: derives the monitoring plan from the terminal
    # remediation artifact plus upstream context.
    "monitoring_setup": PhaseInputSpec(
        key="monitoring_setup",
        output_phase="p10_monitoring",
        output_file="monitoring.json",
        cli_handler="_cmd_monitoring_setup",
        mcp_tool="monitoring_setup",
        artifacts=(
            Artifact("remediation", "p9_remediation", "remediation.json"),
            Artifact("report", "p8_reporting", "report.json"),
            Artifact("actors", "p1_fingerprinting", "actors.json"),
            Artifact("value_flow", "p1_fingerprinting", "value-flow.json"),
            Artifact("invariants", "p2_threat_modeling", "invariants.json"),
            Artifact("recon", "p1_fingerprinting", "recon.json"),
            Artifact("scope", "p0_scoping", "scope.json"),
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json"),
        ),
    ),
}


def get_spec(key: str) -> PhaseInputSpec:
    """Return the spec for *key* or raise ``KeyError`` with the known keys."""
    try:
        return PHASE_INPUTS[key]
    except KeyError as exc:
        known = ", ".join(sorted(PHASE_INPUTS))
        raise KeyError(f"unknown phase-input key {key!r}; known: {known}") from exc


def input_params(key: str) -> frozenset[str]:
    """The artifact keyword-argument set a phase receives (for parity checks)."""
    return frozenset(get_spec(key).params())


def resolve_paths(key: str, output_dir: Path) -> dict[str, Path]:
    """Map each artifact ``param`` to its default on-disk path under *output_dir*."""
    spec = get_spec(key)
    return {
        a.param: output_dir / a.phase_dir / a.filename for a in spec.artifacts
    }


def load_phase_artifacts(
    key: str,
    output_dir: Path,
    *,
    reader: Callable[[Path], dict],
    overrides: Mapping[str, Path | None] | None = None,
) -> dict[str, dict]:
    """Load every declared artifact for *key* into a ``param -> dict`` mapping.

    Both entrypoints call this so neither can silently omit an input. *reader*
    is the entrypoint's own JSON loader (the CLI warns on a parse error, the MCP
    is silent), and *overrides* supplies explicit per-param paths — e.g. the
    CLI's ``--review-prep`` flag — that take precedence over the default path.
    """
    spec = get_spec(key)
    ov = overrides or {}
    out: dict[str, dict] = {}
    for art in spec.artifacts:
        explicit = ov.get(art.param)
        path = explicit if explicit is not None else output_dir / art.phase_dir / art.filename
        out[art.param] = reader(path)
    return out
