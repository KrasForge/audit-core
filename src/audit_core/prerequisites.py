"""What an ``apply_*`` step must find on disk before it does anything (AUDIT-202).

Every prepare/apply pair merges the agent's proposals into an artefact an
earlier step wrote. When that artefact was missing, six of the eight loaded
``{}`` in its place, matched nothing, reported ``applied: 0`` and exited 0. The
agent's work was gone and the run looked finished.

Both entry points call :func:`require_apply_input` first. The CLI turns the
error into exit status 2 and the MCP server into a tool error.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from audit_core.artifact_io import ArtifactSchemaError, load_artifact
from audit_core.models import (
    FindingProposalTasks,
    InvariantExpressionTasks,
    Invariants,
    InvariantSuite,
    RefutationTasks,
    Remediation,
    Report,
    ReviewPrep,
    ReviewWorkspace,
    RootCauseVerdictTasks,
    TriagedFindings,
    UntestedInvariants,
    ValidatedFindings,
)


class MissingPrerequisiteArtifactError(RuntimeError):
    """A step's upstream artefact is absent or unreadable, so it must not run."""

    def __init__(self, step: str, paths: tuple[Path, ...], produced_by: str,
                 detail: str = "") -> None:
        self.step, self.paths, self.produced_by = step, paths, produced_by
        what = " or ".join(str(p) for p in paths)
        super().__init__(
            f"{step} needs {what}, which {detail or 'does not exist'}. "
            f"Run `audit-core {produced_by}` first. Nothing was applied.")


@dataclass(frozen=True, slots=True)
class Prerequisite:
    """*files* are alternatives, in order of preference; any one satisfies it."""

    phase_dir: str
    files: tuple[str, ...]
    produced_by: str
    models: tuple[type, ...] = ()

    def model_for(self, path: Path) -> type | None:
        """Dataclass schema corresponding to *path*, or the primary model."""
        for name, model in zip(self.files, self.models, strict=False):
            if path.name == name:
                return model
        return self.models[0] if self.models else None


#: ``apply step -> what it merges into, or the task list its proposals answer``.
APPLY_PREREQUISITES: dict[str, Prerequisite] = {
    "apply_invariant_expressions": Prerequisite(
        "p2_threat_modeling", ("invariants.json",), "spec-reconstruction",
        (Invariants,)),
    "apply_finding_proposals": Prerequisite(
        "p4_manual_review",
        ("finding-proposal-tasks.json", "review-workspace.json", "review-prep.json"),
        "finding-proposals-prepare",
        (FindingProposalTasks, ReviewWorkspace, ReviewPrep)),
    "apply_untested_invariant_expressions": Prerequisite(
        "p4_manual_review",
        ("untested-invariants.json", "untested-invariant-expression-tasks.json"),
        "untested-invariant-expressions-prepare",
        (UntestedInvariants, InvariantExpressionTasks)),
    "apply_invariant_repairs": Prerequisite(
        "p5_dynamic_analysis", ("invariant-suite.json",), "invariant-suite",
        (InvariantSuite,)),
    "apply_author_field_proposals": Prerequisite(
        "p6_exploit_development", ("validated-findings.json",), "validated-findings",
        (ValidatedFindings,)),
    "apply_refutations": Prerequisite(
        "p6_exploit_development",
        ("refutation-tasks.json", "validated-findings.json"), "refutations-prepare",
        (RefutationTasks, ValidatedFindings)),
    "apply_severity_decisions": Prerequisite(
        "p7_severity_triage", ("triaged-findings.json",), "severity-triage",
        (TriagedFindings,)),
    "apply_report_writeups": Prerequisite(
        "p8_reporting", ("report.json",), "report-write",
        (Report,)),
    "apply_rootcause_verdicts": Prerequisite(
        "p9_remediation", ("remediation.json", "rootcause-verdict-tasks.json"),
        "remediation-check",
        (Remediation, RootCauseVerdictTasks)),
}


def require_apply_input(
    step: str, output_dir: Path, explicit: Path | None = None,
) -> dict:
    """The artefact *step* applies to, or :class:`MissingPrerequisiteArtifactError`.

    *explicit* is a path the caller named, and then it is the only candidate:
    falling back to another file would apply the proposals to something else.
    The located file is strictly schema-validated against its dataclass model
    via :func:`audit_core.artifact_io.load_artifact` (AUDIT-INV-02 / AUDIT-202).
    """
    spec = APPLY_PREREQUISITES[step]
    paths = (explicit,) if explicit is not None else tuple(
        output_dir / spec.phase_dir / name for name in spec.files)
    path = next((p for p in paths if p.is_file()), None)
    if path is None:
        raise MissingPrerequisiteArtifactError(step, paths, spec.produced_by)
    model = spec.model_for(path)
    if model is not None:
        try:
            load_artifact(path, model, strict=True)
        except (OSError, ArtifactSchemaError) as exc:
            raise MissingPrerequisiteArtifactError(
                step, (path,), spec.produced_by,
                f"fails {model.__name__} schema validation ({exc})",
            ) from exc
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MissingPrerequisiteArtifactError(
            step, (path,), spec.produced_by, f"cannot be read ({exc})") from exc
    if not isinstance(data, dict):
        raise MissingPrerequisiteArtifactError(
            step, (path,), spec.produced_by,
            f"is a JSON {type(data).__name__}, not an object")
    return data
