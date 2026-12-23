"""Reproducible-run manifest (``run-manifest.json``).

An audit run's output depends on things that are never recorded: the
audit-core version, the target repo + commit, which of the ~40 *optional*
external tools were actually present (each degrades silently when missing),
which per-phase artefacts got written, and any RNG seeds. Two runs can then
differ with no way to explain why, and a third party can't reproduce a result.

This module builds a single top-level ``run-manifest.json`` capturing that
provenance so a run is reproducible and verifiable. It is written at the end of
``audit-core run`` and can be (re)generated from an existing output directory
with ``audit-core manifest``.

The manifest is intentionally self-contained (its own dataclass, no init
template): unlike the per-phase artefacts it is generated fresh from the
environment + output tree rather than scaffolded, exactly like
``run-summary.json``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path

from audit_core import __version__
from audit_core.artifact_io import write_text
from audit_core.init import PHASE_DIRS
from audit_core.runner import run
from audit_core.tools_report import TOOLS, ToolSpec, which

SCHEMA_VERSION = 1
MANIFEST_NAME = "run-manifest.json"

# Tool availability statuses recorded in the manifest. A missing binary is
# "degraded" (the phase ran with reduced coverage), never silently "clean".
STATUS_PRESENT = "present"
STATUS_DEGRADED = "degraded"


# ── dataclasses ──────────────────────────────────────────────────────────


@dataclass
class ToolRecord:
    name: str
    binary: str
    category: str
    phases: list[str]
    available: bool
    status: str  # STATUS_PRESENT | STATUS_DEGRADED


@dataclass
class ArtefactRecord:
    name: str
    path: str  # relative to the output directory
    present: bool


@dataclass
class PhaseArtefacts:
    phase: str
    present: int
    expected: int
    artefacts: list[ArtefactRecord]


@dataclass
class SubmoduleRecord:
    path: str
    pinnedTo: str


@dataclass
class TargetInfo:
    repo: str
    commit: str | None = None
    branch: str | None = None
    submodules: list[SubmoduleRecord] = field(default_factory=list)


@dataclass
class RunInfo:
    startedAt: str | None = None
    finishedAt: str | None = None
    durationSeconds: float | None = None
    phasesRun: list[int] = field(default_factory=list)
    aborted: bool = False
    skipTools: bool = False


@dataclass
class ManifestSummary:
    toolsPresent: int
    toolsDegraded: int
    toolsTotal: int
    artefactsPresent: int
    artefactsExpected: int


@dataclass
class RunManifest:
    schemaVersion: int
    auditCoreVersion: str
    generatedAt: str
    target: TargetInfo
    run: RunInfo
    config: dict
    tools: list[ToolRecord]
    artefacts: list[PhaseArtefacts]
    seeds: dict
    summary: ManifestSummary

    def to_dict(self) -> dict:
        return asdict(self)


# ── helpers ──────────────────────────────────────────────────────────────


def _now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def git_head(repo: Path) -> str | None:
    """Current HEAD commit SHA, or ``None`` outside a git checkout."""
    result = run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=10)
    if result.returncode != 0:
        return None
    sha = result.stdout.strip()
    return sha or None


def git_branch(repo: Path) -> str | None:
    """Current branch name, or ``None`` (detached HEAD / not a git repo)."""
    result = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo, timeout=10)
    if result.returncode != 0:
        return None
    branch = result.stdout.strip()
    if not branch or branch == "HEAD":
        return None
    return branch


def git_submodules(repo: Path) -> list[SubmoduleRecord]:
    """Pinned submodule commits (empty when there are none / not a git repo)."""
    result = run(
        ["git", "submodule", "status", "--recursive"], cwd=repo, timeout=30,
    )
    if result.returncode != 0 or not result.stdout:
        return []
    records: list[SubmoduleRecord] = []
    for line in result.stdout.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        # Format: " <sha> <path> (<desc>)" with a +/-/U status prefix.
        parts = line.lstrip("+-U ").split(None, 2)
        if len(parts) >= 2:
            records.append(SubmoduleRecord(path=parts[1], pinnedTo=parts[0]))
    return records


def probe_tool_records(tools: list[ToolSpec] | None = None) -> list[ToolRecord]:
    """Probe the external-tool registry, tagging each present or degraded."""
    registry = TOOLS if tools is None else tools
    records: list[ToolRecord] = []
    for t in registry:
        available = which(t.binary)
        records.append(ToolRecord(
            name=t.name,
            binary=t.binary,
            category=t.category,
            phases=list(t.phases),
            available=available,
            status=STATUS_PRESENT if available else STATUS_DEGRADED,
        ))
    return records


def _templates_root() -> Path:
    return Path(str(resources.files("audit_core") / "json"))


def collect_phase_artefacts(output_dir: Path) -> list[PhaseArtefacts]:
    """For every phase template, record whether the run produced it."""
    templates = _templates_root()
    phases: list[PhaseArtefacts] = []
    for phase in PHASE_DIRS:
        tdir = templates / phase
        if not tdir.is_dir():
            continue
        records: list[ArtefactRecord] = []
        present = 0
        for tmpl in sorted(tdir.glob("*.json")):
            rel = f"{phase}/{tmpl.name}"
            exists = (output_dir / phase / tmpl.name).is_file()
            if exists:
                present += 1
            records.append(ArtefactRecord(name=tmpl.name, path=rel, present=exists))
        phases.append(PhaseArtefacts(
            phase=phase, present=present, expected=len(records), artefacts=records,
        ))
    return phases


# ── builder ──────────────────────────────────────────────────────────────


def build_manifest(
    output_dir: Path,
    repo: Path | None = None,
    *,
    config: dict | None = None,
    run_summary: dict | None = None,
    tools: list[ToolSpec] | None = None,
    seeds: dict | None = None,
    started_at: str | None = None,
    finished_at: str | None = None,
    generated_at: str | None = None,
) -> RunManifest:
    """Build a :class:`RunManifest` for *output_dir*.

    ``run_summary`` is the dict emitted by :func:`run_pipeline.run_pipeline`;
    when present its repo / phases / abort / skip-tools fields seed the manifest.
    Everything is otherwise derived from the environment and the output tree, so
    the manifest can also be regenerated after the fact.
    """
    output_dir = Path(output_dir).resolve()

    # Resolve the target repo: explicit arg wins, else the run summary.
    repo_path: Path | None = repo
    if repo_path is None and run_summary and run_summary.get("repo"):
        repo_path = Path(str(run_summary["repo"]))

    target = TargetInfo(repo=str(repo_path) if repo_path else "")
    if repo_path is not None and repo_path.is_dir():
        target.commit = git_head(repo_path)
        target.branch = git_branch(repo_path)
        target.submodules = git_submodules(repo_path)

    run_info = RunInfo(
        startedAt=started_at,
        finishedAt=finished_at,
        skipTools=bool(run_summary.get("toolsSkipped")) if run_summary else False,
        aborted=bool(run_summary.get("aborted")) if run_summary else False,
        phasesRun=list(run_summary.get("phasesRun", [])) if run_summary else [],
    )
    if started_at and finished_at:
        run_info.durationSeconds = _duration_seconds(started_at, finished_at)

    tool_records = probe_tool_records(tools)
    tools_present = sum(1 for t in tool_records if t.available)
    tools_degraded = len(tool_records) - tools_present

    phase_artefacts = collect_phase_artefacts(output_dir)
    artefacts_present = sum(p.present for p in phase_artefacts)
    artefacts_expected = sum(p.expected for p in phase_artefacts)

    return RunManifest(
        schemaVersion=SCHEMA_VERSION,
        auditCoreVersion=__version__,
        generatedAt=generated_at or _now_iso(),
        target=target,
        run=run_info,
        config=config or {},
        tools=tool_records,
        artefacts=phase_artefacts,
        seeds=seeds or {},
        summary=ManifestSummary(
            toolsPresent=tools_present,
            toolsDegraded=tools_degraded,
            toolsTotal=len(tool_records),
            artefactsPresent=artefacts_present,
            artefactsExpected=artefacts_expected,
        ),
    )


def _duration_seconds(started_at: str, finished_at: str) -> float | None:
    try:
        start = datetime.fromisoformat(started_at)
        end = datetime.fromisoformat(finished_at)
    except ValueError:
        return None
    return round((end - start).total_seconds(), 3)


def write_manifest(output_dir: Path, manifest: RunManifest) -> Path:
    """Write *manifest* to ``<output_dir>/run-manifest.json`` and return the path."""
    import json

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / MANIFEST_NAME
    write_text(path, json.dumps(manifest.to_dict(), indent=2) + "\n")
    return path


def format_manifest(manifest: RunManifest) -> str:
    """Human-readable one-screen summary of a manifest."""
    m = manifest
    lines = [
        f"Run manifest: audit-core {m.auditCoreVersion}",
        f"Target: {m.target.repo or '(unknown)'}",
    ]
    if m.target.commit:
        branch = f" ({m.target.branch})" if m.target.branch else ""
        lines.append(f"Commit: {m.target.commit}{branch}")
    if m.target.submodules:
        lines.append(f"Submodules: {len(m.target.submodules)} pinned")
    if m.run.phasesRun:
        lines.append(f"Phases run: {m.run.phasesRun}")
    lines.append(
        f"Tools: {m.summary.toolsPresent} present, "
        f"{m.summary.toolsDegraded} degraded (of {m.summary.toolsTotal})"
    )
    lines.append(
        f"Artefacts: {m.summary.artefactsPresent}/{m.summary.artefactsExpected} present"
    )
    lines.append(f"Generated: {m.generatedAt}")
    return "\n".join(lines)
