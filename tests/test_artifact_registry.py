"""Every artifact's declared phase directory must be the one a producer writes to.

Three breaks of this shape shipped at once, and none of them was detectable by
reading either side alone (#3482, #3483):

* ``known-exploit-matches.json`` — written to ``p3_automated_triage/`` by both
  entrypoints, read from ``p1_fingerprinting/`` by both consumers and by the
  ``audit://`` registry. Consumer and declaration agreed with each other, so
  ``test_phase_inputs`` passed; they were simply both wrong about the producer.
  ``lane_briefing`` recorded it ``missingUpstream`` on every run and shipped
  ``priorArtAppendix: []`` — which reads as "no historical exploit resembles
  this protocol", not as "we looked in the wrong directory".
* ``correlation.json`` — the same break confined to the registry, found by the
  sweep the issue prompted rather than reported. Every consumer read the right
  place, so nothing degraded; the artifact was just unreachable by URI.
* ``phase3-synthesis.json`` — declared a **required** p4 input with
  ``produced_by="triage-output"``, and no producer wrote it at all. The writer
  existed (``run_phase3_synthesis``) and was called from nowhere.

The common cause is that a declaration names a *location* and a *producer*, and
nothing checked either claim against the code that writes the file. This module
does, by extracting the write sites.

**On the extractor's own honesty.** A test that mines source text can pass by
resolving nothing, which is the "empty ≠ clean" failure this repo keeps fixing —
one level up, in the guard itself. So :func:`producer_index` is held to a floor
and every artifact it cannot resolve has to be named in :data:`UNRESOLVED`. A
refactor that breaks the extraction fails this file loudly instead of turning it
green.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from audit_core.mcp_server import _ARTIFACT_MAP
from audit_core.phase_inputs import PHASE_DIRS, PHASE_INPUTS

SRC = Path(__file__).resolve().parents[1] / "src" / "audit_core"

#: The two entrypoints. Every artifact reaches disk through one of them.
ENTRYPOINTS = (SRC / "cli.py", SRC / "mcp_server.py")

#: The write helpers whose first argument is the artifact path. ``_recorded`` /
#: ``_emit_recorded`` are the p4 recording sinks, which take a lane shard too.
WRITERS = frozenset({
    "_emit", "_emit_recorded", "_write_and_return", "_return_persisted",
    "_recorded",
})

#: Artifacts with no statically resolvable write site, each with the reason.
#: Being an explicit list is the point: an entry here is a decision, and a new
#: unresolvable artifact fails the floor test until someone adds it with a
#: reason. Keep it sorted.
UNRESOLVED: dict[str, str] = {
    "gas-optimizations.json":
        "written by p8_reporting/manual_report_writing.write_gas_deliverable, "
        "which both entrypoints call with an already-resolved phase dir. It is "
        "a slice of the finalised report.json rather than a producer of its "
        "own, so that it inherits the redaction pass (#3674)",
    "refutations-applied.json":
        "written by p6_exploit_development/refutation_proposals.py, which "
        "receives an already-resolved phase dir as output_dir",
    "rootcause-verdicts-applied.json":
        "written by p9_remediation/fix_verdict_proposals.py, same shape",
}


def _dir_of(node: ast.AST) -> str:
    """The phase directory a path expression ends in, or ``""``.

    Covers ``<anything> / "pN_phase"`` — the binding both entrypoints use at the
    top of every handler (``p3 = o / "p3_automated_triage"``), and what turns a
    write site into a phase *claim*.
    """
    if (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Div)
        and isinstance(node.right, ast.Constant)
        and node.right.value in PHASE_DIRS
    ):
        return str(node.right.value)
    return ""


def _locals_of(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    """``({dir var: phase}, {path var: (phase, filename)})`` bound inside *fn*."""
    dirs: dict[str, str] = {}
    paths: dict[str, tuple[str, str]] = {}
    for node in ast.walk(fn):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target, value = node.targets[0], node.value
        if not isinstance(target, ast.Name):
            continue
        phase = _dir_of(value)
        if phase:
            dirs[target.id] = phase
            continue
        # `cov_path = o / "p8_reporting" / "coverage.json"` — the artifact path
        # itself bound to a local and written through the alias.
        if (
            isinstance(value, ast.BinOp)
            and isinstance(value.op, ast.Div)
            and isinstance(value.right, ast.Constant)
            and str(value.right.value).endswith(".json")
        ):
            owner = _dir_of(value.left) or dirs.get(
                value.left.id if isinstance(value.left, ast.Name) else "", "",
            )
            if owner:
                paths[target.id] = (owner, str(value.right.value))
    return dirs, paths


def _write_targets(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[tuple[str, str]]:
    """``(phase dir, filename)`` for every write call in *fn*.

    Three shapes: ``<dir var> / "name.json"``, the fully spelled
    ``<root> / "pN_phase" / "name.json"``, and a bare local bound to either.
    """
    dirs, paths = _locals_of(fn)
    found: list[tuple[str, str]] = []
    for call in ast.walk(fn):
        if not isinstance(call, ast.Call) or not call.args:
            continue
        func = call.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
        if name not in WRITERS:
            continue
        arg = call.args[0]
        if isinstance(arg, ast.Name) and arg.id in paths:
            found.append(paths[arg.id])
            continue
        if not (isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Div)):
            continue
        if not (isinstance(arg.right, ast.Constant)
                and str(arg.right.value).endswith(".json")):
            continue
        phase = _dir_of(arg.left) or dirs.get(
            arg.left.id if isinstance(arg.left, ast.Name) else "", "",
        )
        if phase:
            found.append((phase, str(arg.right.value)))
    return found


def producer_index() -> dict[str, set[str]]:
    """``{artifact filename: {phase dir it is written to}}``, from the AST.

    ``PHASE_INPUTS`` cannot serve as the producer registry — it declares only
    the 36 phases that *consume* something, covering 30 of the 131 registered
    artifacts and none of the three that were broken. The write sites are the
    only complete statement of where an artifact actually lands.
    """
    index: dict[str, set[str]] = {}
    for path in ENTRYPOINTS:
        tree = ast.parse(path.read_text())
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for phase, filename in _write_targets(fn):
                index.setdefault(filename, set()).add(phase)
    return index


def registry_filename(name: str, info: tuple[str, ...]) -> str:
    """The on-disk file a registry key names.

    A row may carry a third element aliasing the key to a different file
    (``p3-visualizations.json`` → ``visualizations.json``), which is how
    ``list_artifacts`` resolves it; comparing the key against the write sites
    would report the alias as unproduced.
    """
    return info[2] if len(info) > 2 else name


INDEX = producer_index()


class TestTheExtractorItself:
    """A registry test that resolved nothing would pass. Hold it to a floor."""

    def test_resolves_the_overwhelming_majority_of_registered_artifacts(self):
        registered = {registry_filename(n, i) for n, i in _ARTIFACT_MAP.items()}
        resolved = registered & set(INDEX)
        missing = sorted(registered - set(INDEX) - set(UNRESOLVED))
        assert not missing, (
            "these registered artifacts have no statically resolvable write "
            "site. Either a producer was removed (a real bug) or the write "
            "shape changed and the extractor needs teaching -- do not silence "
            f"this by deleting the assertion: {missing}"
        )
        # A hard floor as well as a per-artifact list: a change that makes the
        # extractor return {} would satisfy the check above by making
        # `registered - INDEX` land entirely in UNRESOLVED only if someone also
        # emptied the registry, but a change that halves the yield would not be
        # caught by anything else.
        assert len(resolved) >= 100, (
            f"extractor yield collapsed to {len(resolved)} of {len(registered)} "
            f"registered artifacts; it is no longer checking what it claims to"
        )

    def test_unresolved_list_carries_no_dead_entries(self):
        stale = sorted(set(UNRESOLVED) & set(INDEX))
        assert not stale, (
            f"these are resolvable now and should leave UNRESOLVED: {stale}"
        )

    def test_every_producer_writes_into_a_known_phase_directory(self):
        bad = {f: sorted(p) for f, p in INDEX.items()
               if not set(p) <= set(PHASE_DIRS)}
        assert not bad, bad


class TestRegistryAgreesWithProducers:
    """`_ARTIFACT_MAP` is what `audit://` and `list_artifacts` resolve against."""

    def test_declared_phase_is_the_phase_written_to(self):
        wrong = {}
        for name, info in _ARTIFACT_MAP.items():
            written = INDEX.get(registry_filename(name, info))
            if written and info[0] not in written:
                wrong[name] = (info[0], sorted(written))
        assert not wrong, (
            "registry phase != producer phase, so `audit://<name>` resolves to "
            "a path nothing writes and `list_artifacts` reports a file that "
            f"exists as absent: {wrong}"
        )


class TestConsumersAgreeWithProducers:
    """The break `test_phase_inputs` structurally cannot see. (#3483)"""

    def test_every_consumed_artifact_is_read_from_where_it_is_written(self):
        wrong: dict[str, object] = {}
        for key, spec in PHASE_INPUTS.items():
            for art in spec.artifacts:
                phases = INDEX.get(art.filename)
                if phases and art.phase_dir not in phases:
                    wrong[f"{key}:{art.filename}"] = (
                        art.phase_dir, sorted(phases),
                    )
        assert not wrong, (
            "a consumer reads an artifact from a directory no producer writes "
            "to. The parity test cannot catch this: it checks the two "
            "entrypoints against the declaration, and here the declaration "
            f"itself is wrong: {wrong}"
        )


class TestRequiredArtifactsHaveAProducer:
    """A required input nothing writes can never be satisfied. (#3482)"""

    @pytest.mark.parametrize(
        "key",
        sorted(k for k, s in PHASE_INPUTS.items() if s.required_artifacts()),
    )
    def test_required_inputs_are_produced_by_something(self, key):
        spec = PHASE_INPUTS[key]
        orphans = sorted(
            art.filename for art in spec.required_artifacts()
            if art.filename not in INDEX and art.filename not in UNRESOLVED
        )
        assert not orphans, (
            f"{key} requires {orphans}, which no registered producer writes. "
            f"The gate can therefore never be satisfied and every run degrades"
        )

    def test_named_producer_is_a_real_subcommand(self):
        from audit_core.phase_surface import TOOLS

        subcommands = {cli for _mcp, cli, _phase in TOOLS if cli}
        unknown: dict[str, str] = {}
        for key, spec in PHASE_INPUTS.items():
            for art in spec.required_artifacts():
                if art.produced_by and art.produced_by not in subcommands:
                    unknown[f"{key}:{art.filename}"] = art.produced_by
        assert not unknown, (
            "`produced_by` is printed to an operator as `audit-core <cmd>`, so "
            f"naming a command that does not exist is worse than naming none: "
            f"{unknown}"
        )
