"""Input content receipts and transitive invalidation for audit artifacts."""

from __future__ import annotations

import hashlib
import json
from contextvars import ContextVar
from pathlib import Path
from uuid import uuid4

_RUN: ContextVar[tuple[str, str] | None] = ContextVar("artifact_run", default=None)
_READS: ContextVar[dict[str, str] | None] = ContextVar("artifact_reads", default=None)
MANIFEST = ".artifact-provenance.json"


def begin_run(producer: str) -> None:
    """Start isolated bookkeeping for one CLI command or asynchronous MCP call."""
    _RUN.set((uuid4().hex, producer))
    _READS.set({})


def end_run() -> None:
    _RUN.set(None)
    _READS.set({})


def observe_read(path: Path, text: str) -> None:
    if _RUN.get() is not None:
        _READS.set({**(_READS.get() or {}), str(path.resolve()): _digest(text)})


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _root(path: Path) -> Path | None:
    from audit_core.phase_inputs import PHASE_DIRS

    return next((p.parent for p in path.parents if p.name in PHASE_DIRS), None)


def record_write(path: Path, text: str) -> None:
    """Record the exact inputs read, not the contents found after execution."""
    run = _RUN.get()
    if run is None or path.suffix not in {".json", ".md"} or path.name == MANIFEST:
        return
    path = path.resolve()
    root = _root(path)
    if root is None:
        return
    from audit_core.artifact_io import atomic_write_text
    from audit_core.filelock import artifact_lock

    manifest = root / MANIFEST
    with artifact_lock(manifest):
        rows = load_receipts(root)
        rel = str(path.relative_to(root))
        previous = rows.get(rel, {})
        reads = _READS.get() or {}
        inherited = []
        unverified = ""
        if str(path) in reads:
            # Reading the output before writing may carry old contributions.
            # Keep their original hashes, including conflicting snapshots of
            # an input reread by the new producer. A complete rebuild that does
            # not consume the old artifact starts a fresh lineage instead.
            inherited = list(previous.get("inheritedInputs") or [])
            if previous.get("inputs"):
                inherited.append(previous["inputs"])
            unverified = previous.get("unverified", "")
            if not previous or (previous.get("runId") != run[0]
                                and previous.get("sha256") != reads[str(path)]):
                unverified = "merged input has no matching producer receipt"
        unique = {json.dumps(row, sort_keys=True): row for row in inherited}
        rows[rel] = {
            "runId": run[0], "producer": run[1], "sha256": _digest(text),
            "inheritedInputs": list(unique.values()),
            "unverified": unverified,
            "inputs": {p: digest for p, digest in reads.items()
                       if p != str(path)},
        }
        atomic_write_text(manifest, json.dumps(rows, indent=2) + "\n")


def load_receipts(root: Path) -> dict:
    try:
        data = json.loads((root / MANIFEST).read_text())
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict):
        raise ValueError("provenance manifest must be an object")
    for rel, receipt in data.items():
        path = Path(rel)
        if path.is_absolute() or ".." in path.parts or not isinstance(receipt, dict):
            raise ValueError(f"invalid artifact receipt: {rel}")
        if not isinstance(receipt.get("sha256"), str) or not isinstance(receipt.get("inputs"), dict):
            raise ValueError(f"missing hashes in artifact receipt: {rel}")
        if not all(isinstance(p, str) and isinstance(h, str)
                   for p, h in receipt["inputs"].items()):
            raise ValueError(f"invalid input hashes in artifact receipt: {rel}")
        inherited = receipt.get("inheritedInputs", [])
        if not isinstance(inherited, list) or not all(
            isinstance(row, dict) and all(isinstance(p, str) and isinstance(h, str)
                                         for p, h in row.items())
            for row in inherited
        ):
            raise ValueError(f"invalid inherited input hashes: {rel}")
    return data


def dependency_graph() -> dict[str, set[str]]:
    """Artifact edges derived from the existing CLI/MCP input contracts."""
    from audit_core.phase_inputs import PHASE_INPUTS

    graph: dict[str, set[str]] = {}
    for spec in PHASE_INPUTS.values():
        output = f"{spec.output_phase}/{spec.output_file}"
        for art in spec.artifacts:
            source = f"{art.phase_dir}/{art.filename}"
            if source != output:
                graph.setdefault(source, set()).add(output)
    return graph


def invalidation_closure(seeds: list[str], graph: dict[str, set[str]]) -> set[str]:
    """Pure transitive closure, including seeds and tolerating merge cycles."""
    found = set(seeds)
    pending = list(seeds)
    while pending:
        for child in graph.get(pending.pop(), set()) - found:
            found.add(child)
            pending.append(child)
    return found


def stale_receipts(root: Path) -> dict[str, str]:
    """Find changed inputs/outputs and propagate staleness through receipts."""
    root = root.resolve()
    try:
        receipts = load_receipts(root)
    except (OSError, ValueError) as exc:
        return {MANIFEST: f"cannot verify artifact provenance: {exc}"}
    stale: dict[str, str] = {}
    graph = dependency_graph()
    cache: dict[str, str | None] = {}

    def digest(path: Path) -> str | None:
        key = str(path)
        if key not in cache:
            try:
                cache[key] = _digest(path.read_text())
            except (OSError, UnicodeError):
                cache[key] = None
        return cache[key]

    for rel, receipt in receipts.items():
        if not isinstance(receipt, dict):
            continue
        if digest(root / rel) != receipt.get("sha256"):
            stale[rel] = "output changed since its producer receipt"
        if receipt.get("unverified"):
            stale[rel] = str(receipt["unverified"])
        snapshots = [receipt.get("inputs") or {}, *receipt.get("inheritedInputs", [])]
        for raw, expected in (item for snapshot in snapshots for item in snapshot.items()):
            path = Path(raw)
            if digest(path) != expected:
                stale[rel] = f"input changed or disappeared: {path}"
            if path.is_relative_to(root):
                graph.setdefault(str(path.relative_to(root)), set()).add(rel)
    for rel in invalidation_closure(list(stale), graph):
        if (root / rel).exists():
            stale.setdefault(rel, "an upstream artifact is stale")
    return stale
