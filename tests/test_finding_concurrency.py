"""Concurrent-writer guarantees for the Phase-4 recorders. (#3300)

Phase 4 dispatches its review lanes in parallel and every lane holds
``add_finding`` / ``add_suspicious_site`` / ``promote_to_exploit_candidate`` /
``add_untested_invariant``. Each of those is a read-modify-write on one JSON
file, so without serialisation two lanes finishing together both read N records,
each append one, and each write N+1 — one finding gone, valid JSON, no error.

These tests use real OS *processes*, not threads: the failure mode is
cross-process (each MCP/CLI recorder call is its own process, and the
re-entrancy shortcut in ``artifact_lock`` would mask a thread-only test).
"""

from __future__ import annotations

import json
import multiprocessing as mp
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.filelock import artifact_lock, lock_path_for, lock_supported
from audit_core.phases.p4_manual_review.manual_findings import (
    add_finding,
    add_suspicious_site,
    add_untested_invariant,
)

_N_WRITERS = 12


def _write_finding(args: tuple[str, int]) -> None:
    out, i = args
    add_finding(
        Path(out),
        lane=f"lane-{i}",
        title=f"finding {i}",
        file=f"src/C{i}.sol",
        line=i + 1,
        description=f"lane {i} recorded this",
    )


def _write_site(args: tuple[str, int]) -> None:
    out, i = args
    add_suspicious_site(
        Path(out), file=f"src/C{i}.sol", function=f"f{i}", reason=f"reason {i}",
    )


def _write_invariant(args: tuple[str, int]) -> None:
    out, i = args
    add_untested_invariant(Path(out), description=f"inv {i}", category="accounting")


def _run_concurrently(fn, out: Path, n: int = _N_WRITERS) -> None:
    """Fan ``fn`` out over ``n`` real processes and wait for all of them."""
    ctx = mp.get_context("fork" if hasattr(os, "fork") else "spawn")
    with ctx.Pool(processes=n) as pool:
        pool.map(fn, [(str(out), i) for i in range(n)])


pytestmark = pytest.mark.skipif(
    not lock_supported(),
    reason="no file-locking primitive on this platform; recorders run unserialised",
)


def test_concurrent_add_finding_records_every_finding(tmp_path: Path) -> None:
    """N concurrent lanes must produce N findings — no lost updates."""
    _run_concurrently(_write_finding, tmp_path)

    data = json.loads((tmp_path / "findings.json").read_text())
    titles = {f["title"] for f in data["findings"]}
    assert len(data["findings"]) == _N_WRITERS
    assert titles == {f"finding {i}" for i in range(_N_WRITERS)}


def test_concurrent_add_finding_issues_unique_ids(tmp_path: Path) -> None:
    """Auto-generated ids must not collide under concurrency.

    Id allocation reads the ids currently present, so it is part of the same
    critical section as the append; two unserialised writers would both observe
    ``F-006`` as the maximum and both mint ``F-007``.
    """
    _run_concurrently(_write_finding, tmp_path)

    data = json.loads((tmp_path / "findings.json").read_text())
    ids = [f["id"] for f in data["findings"]]
    assert len(set(ids)) == len(ids) == _N_WRITERS
    assert data["nextFindingSeq"] == _N_WRITERS + 1


def test_concurrent_add_finding_is_repeatable(tmp_path: Path) -> None:
    """Repeat the fan-out a few times: a race that only sometimes loses a record
    is still a race, so a single green run proves nothing."""
    for round_no in range(3):
        out = tmp_path / f"round{round_no}"
        _run_concurrently(_write_finding, out)
        data = json.loads((out / "findings.json").read_text())
        assert len(data["findings"]) == _N_WRITERS, f"round {round_no}"


def test_concurrent_suspicious_sites_record_every_site(tmp_path: Path) -> None:
    _run_concurrently(_write_site, tmp_path)

    data = json.loads((tmp_path / "suspicious-sites.json").read_text())
    assert len(data["sites"]) == _N_WRITERS


def test_concurrent_untested_invariants_record_every_entry(tmp_path: Path) -> None:
    _run_concurrently(_write_invariant, tmp_path)

    data = json.loads((tmp_path / "untested-invariants.json").read_text())
    assert len(data["invariants"]) == _N_WRITERS
    ids = [i["id"] for i in data["invariants"]]
    assert len(set(ids)) == _N_WRITERS


def test_lock_file_is_a_sidecar_not_the_artifact(tmp_path: Path) -> None:
    """The lock must not be taken on the artifact itself: ``_save`` replaces it
    with ``os.replace``, which swaps the inode out from under any lock held on
    it. Locking a stable sidecar keeps the lock and the artifact distinct."""
    target = tmp_path / "findings.json"
    assert lock_path_for(target) != target
    assert lock_path_for(target).name.startswith(".")


def test_lock_is_reentrant_within_a_thread(tmp_path: Path) -> None:
    """``flock`` binds to the open file description, so re-locking the same path
    from the same process would self-deadlock. Re-entry is a no-op."""
    target = tmp_path / "findings.json"
    with artifact_lock(target) as outer:
        with artifact_lock(target) as inner:
            assert outer is True
            assert inner is True


def test_lock_body_exception_propagates(tmp_path: Path) -> None:
    """An error inside the critical section must surface, not be swallowed and
    re-yielded (which turns any recorder I/O error into a confusing
    ``generator didn't stop after throw()``)."""
    with pytest.raises(OSError, match="boom"):
        with artifact_lock(tmp_path / "findings.json"):
            raise OSError("boom")
