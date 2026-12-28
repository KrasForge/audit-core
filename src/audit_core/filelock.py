"""Cross-process advisory locking for shared audit artefacts.

Every Phase-4 recorder (``add_finding``, ``add_suspicious_site``,
``promote_to_exploit_candidate``, ``add_untested_invariant``) and every
``*-apply`` proposal writer is a **read-modify-write** on a single JSON file:
load the artefact, append or overlay one record, write it back.  That is safe
for one writer and lossy for two.

Phase 4 dispatches its review lanes *in parallel* — nine lane specialists, each
granted exactly those recorder tools — so two lanes finishing near-simultaneously
both load N findings, each appends its own, and each writes N+1.  One finding is
gone, the file is still valid JSON, and nothing errors.  The loss is silent by
construction, which is why the Connext run worked around it by forbidding the
lanes to record at all and transcribing 17 findings by hand afterwards. (#3300)

:func:`artifact_lock` closes that window by serialising the whole read → modify →
write against a sibling lock file, so a concurrent append *waits* instead of
clobbering.  Atomic replacement (``os.replace``, already in ``_save`` /
:func:`~audit_core.artifact_io.atomic_write_text`) is a different guarantee — it
stops a *crash* from truncating the artefact — and does nothing about lost
updates on its own.

The lock is advisory and only binds writers that take it: it is correctness for
the pipeline's own recorders, not protection against an unrelated process
rewriting the file.

Locking is best-effort by design.  A filesystem with no working ``flock`` (some
network mounts) or a platform without ``fcntl``/``msvcrt`` degrades to *no*
serialisation rather than failing the record — a lost update is bad, refusing to
record the auditor's finding at all is worse.  :func:`lock_supported` reports
which of the two is in force so a caller (or a test) can tell them apart.

**``flock`` is a per-HOST kernel primitive.**  It serialises writers on one
machine and does nothing at all for writers in separate containers against a
network-backed volume, which is where distributed p4 fan-out would run.
:func:`lock_supported` cannot express that — it answers "is there a primitive?",
and a distributed caller that read ``True`` as "my writers are serialised" would
get silent lost updates in the exact phase that produces the findings.
:func:`store_locking` is the successor that can say so: it *probes* the store
(rather than the interpreter) and takes a ``writers`` scope, so asking about
cross-host writers gets an honest "this store cannot serialise writers" with the
reason, and the caller shards per writer instead of racing. (#3330)
"""

from __future__ import annotations

import contextlib
import os
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

try:  # POSIX
    import fcntl

    _HAVE_FCNTL = True
except ImportError:  # pragma: no cover - Windows
    _HAVE_FCNTL = False

try:  # Windows
    # `type: ignore` on the uses below, not here: on a POSIX checkout mypy
    # resolves `msvcrt` to a stub with no members, so every call site is an
    # attr-defined error even though the branch is unreachable there.
    import msvcrt

    _HAVE_MSVCRT = True
except ImportError:
    _HAVE_MSVCRT = False


def lock_supported() -> bool:
    """True when this interpreter has a locking primitive available at all.

    False means :func:`artifact_lock` is a no-op context manager and concurrent
    writers are *not* serialised — the honest answer, rather than a silent
    pretence that the critical section is protected.
    """
    return _HAVE_FCNTL or _HAVE_MSVCRT


#: Writer scopes :func:`store_locking` can be asked about.  ``"host"`` is "the
#: writers on this machine" (what ``flock`` covers); ``"any"`` is "every writer
#: that can reach this store", which includes other containers sharing the
#: volume and which no advisory file lock has ever covered.
SCOPE_HOST = "host"
SCOPE_ANY = "any"


@dataclass(frozen=True, slots=True)
class StoreLocking:
    """Whether a store can serialise the writers a caller cares about.

    ``serialises`` False is never a soft signal: it means a read-modify-write on
    this artefact **will** lose records under concurrency, so the caller must
    give each writer its own path and merge once, not retry or hope.
    """

    serialises: bool
    mechanism: str = "none"   # flock | msvcrt | none
    scope: str = SCOPE_HOST
    reason: str = ""          # why not, when `serialises` is False


def store_locking(
    path: str | Path, *, writers: str = SCOPE_HOST,
) -> StoreLocking:
    """Probe whether *path*'s store serialises *writers*.

    ``writers=SCOPE_ANY`` is answered without probing anything, because the
    answer cannot depend on the filesystem: ``flock``/``msvcrt`` bind to a
    kernel on one host, so writers in other containers are not serialised by
    them **even when the probe succeeds**.  A caller that fans out across
    containers gets a hard False with the reason, and shards.

    ``writers=SCOPE_HOST`` probes the actual store rather than the interpreter.
    :func:`lock_supported` answers "does Python have ``fcntl``?", which is true
    on every Linux box including the ones whose NFS mount silently refuses
    ``flock`` — so it could never see the case it was written to describe.  The
    probe takes a **non-blocking** exclusive lock: contention (``BlockingIOError``)
    counts as *success*, since another writer holding the lock is proof the
    mechanism works; any other ``OSError`` is the filesystem saying it cannot.
    """
    if writers == SCOPE_ANY:
        return StoreLocking(
            serialises=False,
            mechanism="flock" if _HAVE_FCNTL else ("msvcrt" if _HAVE_MSVCRT else "none"),
            scope=SCOPE_ANY,
            reason=(
                "advisory file locks bind to one kernel, so writers on other "
                "hosts or in other containers are not serialised by them at all. "
                "Give each writer its own path and merge once."
            ),
        )

    if not lock_supported():
        return StoreLocking(
            serialises=False, mechanism="none", scope=SCOPE_HOST,
            reason=("this interpreter has no fcntl/msvcrt locking primitive, so "
                    "artifact_lock is a no-op and concurrent writers are not "
                    "serialised"),
        )

    lock_file = lock_path_for(path)
    try:
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_file), os.O_RDWR | os.O_CREAT, 0o644)
    except OSError as exc:
        return StoreLocking(
            serialises=False, mechanism="none", scope=SCOPE_HOST,
            reason=f"cannot open the lock file {lock_file} ({exc})",
        )
    try:
        if _HAVE_FCNTL:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                # Someone else holds it right now. That is the mechanism
                # working, not failing — and BlockingIOError subclasses OSError,
                # so it has to be caught before the generic branch below.
                return StoreLocking(True, "flock", SCOPE_HOST)
            except OSError as exc:
                return StoreLocking(
                    serialises=False, mechanism="none", scope=SCOPE_HOST,
                    reason=(f"the filesystem holding {lock_file.parent} does not "
                            f"support flock ({exc})"),
                )
            fcntl.flock(fd, fcntl.LOCK_UN)
            return StoreLocking(True, "flock", SCOPE_HOST)
        try:  # pragma: no cover - Windows
            msvcrt.locking(  # type: ignore[attr-defined]
                fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
        except OSError as exc:  # pragma: no cover - Windows
            # msvcrt cannot distinguish contention from unsupported, so a busy
            # lock reads as unsupported here. Over-reporting "shard it" is the
            # safe direction: sharding is correct either way.
            return StoreLocking(
                serialises=False, mechanism="none", scope=SCOPE_HOST,
                reason=f"msvcrt could not lock {lock_file} ({exc})",
            )
        msvcrt.locking(  # type: ignore[attr-defined] # pragma: no cover - Windows
            fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
        return StoreLocking(True, "msvcrt", SCOPE_HOST)  # pragma: no cover
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def lock_path_for(path: str | Path) -> Path:
    """The sibling lock file guarding ``path``.

    A *separate* file, never the artefact itself: the writers replace the
    artefact with ``os.replace``, which swaps the inode out from under any lock
    held on it.  Locking a stable sidecar keeps the lock and the thing it guards
    from being the same object. The name is dot-prefixed so it does not look like
    an artefact to the render/validate passes that glob ``*.json``.
    """
    p = Path(path)
    return p.with_name(f".{p.name}.lock")


_held = threading.local()


def _held_paths() -> set[str]:
    paths: set[str] | None = getattr(_held, "paths", None)
    if paths is None:
        paths = set()
        _held.paths = paths
    return paths


@contextlib.contextmanager
def artifact_lock(path: str | Path, *, exclusive: bool = True) -> Iterator[bool]:
    """Serialise a read-modify-write of the artefact at ``path``.

    Yields ``True`` when the critical section is genuinely locked and ``False``
    when locking was unavailable and the body is running unprotected.  Callers
    generally ignore the value; tests and diagnostics use it to distinguish
    "serialised" from "degraded".

    **Re-entrant within a thread.**  ``flock`` binds to the open file
    *description*, so a second ``os.open`` of the same lock file from the same
    process is a different description and would block on a lock the process
    itself already holds — a self-deadlock.  That is not hypothetical here:
    ``apply_finding_proposals`` locks ``findings.json`` and calls the recorders,
    and any future recorder-calls-recorder edge would hit it.  A path already
    held by this thread is therefore a no-op re-entry rather than a second
    acquisition.

    The lock is released and the descriptor closed on the way out, including on
    an exception raised inside the body.
    """
    lock_file = lock_path_for(path)
    lock_file.parent.mkdir(parents=True, exist_ok=True)

    if not lock_supported():
        yield False
        return

    key = str(lock_file.resolve() if lock_file.exists() else lock_file.absolute())
    held = _held_paths()
    if key in held:
        yield True
        return

    # Acquisition is done *before* the try/yield, never inside it: an ``except
    # OSError`` wrapped around the ``yield`` would swallow an OSError raised by
    # the caller's body and then yield a second time, which turns any I/O error
    # in a recorder into ``RuntimeError: generator didn't stop after throw()``.
    fd = None
    locked = False
    try:
        # 0o644 so a lock taken by one uid is at least readable by another in a
        # shared checkout; the lock itself carries no data.
        fd = os.open(str(lock_file), os.O_RDWR | os.O_CREAT, 0o644)
    except OSError:
        # Could not even open the lock file (read-only dir, exhausted fds).
        fd = None
    if fd is not None:
        try:
            if _HAVE_FCNTL:
                fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            else:  # pragma: no cover - Windows
                msvcrt.locking(  # type: ignore[attr-defined]
                    fd, msvcrt.LK_LOCK, 1)  # type: ignore[attr-defined]
            locked = True
        except OSError:
            # No working flock on this filesystem (some NFS/CIFS mounts) — run
            # unprotected rather than refusing to record the finding.
            locked = False

    held.add(key)
    try:
        yield locked
    finally:
        held.discard(key)
        if fd is not None:
            try:
                if locked:
                    if _HAVE_FCNTL:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    else:  # pragma: no cover - Windows
                        msvcrt.locking(  # type: ignore[attr-defined]
                            fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass


#: The host-wide lock that keeps heavy solvers from running beside each other. Oikos
#: takes the same file with ``flock -w 600``.
HEAVY_LOCK_VAR = "OIKOS_HEAVY_FLOCK_PATH"
HEAVY_LOCK_WAIT = 600


@contextlib.contextmanager
def heavy_solver_lock(wait: float | None = None) -> Iterator[bool]:
    """Hold the host's heavy solver lock; yields ``False`` when it stayed busy.

    Without ``OIKOS_HEAVY_FLOCK_PATH``, and where the file cannot be opened, there is
    nobody to take turns with, and it yields ``True``.
    """
    path = os.environ.get(HEAVY_LOCK_VAR, "").strip()
    if not path or not _HAVE_FCNTL:
        yield True
        return
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o664)
    except OSError:
        yield True
        return
    deadline = time.monotonic() + (HEAVY_LOCK_WAIT if wait is None else wait)
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    yield False
                    return
                time.sleep(0.2)
        yield True
    finally:
        os.close(fd)  # releases it
