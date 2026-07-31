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
"""

from __future__ import annotations

import contextlib
import os
import threading
from collections.abc import Iterator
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
