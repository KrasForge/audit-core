"""Tool calls that outlast the client's patience (BAS-FIX-02).

A client gives up on a call after a few minutes, and the analyzers can take longer. So
such a call answers within a budget: with its result, or with a ``job_id`` to ask
again with. The tool itself does not know. It runs to its end on the tool thread like
every other one, one at a time, and is recorded in the ledger when it is done and not
when the client was told to wait.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Callable, Coroutine
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

#: Seconds one call may take before it answers with a job. Below the 30 that some
#: transports allow.
DEFAULT_WAIT = 25
#: Finished jobs nobody asked about again are dropped after this many.
_KEPT = 16


@dataclass
class Job:
    # mutable builder: the tool thread counts the passes while the server reads them
    key: str
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    completed: int = 0
    total: int = 0
    started: float = field(default_factory=time.monotonic)
    task: asyncio.Task[Any] | None = None

    def progress(self, completed: int, total: int) -> None:
        self.completed, self.total = completed, total

    def status(self) -> dict[str, Any]:
        return {
            "job_id": self.id,
            "status": "running",
            "completed_shards": self.completed,
            "total_shards": self.total,
            "elapsed_seconds": round(time.monotonic() - self.started, 1),
            "next": "Call the tool again with this job_id.",
        }


_CURRENT: ContextVar[Job | None] = ContextVar("audit_core_job", default=None)


def report_progress(completed: int, total: int) -> None:
    """Called by a tool; reaches the job that it runs as, if any."""
    job = _CURRENT.get()
    if job is not None:
        job.progress(completed, total)


class Jobs:
    """The calls of one server that went on after their answer."""

    def __init__(self) -> None:
        self._jobs: dict[str, Job] = {}

    async def call(
        self, session: str, name: str, arguments: dict,
        run: Callable[[], Coroutine[Any, Any, Any]],
    ) -> Any | Job:
        """The result of *run*, or the :class:`Job` it became.

        The same call again while its job runs joins that job: a client that lost
        the answer repeats the call, and must not start the analyzers twice.
        """
        given = {k: v for k, v in arguments.items() if k not in ("job_id", "wait_seconds")}
        key = json.dumps([session, name, given], sort_keys=True, default=str)
        wanted = arguments.get("job_id")
        job = self._jobs.get(str(wanted)) if wanted else next(
            (j for j in self._jobs.values()
             if j.key == key and j.task is not None and not j.task.done()), None)
        if job is not None and wanted and json.loads(job.key)[:2] != [session, name]:
            job = None
        if job is None:
            if wanted:
                raise ValueError(
                    f"no job {wanted}. The server restarted, or its result was already "
                    f"given. Call {name} without job_id")
            job = Job(key)
            token = _CURRENT.set(job)
            try:
                job.task = asyncio.create_task(run())
            finally:
                _CURRENT.reset(token)
            self._jobs[job.id] = job
        assert job.task is not None
        wait = arguments.get("wait_seconds")
        await asyncio.wait({job.task}, timeout=DEFAULT_WAIT if wait is None else max(0, wait))
        if not job.task.done():
            return job
        self._jobs.pop(job.id, None)
        self._forget()
        return job.task.result()

    def _forget(self) -> None:
        done = [j for j in self._jobs.values() if j.task is not None and j.task.done()]
        for job in done[:-_KEPT]:
            del self._jobs[job.id]
