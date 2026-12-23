"""One thread that runs the MCP tools, so that the server keeps answering.

A phase tool is ordinary blocking code, and some take half an hour. On the server's
event loop nothing else is served meanwhile: no ``set_phase``, no ``phase_status``,
no ping, and a client that hears nothing gives up on the server.

It is one thread with one event loop, and not a pool. Tools fold into shared files,
narrow ``os.environ`` around a build and keep per-call evidence, all on the assumption
that they run one at a time. Here they still do, and only what is not a tool overtakes
them. The loop alone does not ensure that: the SDK runs a tool that is a plain function
in yet another thread and awaits it, so one tool holds a lock until it is done.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Awaitable, Callable, Coroutine
from contextvars import ContextVar
from typing import Any, TypeVar

T = TypeVar("T")

#: The server's loop, for a tool that runs on the other one.
_SERVER_LOOP: ContextVar[asyncio.AbstractEventLoop | None] = ContextVar(
    "audit_core_server_loop", default=None)


class ToolThread:
    """Runs coroutines on an event loop in a thread of its own."""

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._one_tool = asyncio.Lock()
        self._thread = threading.Thread(target=self._loop.run_forever, name="tools", daemon=True)
        self._thread.start()

    async def run(self, call: Callable[[], Coroutine[Any, Any, T]]) -> T:
        """Await *call* from the server's loop. Cancelling this cancels it there.

        The context variables of the caller come along, so a tool still sees the
        request it belongs to.
        """
        token = _SERVER_LOOP.set(asyncio.get_running_loop())
        try:
            future = asyncio.run_coroutine_threadsafe(self._alone(call), self._loop)
        finally:
            _SERVER_LOOP.reset(token)
        return await asyncio.wrap_future(future)

    async def _alone(self, call: Callable[[], Coroutine[Any, Any, T]]) -> T:
        async with self._one_tool:
            return await call()

    async def _nothing(self) -> None:
        pass

    def close(self) -> None:
        """Stop after the tool that is running.

        Python cannot interrupt it, and leaving it behind would cut off whatever
        artifact it is writing.
        """
        asyncio.run_coroutine_threadsafe(self._alone(self._nothing), self._loop).result()
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()
        self._loop.close()


async def on_server_loop(call: Callable[[], Awaitable[T]]) -> T:
    """Await *call* where the client's connection lives, from either loop."""
    loop = _SERVER_LOOP.get()
    if loop is None or loop is asyncio.get_running_loop():
        return await call()

    async def there() -> T:
        return await call()

    return await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(there(), loop))
