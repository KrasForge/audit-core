"""The server answers while a tool runs, and tools still run one at a time."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import time
from contextvars import ContextVar
from types import SimpleNamespace

import pytest

from audit_core import mcp_server, phase_closure
from audit_core.mcp_worker import ToolThread, on_server_loop

WAIT = 20


@pytest.fixture
def off_loop():
    with mcp_server._tools_off_loop():
        yield


def _fake_tool(monkeypatch, name, body):
    """Replace the registered tool *name* with *body*, which blocks as real ones do."""
    async def run(arguments, context=None, convert_result=False):
        return body()

    monkeypatch.setitem(mcp_server._ALL_TOOLS, name, SimpleNamespace(run=run))
    monkeypatch.setattr(mcp_server.mcp._tool_manager, "_tools", {
        k: v for k, v in mcp_server.mcp._tool_manager._tools.items() if k != name})


def _call(name, **arguments):
    return mcp_server.mcp._tool_manager.call_tool(name, arguments)


def test_status_is_answered_while_a_tool_runs(monkeypatch, tmp_path, off_loop):
    running, release = threading.Event(), threading.Event()

    def slow():
        running.set()
        assert release.wait(WAIT)
        return {"done": True}

    _fake_tool(monkeypatch, "scan_all", slow)

    async def main():
        tool = asyncio.create_task(_call("scan_all", repo=str(tmp_path)))
        while not running.is_set():
            await asyncio.sleep(0.01)
        groups = await asyncio.wait_for(_call("list_tool_groups"), WAIT)
        answered_first = not tool.done()
        release.set()
        return groups, answered_first, await tool

    groups, answered_first, result = asyncio.run(main())
    assert groups and answered_first and result == {"done": True}


def test_two_tools_never_overlap(monkeypatch, off_loop):
    inside: list[str] = []
    most = 0

    def body(name):
        def run():
            nonlocal most
            inside.append(name)
            most = max(most, len(inside))
            time.sleep(0.05)
            inside.remove(name)
            return {}
        return run

    for name in ("scan_all", "taint_scan"):
        _fake_tool(monkeypatch, name, body(name))

    async def main():
        await asyncio.gather(*(_call(n) for n in ("scan_all", "taint_scan") * 3))

    asyncio.run(main())
    assert most == 1


def test_everything_answered_at_once_is_a_tool():
    assert mcp_server._ANSWERED_AT_ONCE <= set(mcp_server._ALL_TOOLS)


def test_a_tool_reaches_the_client_on_the_servers_loop():
    seen = {}
    request = ContextVar("request")

    async def notify():
        seen["notified on"] = asyncio.get_running_loop()

    async def tool():
        seen["tool on"] = asyncio.get_running_loop()
        seen["request"] = request.get()
        await on_server_loop(notify)
        return 7

    async def main():
        request.set("r1")
        thread = ToolThread()
        try:
            assert await thread.run(tool) == 7
        finally:
            await asyncio.to_thread(thread.close)
        return asyncio.get_running_loop()

    server = asyncio.run(main())
    assert seen["notified on"] is server and seen["tool on"] is not server
    assert seen["request"] == "r1"


def test_an_error_and_a_cancellation_cross_the_threads():
    stopped = threading.Event()

    async def fails():
        raise ValueError("no such repo")

    async def waits():
        try:
            await asyncio.sleep(WAIT)
        finally:
            stopped.set()

    async def main():
        thread = ToolThread()
        with pytest.raises(ValueError, match="no such repo"):
            await thread.run(fails)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(thread.run(waits), 0.1)
        assert await asyncio.to_thread(stopped.wait, WAIT)
        await asyncio.to_thread(thread.close)

    asyncio.run(main())


def test_closing_waits_for_the_tool_that_writes():
    written = []

    async def tool():
        time.sleep(0.2)
        written.append("whole")

    async def main(thread):
        task = asyncio.create_task(thread.run(tool))
        await asyncio.sleep(0.05)
        task.cancel()

    thread = ToolThread()
    asyncio.run(main(thread))
    thread.close()
    assert written == ["whole"]


def test_a_second_tool_does_not_clear_the_evidence_of_the_first():
    async def tool(name, wait, reason):
        phase_closure.reset_decisions()
        phase_closure.note_artifact_decision(name, {"skippedReason": reason})
        await asyncio.sleep(wait)
        return phase_closure.undecided_reason()

    async def main():
        return await asyncio.gather(tool("a.json", 0.05, "no slither"), tool("b.json", 0, "no halmos"))

    assert asyncio.run(main()) == ["a.json: no slither", "b.json: no halmos"]


def test_the_shipped_server_starts_answers_and_stops(tmp_path):
    def message(i, method, params):
        return json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params})

    lines = [
        message(1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                  "clientInfo": {"name": "t", "version": "1"}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        message(2, "tools/call", {"name": "code_hygiene_scan",
                                  "arguments": {"repo": str(tmp_path)}}),
    ]
    env = {**os.environ, "AUDIT_CORE_PHASE_GATE": "off"}
    with subprocess.Popen([sys.executable, "-m", "audit_core.mcp_server"], text=True, cwd=tmp_path,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env,
                          stderr=subprocess.DEVNULL) as server:
        assert server.stdin and server.stdout
        server.stdin.write("\n".join(lines) + "\n")
        server.stdin.flush()
        answers = {}
        while 2 not in answers:
            line = server.stdout.readline()
            assert line, "the server stopped before it answered"
            answer = json.loads(line)
            if "id" in answer:
                answers[answer["id"]] = answer
        server.stdin.close()
        assert server.wait(60) == 0
    assert not answers[2]["result"].get("isError"), answers[2]
