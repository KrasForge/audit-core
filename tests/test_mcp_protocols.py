"""The shipped server, spoken to by the SDK's own client in both protocol eras.

The 2026-07-28 protocol has no sessions, and the SDK builds a new session object for
every request in either era. The phase a client selected has to outlive both.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
from contextlib import asynccontextmanager
from hashlib import sha256

import httpx2
import pytest
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

from audit_core import __version__, mcp_server
from audit_core.mcp_worker import ToolThread

ERAS = ("legacy", "2026-07-28")
#: In p5, so a client that selected p3 may not call it.
OTHER_PHASE = "metamorphic"


def _env() -> dict[str, str]:
    kept = {k: v for k, v in os.environ.items() if not k.startswith("AUDIT_CORE_")}
    return {**kept, "AUDIT_CORE_PHASE_GATE": "off"}


async def _text(client: Client, tool: str, **arguments) -> tuple[bool, str]:
    result = await client.call_tool(tool, arguments)
    return bool(result.is_error), result.content[0].text


@pytest.mark.parametrize("era", ERAS)
def test_over_stdio(era, tmp_path):
    async def main():
        server = StdioServerParameters(
            command=sys.executable, args=["-m", "audit_core.mcp_server"], env=_env(),
            cwd=str(tmp_path))
        async with Client(server, mode=era) as client:
            everything = len((await client.list_tools()).tools)
            assert everything == len(mcp_server._ALL_TOOLS)

            failed, text = await _text(client, "code_hygiene_scan", repo=str(tmp_path / "typo"))
            assert failed and "typo" in text, "the client must read why a call failed"

            assert (await _text(client, "set_phase", phase="p3"))[0] is False
            assert len((await client.list_tools(cache_mode="bypass")).tools) < everything
            failed, text = await _text(client, OTHER_PHASE, repo=str(tmp_path))
            assert failed and "gated out of the active phase" in text
            assert "['p3']" in text

    asyncio.run(asyncio.wait_for(main(), 60))


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def http_server(tmp_path):
    (tmp_path / "ws/targets/a").mkdir(parents=True)
    (tmp_path / "c.json").write_text(json.dumps(
        {sha256(t.encode()).hexdigest(): {"client_id": t[:3]} for t in ("one" * 20, "two" * 20)}))
    (tmp_path / "c.json").chmod(0o600)
    port, health = _port(), _port()
    with (tmp_path / "log").open("w") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "audit_core.mcp_server", "--http", "--port", str(port),
             "--health-port", str(health), "--workspace", str(tmp_path / "ws"),
             "--clients", str(tmp_path / "c.json")], stderr=log, env=_env())
    try:
        for _ in range(300):
            try:
                if httpx2.get(f"http://127.0.0.1:{health}/health").status_code == 200:
                    break
            except httpx2.TransportError:
                time.sleep(0.1)
        else:
            pytest.fail((tmp_path / "log").read_text())
        yield f"http://127.0.0.1:{port}/mcp", str(tmp_path / "ws/targets/a")
    finally:
        process.terminate()
        assert process.wait(30) == 0


@pytest.mark.parametrize("era", ERAS)
def test_over_http_each_client_keeps_its_own_phase(era, http_server):
    url, repo = http_server

    @asynccontextmanager
    async def connect(name: str):
        headers = {"Authorization": f"Bearer {name * 20}"}
        async with (httpx2.AsyncClient(headers=headers, timeout=60) as http,
                    Client(streamable_http_client(url, http_client=http), mode=era) as client):
            yield client

    async def main():
        async with connect("one") as one, connect("two") as two:
            assert (await _text(one, "set_phase", phase="p3"))[0] is False
            failed, text = await _text(one, OTHER_PHASE, repo=repo)
            assert failed and "gated out" in text
            failed, text = await _text(two, OTHER_PHASE, repo=repo)
            assert "gated out" not in text
            failed, text = await _text(two, "code_hygiene_scan", repo="/etc")
            assert failed and "outside the workspace" in text

    asyncio.run(asyncio.wait_for(main(), 100))


def test_the_server_says_its_version():
    async def main():
        async with Client(mcp_server.mcp, mode="legacy") as client:
            return client.server_info

    info = asyncio.run(main())
    assert (info.name, info.version) == ("audit-core", __version__)


def test_a_plain_function_tool_does_not_overlap_another():
    """The SDK runs one in a thread and awaits it, which frees the tool loop."""
    inside, most = 0, 0

    def body():
        nonlocal inside, most
        inside += 1
        most = max(most, inside)
        time.sleep(0.05)
        inside -= 1

    async def main(thread):
        await asyncio.gather(*(thread.run(lambda: asyncio.to_thread(body)) for _ in range(5)))

    thread = ToolThread()
    asyncio.run(main(thread))
    thread.close()
    assert most == 1


def test_closing_waits_for_a_plain_function_tool():
    started, written = threading.Event(), []

    def body():
        started.set()
        time.sleep(0.2)
        written.append("whole")

    thread = ToolThread()
    asyncio.run_coroutine_threadsafe(
        thread._alone(lambda: asyncio.to_thread(body)), thread._loop)
    assert started.wait(10)
    thread.close()
    assert written == ["whole"]
