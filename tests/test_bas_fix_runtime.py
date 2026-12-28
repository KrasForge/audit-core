"""Solver wiring and long analyzer runs (BAS-FIX-01, BAS-FIX-02)."""

from __future__ import annotations

import asyncio
import fcntl
import http.server
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from audit_core import filelock, logos_client, mcp_server, phase_closure, tools_report
from audit_core.facts.app_extractor import extract_app_facts
from audit_core.logic import souffle_aot
from audit_core.mcp_jobs import report_progress
from audit_core.phases.p3_automated_triage import standard_static_analyzers as ssa
from audit_core.substrates.p3_detectors import run_taint_scan

# ── LOGOS_ENDPOINT ──────────────────────────────────────────────────────────


def _receipt(document: dict) -> dict:
    body = {"contract": logos_client.RECEIPT, "status": "VERIFIED_BOUNDED",
            "subject": {"digest": logos_client._digest({"content": document, "files": {}})},
            "result": {"cut": ["b"]}}
    return {**body, "receipt_id": logos_client._digest(body)}


@pytest.fixture
def service(monkeypatch):
    """A Logos service. ``state`` switches parts of it off."""
    state = {"mcp": True, "spill": False, "health": 200}
    kept: dict[str, str] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def _send(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._send(state["health"] if self.path == "/health" else 404, {"status": "ok"})

        def do_POST(self):
            call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if not state["mcp"] or self.headers["Authorization"] != "Bearer secret":
                return self._send(401, {})
            if call["method"] == "tools/list":
                names = [n for n, _ in logos_client._REMOTE.values()]
                return self._send(200, {"result": {"tools": [{"name": n} for n in names]}})
            given = call["params"]["arguments"]
            if call["params"]["name"] == "read_result":
                text, start = kept[given["digest"]], given["offset"]
                end = start + 100
                found = {"text": text[start:end], "next": end if end < len(text) else None}
            else:
                found = _receipt(given["problem"])
                if state["spill"]:
                    kept["sha256:x"] = json.dumps(found)
                    found = {"spilled": "sha256:x", "next": "read_result gives the rest"}
            self._send(200, {"result": {"content": [{"type": "text", "text": json.dumps(found)}]}})

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv(logos_client.ENDPOINT_VAR, f"http://127.0.0.1:{server.server_port}/")
    monkeypatch.setenv(logos_client.TOKEN_VAR, "secret")
    monkeypatch.setattr(logos_client, "command", lambda: "")
    yield state
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("spill", [False, True])
def test_the_service_answers_without_a_command(service, spill):
    service["spill"] = spill
    assert logos_client.available()
    assert logos_client.solve_opt({"paths": [["a", "b"]]}) == {"cut": ["b"]}


def test_a_health_check_is_not_a_solver(service):
    # Netcup's :8300 is a stub that serves /health and nothing else.
    service["mcp"] = False
    found = logos_client.endpoint()
    assert (found.healthy, found.solves) == (True, False)
    assert not logos_client.available()
    with pytest.raises(logos_client.LogosUnavailable, match="cannot solve"):
        logos_client.solve_opt({"paths": []})


def test_a_service_without_its_solvers_does_not_count(service):
    service["health"] = 503
    assert not logos_client.endpoint().healthy


def test_strict_toolchain_names_what_is_missing(service, monkeypatch):
    monkeypatch.delenv(tools_report.STRICT_VAR, raising=False)
    monkeypatch.setattr(souffle_aot, "souffle_binary", lambda: "/x/souffle")
    tools_report.require_strict_toolchain(True)
    service["mcp"] = False
    monkeypatch.setattr(souffle_aot, "souffle_binary", lambda: "")
    tools_report.require_strict_toolchain(False)
    monkeypatch.setenv(tools_report.STRICT_VAR, "1")
    with pytest.raises(tools_report.ToolchainGap, match="souffle.*logos"):
        tools_report.require_strict_toolchain(False)


def test_strict_toolchain_does_not_trust_a_command_that_crashes(tmp_path, monkeypatch):
    broken = tmp_path / "logos"
    broken.write_text("#!/bin/sh\necho 'ImportError: McpError' >&2; exit 1\n")
    broken.chmod(0o755)
    monkeypatch.delenv(logos_client.ENDPOINT_VAR, raising=False)
    monkeypatch.setattr(logos_client, "command", lambda: str(broken))
    monkeypatch.setattr(souffle_aot, "souffle_binary", lambda: "/x/souffle")
    assert logos_client.available()
    [gap] = tools_report.strict_toolchain_gaps()
    assert "ImportError: McpError" in gap


def test_the_report_separates_health_from_solving(service):
    service["mcp"] = False
    report = tools_report.report_dict([])
    assert report["logos"]["endpoint_healthy"] and not report["logos"]["endpoint_solves"]
    assert report["datalog_engine"] in ("souffle_aot", "souffle", "python")


# ── native Datalog ──────────────────────────────────────────────────────────


def test_only_underived_relations_are_read_from_files():
    program = '.decl a(x: symbol)\n.decl b(x: symbol)\n.decl c(x: symbol)\nc("k").\n' \
              "b(X) :- a(X), !c(X).\n.output b\n"
    assert souffle_aot.inputs(program) == ["a"]
    assert souffle_aot.executable_program(program).endswith(".input a\n")


def _native(tmp_path, monkeypatch, rows: str) -> None:
    """A stand-in binary that prints *rows* whatever it is given."""
    monkeypatch.setenv(souffle_aot.CACHE_VAR, str(tmp_path / "cache"))
    (tmp_path / "cache").mkdir()
    for name, program in souffle_aot.core_programs().items():
        path = souffle_aot._binary_path(name, program, tmp_path / "cache")
        path.write_text(f"#!/bin/sh\nprintf '{rows}' > \"$4/taint_violation.csv\"\n")
        path.chmod(0o755)


def _bundle(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("@app.get('/')\ndef f(x):\n    eval(x)\n")
    return extract_app_facts(repo)


def test_a_disagreement_between_the_engines_is_reported(tmp_path, monkeypatch):
    _native(tmp_path, monkeypatch, "")
    assert souffle_aot.engine() == "souffle_aot"
    found = run_taint_scan(_bundle(tmp_path))
    assert found["findingsCount"] == 1
    assert found["enginesAgree"] is False
    assert len(found["engineDisagreement"]["onlyPython"]) == 1


def test_without_a_binary_python_decides_alone(tmp_path, monkeypatch):
    monkeypatch.delenv(souffle_aot.CACHE_VAR, raising=False)
    found = run_taint_scan(_bundle(tmp_path))
    assert (found["datalogEngine"], found["findingsCount"]) == ("python", 1)


def test_real_souffle_compiles_the_programs_and_agrees(tmp_path, monkeypatch):
    if not souffle_aot.souffle_binary():
        pytest.skip("no souffle")
    monkeypatch.setenv(souffle_aot.CACHE_VAR, str(tmp_path / "cache"))
    problems = souffle_aot.precompile()
    if any(problems.values()):
        pytest.skip(f"souffle cannot compile here: {problems}")
    found = run_taint_scan(_bundle(tmp_path))
    assert (found["datalogEngine"], found["enginesAgree"]) == ("souffle_aot", True)


# ── analyzers ───────────────────────────────────────────────────────────────


def test_one_raising_plugin_costs_one_more_run_and_not_one_per_detector(tmp_path, monkeypatch):
    names = tuple(f"pess-d{i}" for i in range(30)) + ("pess-nft-approve-warning",)
    calls: list[str] = []

    def slither(cmd, repo, **_):
        asked = cmd[cmd.index("--detect") + 1]
        calls.append(asked)
        if "pess-nft-approve-warning" in asked:
            return subprocess.CompletedProcess(cmd, 1, "", (
                'File "x/slitherin/detectors/nft_approve_warning.py", line 35\nTypeError')), ""
        return subprocess.CompletedProcess(cmd, 0, "", ""), ""

    monkeypatch.setattr(ssa, "_slitherin_available", lambda: True)
    monkeypatch.setattr(ssa, "slitherin_detectors", lambda: names)
    monkeypatch.setattr(ssa, "run_slither_json", slither)
    row = ssa.run_slitherin(tmp_path, [])
    assert len(calls) == 2
    assert calls[1].count(",") == 29
    assert "1 of 31" in row.coverageLimitation
    assert "pess-nft-approve-warning" in row.coverageLimitation


def test_a_busy_solver_lock_is_a_skip_and_not_a_clean_run(tmp_path, monkeypatch):
    lock = tmp_path / "heavy.flock"
    monkeypatch.setenv(filelock.HEAVY_LOCK_VAR, str(lock))
    monkeypatch.setattr(filelock, "HEAVY_LOCK_WAIT", 0)
    ran = []
    fd = os.open(lock, os.O_RDWR | os.O_CREAT)
    fcntl.flock(fd, fcntl.LOCK_EX)
    row = ssa._exclusive("slither", [], ran.append, 1)
    assert (row.status, ran) == ("skipped", [])
    assert "UNKNOWN, not clean" in row.error
    os.close(fd)
    ssa._exclusive("slither", [], ran.append, 1)
    assert ran == [1]


# ── job_id ──────────────────────────────────────────────────────────────────

NAME = "standard_static_analyzers"


@pytest.fixture
def slow(monkeypatch):
    """The analyzers, held until ``release`` is set."""
    state = SimpleNamespace(release=threading.Event(), started=0)

    async def run(arguments, context=None, convert_result=False):
        state.started += 1
        report_progress(3, 13)
        assert state.release.wait(20)
        return {"runs": []}

    tool = mcp_server._ALL_TOOLS[NAME]
    monkeypatch.setitem(mcp_server._ALL_TOOLS, NAME,
                        SimpleNamespace(run=run, fn_metadata=tool.fn_metadata))
    monkeypatch.setattr(mcp_server.mcp._tool_manager, "_tools", {
        k: v for k, v in mcp_server.mcp._tool_manager._tools.items() if k != NAME})
    with mcp_server._tools_off_loop():
        yield state
        state.release.set()


def _call(**arguments):
    return mcp_server.mcp._tool_manager.call_tool(NAME, arguments)


def test_a_long_run_answers_with_a_job_and_then_with_its_result(slow, monkeypatch, tmp_path):
    recorded = []
    monkeypatch.setattr(phase_closure, "record_run", lambda _o, key, **_: recorded.append(key))

    async def main():
        asked = {"repo": str(tmp_path), "output_dir": str(tmp_path / "out")}
        begun = time.monotonic()
        first = await _call(**asked, wait_seconds=1)
        assert time.monotonic() - begun < 5
        assert (first["status"], first["completed_shards"], first["total_shards"]) == (
            "running", 3, 13)
        assert recorded == [], "the ledger closed a tool that was still running"
        # The client lost the answer and simply calls again.
        again = await _call(**asked, wait_seconds=0)
        assert again["job_id"] == first["job_id"]
        slow.release.set()
        assert await _call(**asked, job_id=first["job_id"]) == {"runs": []}
        assert (slow.started, recorded) == (1, [NAME])
        with pytest.raises(Exception, match="no job"):
            await _call(**asked, job_id=first["job_id"])

    asyncio.run(main())


def test_a_run_within_the_budget_is_just_its_result(slow, tmp_path):
    slow.release.set()
    assert asyncio.run(_call(repo=str(tmp_path))) == {"runs": []}


def test_a_failing_job_reports_its_error(slow, monkeypatch, tmp_path):
    async def broken(arguments, context=None, convert_result=False):
        assert slow.release.wait(20)
        raise RuntimeError("no such repo")

    monkeypatch.setattr(mcp_server._ALL_TOOLS[NAME], "run", broken)

    async def main():
        job = await _call(repo=str(tmp_path), wait_seconds=0)
        slow.release.set()
        with pytest.raises(RuntimeError, match="no such repo"):
            await _call(repo=str(tmp_path), job_id=job["job_id"])

    asyncio.run(main())


def test_progress_counts_one_pass_per_analyzer(tmp_path: Path, monkeypatch):
    (tmp_path / "A.sol").write_text("contract A {}\n")
    monkeypatch.setattr(ssa, "which", lambda t: t if t in ("aderyn", "solhint") else None)
    for name in ("run_aderyn", "run_solhint"):
        monkeypatch.setattr(ssa, name, lambda *_a, **_k: ssa.StaticAnalysisRun(tool="x"))
    seen: list[tuple[int, int]] = []
    ssa.run_standard_static_analyzers(
        tmp_path, {}, {}, {}, {}, progress=lambda *p: seen.append(p))
    assert seen == [(1, 2), (2, 2)]


@pytest.mark.parametrize("first", [
    "audit_core.facts", "audit_core.agent_tools", "audit_core.substrates", "audit_core.cli"])
def test_the_rtl_modules_import_in_any_order(first):
    # Most CLI commands stopped with an ImportError, depending on what came first.
    done = subprocess.run([sys.executable, "-c", f"import {first}"],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_the_rtl_adapter_reads_what_the_extractor_reads():
    from audit_core.facts.hw_rtl_extractor import RTL_EXTENSIONS
    from audit_core.substrates.hw_rtl import HwRtlAdapter

    assert HwRtlAdapter.extensions == RTL_EXTENSIONS
