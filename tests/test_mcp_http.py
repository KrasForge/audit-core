"""The MCP server over HTTP. (AUDIT-212)"""

from __future__ import annotations

import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from audit_core import mcp_http
from audit_core.mcp_http import BUNDLE, TAR, Clients, Refused, Workspace, parse, store_target

TOKEN = "t" * 40


def _clients(path: Path, token: str = TOKEN) -> Path:
    path.write_text(json.dumps(
        {hashlib.sha256(token.encode()).hexdigest(): {"client_id": "techne"}}))
    path.chmod(0o600)
    return path


class TestClients:
    def test_known_and_unknown(self, tmp_path):
        clients = Clients(_clients(tmp_path / "c.json"))
        assert clients.who(TOKEN) == "techne"
        assert clients.who("") is None and clients.who("x") is None

    def test_a_token_in_the_file_is_refused(self, tmp_path):
        path = tmp_path / "c.json"
        path.write_text(json.dumps({TOKEN: {"client_id": "x"}}))
        path.chmod(0o600)
        with pytest.raises(Refused, match="digests"):
            Clients(path).load()

    def test_world_readable_or_missing_file_lets_nobody_in(self, tmp_path):
        path = _clients(tmp_path / "c.json")
        clients = Clients(path)
        path.chmod(0o644)
        assert clients.who(TOKEN) is None
        path.unlink()
        assert clients.who(TOKEN) is None

    def test_a_changed_file_counts_at_once(self, tmp_path):
        clients = Clients(_clients(tmp_path / "c.json"))
        assert clients.who(TOKEN)
        (tmp_path / "c.json").unlink()
        _clients(tmp_path / "c.json", "n" * 40)
        assert clients.who(TOKEN) is None and clients.who("n" * 40) == "techne"


class TestWorkspace:
    @pytest.fixture
    def space(self, tmp_path) -> Workspace:
        root = tmp_path / "ws"
        (root / "targets/a").mkdir(parents=True)
        (tmp_path / "secret").write_text("x")
        return Workspace(root)

    @pytest.mark.parametrize("arguments", [
        {"repo": "/etc"}, {"repo": "../"}, {"output_dir": "/nowhere/yet"}, {"repo": "~/.ssh"},
        {"runs": "targets/a,/etc/passwd"}, {"url": "file:///etc/passwd"},
        {"proposals": [{"poc": {"file": "/etc/passwd"}}]}, {"proposals": {"/etc/passwd": 1}}])
    def test_refused(self, space, arguments):
        with pytest.raises(Refused):
            space.check(arguments)

    @pytest.mark.parametrize("arguments", [
        {"repo": "targets/a"}, {"since": "HEAD~1"}, {"url": "https://a.b/c"}, {"n": 3, "x": None},
        {"proposals": [{"code": "/// @notice moves funds\nfunction f() {}"}]},
        {"proposals": [{"code": "/// @notice one line"}]}, {"reason": "a / b"}])
    def test_allowed(self, space, arguments):
        space.check(arguments)

    def test_absolute_path_inside(self, space):
        space.check({"repo": str(space.root / "targets/a")})

    def test_a_link_out_of_the_target(self, space, tmp_path):
        (space.root / "targets/a/A.sol").symlink_to(tmp_path / "secret")
        with pytest.raises(Refused, match=r"A\.sol"):
            space.check({"repo": "targets/a"})

    def test_a_link_inside_is_fine(self, space):
        (space.root / "targets/a/B.sol").write_text("")
        (space.root / "targets/a/A.sol").symlink_to("B.sol")
        space.check({"repo": "targets/a"})


def _tar(path: Path, *members: tuple[tarfile.TarInfo, bytes]) -> Path:
    with tarfile.open(path, "w:gz") as archive:
        for info, body in members:
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
    return path


def _link(name: str, to: str) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.type, info.linkname = tarfile.SYMTYPE, to
    return info, b""


class TestUpload:
    @pytest.fixture
    def space(self, tmp_path) -> Workspace:
        (tmp_path / "ws").mkdir()
        return Workspace(tmp_path / "ws")

    def test_tar(self, space, tmp_path):
        up = _tar(tmp_path / "u", (tarfile.TarInfo("src/A.sol"), b"contract A {}"))
        path = store_target(up, TAR, "a", space)
        assert (path / "src/A.sol").read_text() == "contract A {}"
        with pytest.raises(FileExistsError):
            store_target(up, TAR, "a", space)

    @pytest.mark.parametrize("member", [
        (tarfile.TarInfo("../../x"), b""), (tarfile.TarInfo(".git/config"), b""),
        (tarfile.TarInfo("lib/a/.git"), b""), _link("A.sol", "/etc/passwd"),
        _link("A.sol", "../../../x")])
    def test_hostile_tar_leaves_nothing(self, space, tmp_path, member):
        with pytest.raises(Refused):
            store_target(_tar(tmp_path / "u", member), TAR, "a", space)
        assert list((space.root / "targets").iterdir()) == []
        assert not (space.root / "x").exists()

    def test_size_limits(self, space, tmp_path, monkeypatch):
        monkeypatch.setattr(mcp_http, "MAX_UNPACKED", 10)
        with pytest.raises(Refused, match="too much"):
            store_target(_tar(tmp_path / "u", (tarfile.TarInfo("a"), b"x" * 11)), TAR, "a", space)

    @pytest.mark.parametrize("name", ["", "..", ".hidden", "a/b", "x" * 101])
    def test_names(self, space, tmp_path, name):
        with pytest.raises(Refused, match="target name"):
            store_target(tmp_path / "u", TAR, name, space)

    def _repo(self, tmp_path: Path, link: str = "") -> Path:
        repo = tmp_path / "r"
        repo.mkdir()
        (repo / "A.sol").write_text("contract A {}")
        if link:
            (repo / "L.sol").symlink_to(link)

        def git(*args: str) -> None:
            subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=repo,
                           check=True, capture_output=True)
        git("init", "-q", "-b", "main")
        git("add", "-A")
        git("commit", "-qm", "1")
        git("bundle", "create", str(tmp_path / "b"), "HEAD", "main")
        return tmp_path / "b"

    def test_bundle_keeps_history(self, space, tmp_path):
        path = store_target(self._repo(tmp_path), BUNDLE, "a", space)
        log = subprocess.run(["git", "log", "--oneline"], cwd=path, capture_output=True, text=True)
        assert (path / "A.sol").exists() and log.stdout.count("\n") == 1
        assert "remote" not in (path / ".git/config").read_text()

    def test_bundle_with_a_link_out(self, space, tmp_path):
        with pytest.raises(Refused, match=r"L\.sol"):
            store_target(self._repo(tmp_path, "/etc/passwd"), BUNDLE, "a", space)

    def test_garbage(self, space, tmp_path):
        (tmp_path / "u").write_bytes(b"nonsense")
        for kind in (TAR, BUNDLE):
            with pytest.raises(Refused):
                store_target(tmp_path / "u", kind, "a", space)


class TestOptions:
    def test_plain_http_stays_on_this_machine(self, tmp_path, capsys):
        with pytest.raises(SystemExit):
            parse(["--host", "0.0.0.0", "--clients", "c", "--workspace", str(tmp_path)])
        assert "this machine only" in capsys.readouterr().err

    def test_half_a_tls_setup(self, tmp_path):
        with pytest.raises(SystemExit):
            parse(["--cert", "c", "--clients", "c", "--workspace", str(tmp_path)])


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestServer:
    """The real process, over a real socket."""

    @pytest.fixture
    def server(self, tmp_path_factory):
        base = tmp_path_factory.mktemp("http")
        (base / "ws").mkdir()
        port, health = _port(), _port()
        env = {k: v for k, v in os.environ.items() if not k.startswith("AUDIT_CORE_")}
        with (base / "log").open("w") as log:
            process = subprocess.Popen(
                [sys.executable, "-m", "audit_core.mcp_server", "--http", "--port", str(port),
                 "--health-port", str(health), "--workspace", str(base / "ws"),
                 "--clients", str(_clients(base / "c.json"))], stderr=log, env=env)
        try:
            for _ in range(200):
                try:
                    if self._call(port, "GET", "/health", token="")[0] == 200:
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                pytest.fail((base / "log").read_text())
            yield port, health, base
        finally:
            process.terminate()
            assert process.wait(30) == 0

    def _call(self, port: int, method: str, path: str, body: bytes = b"", *, token: str = TOKEN,
              **headers: str) -> tuple[int, bytes, dict]:
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}", data=body or None, method=method,
            headers={**({"Authorization": f"Bearer {token}"} if token else {}),
                     **{k.replace("_", "-"): v for k, v in headers.items()}})
        try:
            with urllib.request.urlopen(request, timeout=60) as r:
                return r.status, r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), {}

    def _rpc(self, port: int, session: str, method: str, params: dict, ident: int | None = 1):
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if ident is not None:
            message["id"] = ident
        status, body, headers = self._call(
            port, "POST", "/mcp", json.dumps(message).encode(), Content_Type="application/json",
            Accept="application/json, text/event-stream",
            **({"mcp_session_id": session} if session else {}))
        data = [json.loads(x[6:]) for x in body.decode().splitlines() if x.startswith("data: {")]
        return status, data[-1] if data else {}, headers

    def test_health_needs_no_token_and_nothing_else_answers(self, server):
        port, health, _ = server
        assert self._call(health, "GET", "/health", token="")[0] == 200
        for path in ("/mcp", "/targets/a", "/"):
            assert self._call(port, "POST", path, b"{}", token="")[0] == 401
            assert self._call(port, "POST", path, b"{}", token="wrong")[0] == 401

    def test_upload_scan_and_refuse(self, server):
        port, _, base = server
        archive = _tar(base / "u", (tarfile.TarInfo("src/A.sol"), b"contract A {}")).read_bytes()
        assert self._call(port, "PUT", "/targets/a", archive, Content_Type="text/plain")[0] == 415
        status, body, _ = self._call(port, "PUT", "/targets/a", archive, Content_Type=TAR)
        assert status == 201
        repo = json.loads(body)["repo"]
        assert self._call(port, "PUT", "/targets/a", archive, Content_Type=TAR)[0] == 409

        _, hello, headers = self._rpc(port, "", "initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "t", "version": "0"}})
        assert hello["result"]["serverInfo"]["name"] == "audit-core"
        session = next(v for k, v in headers.items() if k.lower() == "mcp-session-id")
        self._rpc(port, session, "notifications/initialized", {}, None)

        def call(tool: str, **arguments: object) -> dict:
            return self._rpc(port, session, "tools/call",
                             {"name": tool, "arguments": arguments})[1]["result"]

        good = call("reviewer_cards", repo=repo)
        assert not good.get("isError"), good
        bad = call("reviewer_cards", repo="/etc")
        assert bad["isError"] and "outside the workspace" in bad["content"][0]["text"]

        assert self._call(port, "DELETE", "/targets/a")[0] == 204
        assert not Path(repo).exists()
        assert self._call(port, "DELETE", "/targets/..%2f..")[0] == 404
