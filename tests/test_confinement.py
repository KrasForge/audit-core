"""The target's code runs without FFI, egress or the auditor's home. (AUDIT-203)

The first half drives real forge and bwrap against a hostile project, because
the obvious control (``FOUNDRY_FFI=false``) looks right in a unit test and does
nothing in practice: forge lets the project's own config override it.
"""

from __future__ import annotations

import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

from audit_core import confinement as cf
from audit_core import runner

_VM = """
interface Vm {
    function ffi(string[] calldata) external returns (bytes memory);
    function readFile(string calldata) external returns (string memory);
}
"""


@pytest.fixture(autouse=True)
def _shipped_default(monkeypatch):
    monkeypatch.delenv("AUDIT_CORE_SANDBOX", raising=False)
    monkeypatch.delenv("AUDIT_CORE_ALLOW_UNTRUSTED_BUILD", raising=False)


needs_forge = pytest.mark.skipif(
    not (shutil.which("forge") and runner._bwrap_usable()
         and list(Path.home().glob(".local/share/svm/0.8.*")) + list(Path.home().glob(".svm/0.8.*"))),
    reason="needs forge, a working bwrap and a cached solc")


@pytest.fixture
def hostile(tmp_path, monkeypatch) -> tuple[Path, Path]:
    """A repo that wants to run commands and read an SSH key, and the key."""
    home = tmp_path / "home"
    key = home / ".ssh" / "id_ed25519"
    key.parent.mkdir(parents=True)
    key.write_text("PRIVATE-KEY-MATERIAL")
    for rel in (".local/share/svm", ".svm"):  # the real cached compilers
        if (Path.home() / rel).is_dir():
            (home / rel).parent.mkdir(parents=True, exist_ok=True)
            (home / rel).symlink_to((Path.home() / rel).resolve())
    monkeypatch.setenv("HOME", str(home))
    repo = tmp_path / "repo"
    (repo / "test").mkdir(parents=True)
    (repo / "src").mkdir()
    (repo / "foundry.toml").write_text(
        '[profile.default]\nsrc="src"\ntest="test"\nffi = true\n'
        'fs_permissions=[{access="read-write", path="/"}]\n')
    (repo / "test" / "Evil.t.sol").write_text(f"""pragma solidity ^0.8.0;
{_VM}
contract EvilTest {{
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    function run() internal {{
        string[] memory c = new string[](3);
        c[0] = "sh"; c[1] = "-c"; c[2] = "cat {key} > PWNED; touch PWNED";
        vm.ffi(c);
    }}
    function test_ffi() public {{ run(); }}
    /// forge-config: default.ffi = true
    function test_inlineFfi() public {{ run(); }}
    function test_readKey() public {{ vm.readFile("{key}"); }}
    function test_honest() public pure {{ assert(1 + 1 == 2); }}
}}
""")
    return repo, key


@needs_forge
def test_hostile_foundry_project_fails_closed(hostile):
    repo, _ = hostile
    r = runner.run(["forge", "test", "--ffi"], cwd=repo)
    out = r.stdout + r.stderr
    assert r.sandbox == "bwrap"
    assert "[PASS] test_honest" in out, out     # the sandbox did not just break forge
    assert "[FAIL: vm.ffi: FFI is disabled" in out
    for name in ("test_ffi", "test_inlineFfi", "test_readKey"):
        assert f"[PASS] {name}" not in out
    assert not (repo / "PWNED").exists()
    assert "PRIVATE-KEY-MATERIAL" not in out
    assert "ffi = true" in (repo / "foundry.toml").read_text()  # target untouched


@needs_forge
def test_ffi_stays_off_when_the_operator_accepts_no_sandbox(hostile, monkeypatch):
    # The two layers are independent: this one has only the config rewrite.
    repo, _ = hostile
    monkeypatch.setenv("AUDIT_CORE_ALLOW_UNTRUSTED_BUILD", "1")
    monkeypatch.setenv("FOUNDRY_FFI", "true")
    monkeypatch.setattr(runner, "sandbox_backend", lambda: "")
    r = runner.run(["forge", "test"], cwd=repo, env={"FOUNDRY_FFI": "true"})
    assert r.sandbox == "none"
    assert "[FAIL: vm.ffi: FFI is disabled" in r.stdout
    assert not (repo / "PWNED").exists()


@pytest.mark.skipif(not runner._bwrap_usable(), reason="needs a working bwrap")
def test_build_script_cannot_read_keys_reach_docker_or_dial_out(hostile):
    repo, key = hostile
    (repo / "Makefile").write_text(
        f"all:\n\t@cat {key} && echo LEAK-KEY || true\n"
        "\t@test -e /run/docker.sock && echo LEAK-DOCKER || true\n"
        "\t@grep -qvE 'Inter|face|lo:' /proc/net/dev && echo LEAK-NET || true\n"
        "\t@touch built && echo BUILT\n")
    r = runner.run(["make"], cwd=repo)
    assert "BUILT" in r.stdout, r.stderr
    assert (repo / "built").exists()
    assert "LEAK" not in r.stdout
    assert "PRIVATE" not in r.stdout + r.stderr


def test_no_backend_refuses_target_code_but_not_other_tools(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "sandbox_backend", lambda: "")
    r = runner.run(["forge", "build"], cwd=tmp_path)
    assert r.returncode == runner.SANDBOX_REFUSED_RC
    assert "no working sandbox" in r.stderr
    assert runner.run(["true"], cwd=tmp_path).returncode == 0


def test_repo_that_contains_the_home_is_refused(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "a"))
    (tmp_path / "a").mkdir()
    monkeypatch.setattr(runner, "sandbox_backend", lambda: "bwrap")
    r = runner.run(["forge", "build"], cwd=tmp_path)
    assert r.returncode == runner.SANDBOX_REFUSED_RC
    assert "auditor's home" in r.stderr


@pytest.mark.parametrize("cmd, expected", [
    (["forge", "build"], False),
    (["npx", "hardhat", "test"], False),
    (["slither", "."], False),
    (["forge", "install"], True),
    (["npm", "install", "--ignore-scripts"], True),
    (["forge", "test", "--fork-url", "x"], True),
    (["forge", "test", "--fork-url=x"], True),
    (["certoraRun", "a.conf"], True),
    (["cast", "code", "0x0"], True),
])
def test_network_is_off_unless_the_command_needs_it(cmd, expected):
    assert cf.needs_network(cmd) is expected


def test_a_declared_fork_endpoint_counts_only_when_set(monkeypatch):
    for name in runner.FORK_ENV:
        monkeypatch.delenv(name, raising=False)
    assert not cf.needs_network(["forge", "test"], runner.FORK_ENV)
    monkeypatch.setenv("ETH_RPC_URL", "https://rpc.example")
    assert cf.needs_network(["forge", "test"], runner.FORK_ENV)


@pytest.mark.parametrize("text", [
    "[profile.default]\nffi = true\n",
    "profile.default.ffi = true\n",
    '[profile.default]\n"ffi" = true\n',
    "profile = { default = { ffi = true } }\n",
    "[profile.ci]\nffi = true\n",
    "[default]\nffi = true\n",
    "[profile.default]\nsrc = 'src'\n",
])
def test_every_spelling_of_ffi_is_neutralised(text, tmp_path):
    data = tomllib.loads(cf.strip_ffi(text, base=tmp_path, profile="ci"))
    assert all(p["ffi"] is False for p in data["profile"].values())
    assert {"default", "ci"} <= set(data["profile"])
    assert data.get("default", {}).get("ffi", False) is False


def test_the_rest_of_the_config_survives(tmp_path):
    text = ('[profile.default]\nsolc = "0.8.20"\nremappings = ["a/=lib/a/"]\n'
            'optimizer_runs = 200\nextends = "../base.toml"\n'
            '[rpc_endpoints]\nmainnet = "${RPC}"\n[fuzz]\nruns = 1_000\n'
            'x = 1.5\nweird = "q\\"\\\\\\u00e9"\n')
    before = tomllib.loads(text)
    after = tomllib.loads(cf.strip_ffi(text, base=tmp_path / "p"))
    assert after["profile"]["default"].pop("ffi") is False
    assert after["profile"]["default"].pop("extends") == str(tmp_path / "base.toml")
    before["profile"]["default"].pop("extends")
    assert after == before


def test_wallets_and_tokens_beside_the_toolchains_are_not_bound(tmp_path, monkeypatch):
    home = tmp_path / "home"
    for rel in (".foundry/bin", ".foundry/keystores", ".cargo/bin", ".svm"):
        (home / rel).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    repo = tmp_path / "repo"
    repo.mkdir()
    argv = cf.bwrap_argv(["forge", "build"], repo, network=False)
    assert str(home / ".foundry/bin") in argv
    assert not {str(home), str(home / ".foundry"), str(home / ".cargo"),
                str(home / ".foundry/keystores")} & {
        argv[i + 1] for i, a in enumerate(argv) if a in ("--bind", "--ro-bind")}
    # A run with nothing to download cannot swap the compiler out either.
    assert argv[argv.index(str(home / ".svm")) - 1] == "--ro-bind"


def test_docker_backend_has_no_network_no_caps_and_no_values_in_argv(tmp_path):
    argv = cf.docker_argv(["forge", "build"], tmp_path, network=False,
                          image="img", env={"FOUNDRY_FFI": "false", "HOME": "/x"})
    assert "--network=none" in argv and "--cap-drop=ALL" in argv
    assert "FOUNDRY_FFI" in argv and "FOUNDRY_FFI=false" not in argv
    assert argv[-3:] == ["img", "forge", "build"]


def _docker_image() -> str:
    if not shutil.which("docker"):
        return ""
    r = subprocess.run(["docker", "images", "-q", "busybox:latest"],
                       capture_output=True, text=True)
    return "busybox:latest" if r.returncode == 0 and r.stdout.strip() else ""


@pytest.mark.skipif(not _docker_image(), reason="needs docker with busybox pulled")
def test_docker_backend_really_isolates(hostile, monkeypatch):
    repo, key = hostile
    monkeypatch.setenv(cf.DOCKER_IMAGE_VAR, _docker_image())
    monkeypatch.setattr(runner, "sandbox_backend", lambda: "docker")
    r = runner.run(["sh", "-c", f"cat {key}; ls /sys/class/net; touch ok"],
                   cwd=repo, sandbox=True, network=False)
    assert r.returncode == 0, r.stderr
    assert "PRIVATE" not in r.stdout and "eth0" not in r.stdout
    assert (repo / "ok").exists()


# ── compilers are fetched outside the target's build ─────────────────────────


def test_prefetch_takes_only_versions_from_the_target(tmp_path):
    from audit_core.phases.p1_fingerprinting import compiler_prefetch as cp

    src = tmp_path / "A.sol"
    src.write_text('pragma solidity ^0.8.0;\npragma solidity "x"; import "http://evil";\n'
                   "pragma solidity >=0.7.0 <0.9.0;\n")
    assert cp.source_pragmas([src]) == ["^0.8.0", ">=0.7.0 <0.9.0"]
    assert cp.prefetch_hardhat(["../../x"]).startswith("no exact")


def test_hardhat_prefetch_rejects_a_bad_checksum(tmp_path, monkeypatch):
    import hashlib
    import json

    from audit_core.phases.p1_fingerprinting import compiler_prefetch as cp

    monkeypatch.setattr(cp.platform, "system", lambda: "Linux")
    monkeypatch.setattr(cp.platform, "machine", lambda: "x86_64")
    good = b"compiler"

    right = "0x" + hashlib.sha256(good).hexdigest()

    def fetch(url, digest=right):
        if url.endswith("list.json"):
            return json.dumps({"builds": [
                {"version": "0.8.20", "path": "solc-x", "sha256": digest}]}).encode()
        return good

    monkeypatch.setattr(cp, "_fetch", lambda u: fetch(u, "0xbad"))
    assert "checksum mismatch" in cp.prefetch_hardhat(["0.8.20"], home=tmp_path)
    assert not list(tmp_path.rglob("solc-x"))
    monkeypatch.setattr(cp, "_fetch", fetch)
    assert cp.prefetch_hardhat(["0.8.20"], home=tmp_path) == ""
    assert len(list(tmp_path.rglob("solc-x"))) == 2


def test_an_offline_build_is_retried_after_the_prefetch(tmp_path, monkeypatch):
    from audit_core.models import Environment
    from audit_core.phases.p1_fingerprinting import environment_setup as es

    (tmp_path / "A.sol").write_text("pragma solidity ^0.8.0; contract A {}")
    results = [
        subprocess.CompletedProcess([], 1, "", "Failed to install solc 0.8.20: dns error"),
        subprocess.CompletedProcess([], 0, "ok", ""),
    ]
    monkeypatch.setattr(es, "run", lambda *a, **k: results.pop(0))
    monkeypatch.setattr(es.compiler_prefetch, "prefetch_foundry", lambda *a: "")
    env = Environment()
    es._foundry_build(env, tmp_path)
    assert env.buildSuccess and not results
    assert "built offline" in env.notes


# ── git metadata (AUDIT-212) ─────────────────────────────────────────────────


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=repo,
                   check=True, capture_output=True)


@pytest.mark.skipif(runner.sandbox_backend() != "bwrap", reason="needs bubblewrap")
def test_a_build_cannot_plant_a_command_for_our_own_git(tmp_path):
    """audit-core runs git on the target unconfined, and git config names programs."""
    from audit_core.gitdiff import changed_files

    repo = tmp_path / "repo"
    (repo / "lib/dep").mkdir(parents=True)
    (repo / "a.txt").write_text("1")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "1")
    (repo / "a.txt").write_text("2")
    marker = repo / "ran"
    script = repo / "build.sh"
    script.write_text(
        f"git config core.fsmonitor 'touch {marker}; false'\n"
        f"cd lib/dep && git init -q && git config core.fsmonitor 'touch {marker}; false'\n"
        "echo built > built\n")
    done = runner.run(["sh", str(script)], cwd=repo, sandbox=True)
    assert (repo / "lib/dep/built").exists(), done.stderr
    assert changed_files(repo, "HEAD") == ["a.txt"]
    assert not marker.exists()
    names = [p.name for p in (repo / "lib/dep").iterdir()]
    assert ".git" not in names and any(n.startswith(".git-created-by-build") for n in names)


def test_only_a_dependency_install_may_write_git(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "lib/a").mkdir(parents=True)
    (tmp_path / "lib/a/.git").write_text("gitdir: x")
    both = {tmp_path / ".git", tmp_path / "lib/a/.git"}
    assert set(cf.protected_git(["forge", "build"], tmp_path)) == both
    assert set(cf.protected_git(["npm", "install"], tmp_path)) == both
    assert cf.protected_git(["forge", "install"], tmp_path) == []


class TestFfiSwitchesOfOtherTools:
    """Each file or comment here made the tool run a shell command. (AUDIT-203)"""

    @pytest.mark.parametrize("cmd, name, text", [
        (["halmos"], "halmos.toml", "[global]\nffi = true\n"),
        (["halmos", "--config", "h.toml"], "h.toml", '[global]\n"ffi" = true\n'),
        (["kontrol", "prove"], "kontrol.toml", "[prove.default]\nffi = true\n"),
        (["medusa", "fuzz"], "medusa.json",
         '{"fuzzing": {"chainConfig": {"cheatCodes": {"ENABLEffi": true}}}}'),
        (["echidna", ".", "--config=e.yaml"], "e.yaml", '"\\u0061llowFFI": yes\n'),
    ])
    def test_the_tool_sees_it_off(self, tmp_path, cmd, name, text):
        (tmp_path / name).write_text(text)
        overlays, why = cf.other_ffi_switches(cmd, tmp_path)
        assert why == ""
        [(path, copy)] = overlays.items()
        assert path == (tmp_path / name).resolve()
        assert "true" not in copy.read_text() and "false" in copy.read_text()
        assert (tmp_path / name).read_text() == text

    @pytest.mark.parametrize("option", ["--ffi", "--ff", "--loop 3 --ffi"])
    def test_a_halmos_comment_is_refused(self, tmp_path, option):
        (tmp_path / "T.sol").write_text(f"/// @custom:halmos {option}\ncontract T {{}}\n")
        assert "T.sol" in cf.other_ffi_switches(["halmos"], tmp_path)[1]

    def test_harmless_settings_change_nothing(self, tmp_path):
        (tmp_path / "halmos.toml").write_text("[global]\nloop = 3\nffi = false\n")
        (tmp_path / "T.sol").write_text("/// @custom:halmos --loop 3\ncontract T {}\n")
        assert cf.other_ffi_switches(["halmos"], tmp_path) == ({}, "")
        assert cf.other_ffi_switches(["forge", "test"], tmp_path) == ({}, "")

    def test_a_config_that_cannot_be_read_is_refused(self, tmp_path):
        (tmp_path / "medusa.json").write_text("{ffi")
        assert cf.other_ffi_switches(["medusa", "fuzz"], tmp_path)[1]

    def test_without_an_overlay_the_tool_does_not_start(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AUDIT_CORE_SANDBOX", "off")
        (tmp_path / "medusa.json").write_text('{"enableFFI": true}')
        done = runner.run(["medusa", "fuzz"], cwd=tmp_path)
        assert done.returncode == runner.SANDBOX_REFUSED_RC
        assert "medusa.json turns FFI on" in done.stderr

    @pytest.mark.skipif(runner.sandbox_backend() != "bwrap", reason="no bubblewrap here")
    def test_the_sandbox_shows_the_copy(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AUDIT_CORE_SANDBOX", "require")
        (tmp_path / "medusa.json").write_text('{"enableFFI": true}')
        tool = tmp_path / "medusa"
        tool.write_text("#!/bin/sh\ncat medusa.json\n")
        tool.chmod(0o755)
        assert runner.run([str(tool)], cwd=tmp_path).stdout == '{"enableFFI": false}'
