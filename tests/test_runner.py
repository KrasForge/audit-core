"""Tests for the shared subprocess runner (#1060)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import audit_core
from audit_core import confinement, runner
from audit_core.runner import (
    ENV_INHERIT_VAR,
    ENV_PASSTHROUGH_VAR,
    MEM_LIMIT_VAR,
    SANDBOX_REFUSED_RC,
    SANDBOX_VAR,
    SKIP_TOOLS_REASON,
    _drop_force_framework,
    _group_timeout_binary,
    _is_stale_cache_failure,
    build_info_is_instrumented,
    child_env,
    invalidate_build_info,
    result_skip_reason,
    run,
    run_slither_json,
    save_raw,
    slither_compile_flags,
    tool_envelope,
    tool_skip_reason,
    which,
)

#: Before the suite's fixture replaces it.
REAL_SCOPE_PROBE = runner._memory_scope_usable


@pytest.fixture(autouse=True)
def _reset_timeout_probe():
    # The process-group `timeout` probe is cached for the process; a test that
    # patches subprocess.run would otherwise poison it for every later test.
    _group_timeout_binary.cache_clear()
    yield
    _group_timeout_binary.cache_clear()


def test_nonzero_exit_does_not_raise(tmp_path: Path):
    result = run(["false"], cwd=tmp_path)
    assert result.returncode != 0


def test_timeout_returns_124_not_raises(tmp_path: Path):
    # #1060: a hanging tool must degrade gracefully — run() catches
    # TimeoutExpired and returns a non-zero CompletedProcess instead of raising.
    def _raise(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["forge", "coverage"], timeout=5,
                                        output="partial", stderr="")

    with patch("audit_core.runner.subprocess.run", side_effect=_raise):
        result = run(["forge", "coverage"], cwd=tmp_path, timeout=5)

    assert isinstance(result, subprocess.CompletedProcess)
    assert result.returncode == 124
    assert result.stdout == "partial"
    assert "timed out" in result.stderr


def test_timeout_handles_bytes_and_none_output(tmp_path: Path):
    def _raise(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["x"], timeout=1, output=b"bytes",
                                        stderr=None)

    with patch("audit_core.runner.subprocess.run", side_effect=_raise):
        result = run(["x"], cwd=tmp_path, timeout=1)

    assert result.returncode == 124
    assert result.stdout == "bytes"
    assert "timed out" in result.stderr


def test_missing_binary_returns_127_not_raises(tmp_path: Path):
    # #1060: a binary that is not on PATH (or a stale/incorrect `which` guard)
    # must degrade like a timeout — run() catches FileNotFoundError and returns
    # a return-code-127 CompletedProcess instead of aborting the phase.
    result = run(["definitely-not-a-real-binary-xyz", "--version"], cwd=tmp_path)
    assert isinstance(result, subprocess.CompletedProcess)
    assert result.returncode == 127
    assert result.stdout == ""
    assert "could not be executed" in result.stderr


def test_oserror_returns_127(tmp_path: Path):
    # A non-executable file (PermissionError is an OSError) degrades the same way.
    def _raise(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    with patch("audit_core.runner.subprocess.run", side_effect=_raise):
        result = run(["tool"], cwd=tmp_path)

    assert result.returncode == 127
    assert "could not be executed" in result.stderr


# ── which() PATH lookup (#1672) ──────────────────────────────────────────────

def test_which_finds_present_binary():
    # #1672: which() must use the stdlib (shutil.which) rather than shelling out
    # to an external `which` binary, which is absent on minimal containers.
    name = shutil.which("sh") or shutil.which("ls")
    assert name is not None, "expected a common binary (sh/ls) on PATH"
    # Pass the bare name; which() resolves it via PATH.
    assert which(Path(name).name) is True


def test_which_missing_binary_is_false():
    assert which("definitely-not-a-real-binary-xyz123") is False


# ── shared tool-skip envelope (#1655) ────────────────────────────────────────

def test_tool_skip_reason_skip_tools_wins():
    assert tool_skip_reason("slither", skip_tools=True) == SKIP_TOOLS_REASON


def test_tool_skip_reason_missing_binary():
    with patch("audit_core.runner.which", return_value=False):
        assert tool_skip_reason("slither") == "slither not found on PATH"


def test_tool_skip_reason_missing_binary_with_hint():
    with patch("audit_core.runner.which", return_value=False):
        assert tool_skip_reason("tact", install_hint="npm i -g @tact-lang/compiler") == (
            "tact not found on PATH (npm i -g @tact-lang/compiler)"
        )


def test_tool_skip_reason_available_is_empty():
    with patch("audit_core.runner.which", return_value=True):
        assert tool_skip_reason("slither") == ""


def test_tool_envelope_available_should_run():
    with patch("audit_core.runner.which", return_value=True):
        env, should_run = tool_envelope("slither", "slither")
    assert should_run is True
    assert env == {"tool": "slither", "ran": False, "ok": False, "skippedReason": ""}


def test_tool_envelope_missing_does_not_run():
    with patch("audit_core.runner.which", return_value=False):
        env, should_run = tool_envelope("slither", "slither")
    assert should_run is False
    assert env["skippedReason"] == "slither not found on PATH"


def test_tool_envelope_skip_tools_does_not_run():
    env, should_run = tool_envelope("slither", "slither", skip_tools=True)
    assert should_run is False
    assert env["skippedReason"] == SKIP_TOOLS_REASON


# ── child environment built by allowlist, not inheritance (#2878) ────────────

def test_secret_env_is_withheld_from_a_tool_that_did_not_declare_it(
    tmp_path: Path, monkeypatch
):
    # #2878: run() handed every external tool the whole parent environment, so
    # the target's own build code (foundry `ffi = true`, an npm postinstall, a
    # build.rs) could read the auditor's Etherscan key and GitHub token out of
    # os.environ — the framework redacted secrets on the way out to a report
    # while handing them to ~40 binaries running over attacker-supplied source.
    monkeypatch.setenv("ETHERSCAN_API_KEY", "sentinel-etherscan")
    monkeypatch.setenv("GITHUB_TOKEN", "sentinel-github")
    monkeypatch.setenv("FORK_RPC_URL", "https://rpc.example/sentinel-rpc")
    result = run(
        ["sh", "-c", 'echo "$ETHERSCAN_API_KEY|$GITHUB_TOKEN|$FORK_RPC_URL"'],
        cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert "sentinel" not in result.stdout


def test_build_essentials_still_reach_the_child(tmp_path: Path):
    # The allowlist must not break the tools: PATH/HOME and the toolchain cache
    # locations a build genuinely needs are still passed. (#2878)
    result = run(["sh", "-c", 'echo "$PATH"'], cwd=tmp_path)
    assert result.returncode == 0
    assert result.stdout.strip()


def test_declared_credential_reaches_the_tool_that_asked_for_it(
    tmp_path: Path, monkeypatch
):
    # A tool declares the credential it needs the same way it declares its
    # binary; nothing else sees it. (#2878)
    monkeypatch.setenv("CERTORAKEY", "sentinel-certora")
    result = run(
        ["sh", "-c", 'echo "$CERTORAKEY"'], cwd=tmp_path,
        env_passthrough=("CERTORAKEY",),
    )
    assert "sentinel-certora" in result.stdout


def test_operator_passthrough_var_widens_the_allowlist(monkeypatch):
    # Escape hatch for a tool whose requirement is not declared yet. (#2878)
    monkeypatch.setenv("FORK_RPC_URL", "https://rpc.example/KEY")
    monkeypatch.setenv(ENV_PASSTHROUGH_VAR, "FORK_RPC_URL, UNSET_VAR")
    assert child_env()["FORK_RPC_URL"] == "https://rpc.example/KEY"


def test_env_inherit_var_restores_full_inheritance(monkeypatch):
    monkeypatch.setenv("ETHERSCAN_API_KEY", "sentinel-etherscan")
    monkeypatch.setenv(ENV_INHERIT_VAR, "1")
    assert child_env()["ETHERSCAN_API_KEY"] == "sentinel-etherscan"


def test_explicit_env_still_wins_over_the_allowlist(monkeypatch):
    monkeypatch.setenv("ETHERSCAN_API_KEY", "sentinel-etherscan")
    built = child_env({"FOUNDRY_FFI": "false"})
    assert built["FOUNDRY_FFI"] == "false"
    assert "ETHERSCAN_API_KEY" not in built


# ── the kill boundary is the process group (#2884) ───────────────────────────

def test_timeout_kills_the_whole_process_group(tmp_path: Path):
    # #2884: subprocess.run(timeout=) signals only the direct child, so a
    # timed-out forge/echidna/medusa run reported a clean rc=124 while its
    # grandchildren (fuzz workers, an anvil holding port 8545) kept running into
    # the next phase — where the failure surfaces far from its cause.
    if not _group_timeout_binary():
        pytest.skip("no process-group `timeout` binary on PATH")
    marker = tmp_path / "grandchild.log"
    script = (
        f"( while true; do echo tick >> {marker}; sleep 0.1; done ) &\n"
        "sleep 30\n"
    )
    result = run(["sh", "-c", script], cwd=tmp_path, timeout=1)
    assert result.returncode == 124
    time.sleep(0.5)
    settled = marker.stat().st_size
    time.sleep(0.7)
    assert marker.stat().st_size == settled, "grandchild survived the timeout"
    assert "timed out" in result.stderr
    assert result_skip_reason(result) == "timed out after 1s"


def test_timeout_wrapper_wraps_the_command_and_keeps_the_callers_argv(
    tmp_path: Path
):
    # The kill boundary is a wrapper around the tool, but the caller-visible
    # argv (and every note) stays the tool's own command. (#2884)
    captured: dict = {}

    def _capture(argv, **kwargs):
        captured["argv"] = argv
        captured["session"] = kwargs.get("start_new_session")
        return subprocess.CompletedProcess(argv, 0, "", "")

    with patch("audit_core.runner._group_timeout_binary",
               return_value="/usr/bin/timeout"), \
            patch("audit_core.runner.subprocess.run", side_effect=_capture):
        result = run(["forge", "test"], cwd=tmp_path, timeout=30)

    assert captured["argv"][:4] == ["/usr/bin/timeout", "-k", "10", "30"]
    assert captured["argv"][4:] == ["forge", "test"]
    assert captured["session"] is True
    assert result.args == ["forge", "test"]


def test_timeout_without_a_group_boundary_records_the_degradation(tmp_path: Path):
    # No coreutils `timeout` on PATH: only the direct child can be signalled, so
    # the note says descendants may survive rather than reading as a clean
    # kill — empty ≠ clean applies to the kill too. (#2884)
    def _raise(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["medusa"], timeout=5, output="",
                                        stderr="")

    with patch("audit_core.runner._group_timeout_binary", return_value=""), \
            patch("audit_core.runner.subprocess.run", side_effect=_raise):
        result = run(["medusa", "fuzz"], cwd=tmp_path, timeout=5)

    assert result.returncode == 124
    assert "descendants may survive" in result.stderr


def test_wrapper_exec_failure_still_reads_as_the_runners_own_127(tmp_path: Path):
    # A binary that is not on PATH must degrade to the documented 127 envelope
    # even though the wrapper (not Python) is what failed to exec it. (#2884)
    result = run(["definitely-not-a-real-binary-xyz", "-v"], cwd=tmp_path)
    assert result.returncode == 127
    assert "could not be executed" in result.stderr
    assert result_skip_reason(result) == "could not be executed"


# ── resource ceilings and signal deaths (#2887) ──────────────────────────────

def test_memory_ceiling_is_applied_to_the_child(tmp_path: Path):
    # #2887: wall-clock was the only bound on a child, so an unbounded halmos /
    # medusa / mythril run could exhaust host RAM and let the OOM killer pick a
    # victim — possibly the supervisor, mid-artifact-write.
    pytest.importorskip("resource")
    probe = "import resource;print(resource.getrlimit(resource.RLIMIT_AS)[0])"
    result = run([sys.executable, "-c", probe], cwd=tmp_path, memory_mb=1024)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == str(1024 * 1024 * 1024)


def test_operator_memory_ceiling_applies_without_a_caller_change(
    tmp_path: Path, monkeypatch
):
    pytest.importorskip("resource")
    monkeypatch.setenv(MEM_LIMIT_VAR, "2048")
    probe = "import resource;print(resource.getrlimit(resource.RLIMIT_AS)[0])"
    result = run([sys.executable, "-c", probe], cwd=tmp_path)
    assert result.stdout.strip() == str(2048 * 1024 * 1024)


def test_no_ceiling_is_imposed_by_default(tmp_path: Path):
    # RLIMIT_AS caps *virtual* address space, which node/V8 and the JVM-based
    # tools reserve far more of than they fault in — so a ceiling is opt-in and
    # the default run inherits the parent's. (#2887)
    resource = pytest.importorskip("resource")
    probe = "import resource;print(resource.getrlimit(resource.RLIMIT_AS)[0])"
    result = run([sys.executable, "-c", probe], cwd=tmp_path)
    assert result.stdout.strip() == str(resource.getrlimit(resource.RLIMIT_AS)[0])


def test_child_under_a_ceiling_is_the_preferred_oom_victim(tmp_path: Path):
    # The supervisor must not be the kernel's first pick: killed mid-artifact-
    # write it leaves the truncated JSON the next phase loads. (#2887)
    if not Path("/proc/self/oom_score_adj").exists():
        pytest.skip("no /proc oom_score_adj on this platform")
    result = run(["sh", "-c", "cat /proc/self/oom_score_adj"], cwd=tmp_path,
                 memory_mb=1024)
    assert int(result.stdout.strip()) >= 500


@pytest.fixture
def scopes(monkeypatch):
    """Give commands real memory cgroups, as outside the test suite."""
    if not REAL_SCOPE_PROBE():
        pytest.skip("no systemd user session that can limit memory")
    monkeypatch.setattr(runner, "_memory_scope_usable", lambda: True)
    monkeypatch.delenv(MEM_LIMIT_VAR, raising=False)


def test_a_scope_limits_memory_in_use_and_not_address_space(tmp_path: Path, scopes):
    reserve = "import mmap; mmap.mmap(-1, 1 << 30); print('ok')"
    assert run([sys.executable, "-c", reserve], cwd=tmp_path, memory_mb=128).stdout == "ok\n"

    use = run([sys.executable, "-c", "bytearray(1 << 30)"], cwd=tmp_path, memory_mb=128)
    assert result_skip_reason(use) == "killed by signal 9 under the 128 MiB memory ceiling"


def test_a_child_over_the_limit_takes_the_whole_tool_with_it(tmp_path: Path, scopes):
    # A forge that outlives its solc reports a build error in the target.
    script = f"{sys.executable} -c 'bytearray(1 << 30)'; echo survived; exit 1"
    result = run(["sh", "-c", script], cwd=tmp_path, memory_mb=128)
    assert "survived" not in result.stdout
    assert "memory ceiling" in result_skip_reason(result)


def test_a_scope_keeps_exit_code_output_and_timeout(tmp_path: Path, scopes):
    result = run(["sh", "-c", "echo out; exit 3"], cwd=tmp_path)
    assert (result.returncode, result.stdout) == (3, "out\n")
    assert result_skip_reason(run(["sleep", "9"], cwd=tmp_path, timeout=1)) == "timed out after 1s"


def test_the_tool_does_not_get_the_bus_that_made_its_scope(tmp_path: Path, scopes):
    # With it, a target could start a process outside the limit and the sandbox.
    seen = dict(ln.split("=", 1) for ln in run(["env"], cwd=tmp_path).stdout.splitlines()
                if "=" in ln)["XDG_RUNTIME_DIR"]
    assert seen != os.environ["XDG_RUNTIME_DIR"]
    assert "audit-core-cell-" in seen


@pytest.mark.parametrize("host", [None, "/run/user/12345"])
@pytest.mark.parametrize("sandbox", [False, True])
def test_every_run_has_a_runtime_directory_of_its_own(
        tmp_path: Path, monkeypatch, host, sandbox):
    # BAS-FIX-02: a headless service has none; a desktop has one with the user's bus.
    if sandbox and runner.sandbox_backend() != "bwrap":
        pytest.skip("no bubblewrap")
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    if host:
        monkeypatch.setenv("XDG_RUNTIME_DIR", host)
    script = 'echo "$XDG_RUNTIME_DIR"; stat -c %a "$XDG_RUNTIME_DIR"; touch "$XDG_RUNTIME_DIR/s"'
    dirs = []
    for _ in range(2):
        result = run(["sh", "-c", script], cwd=tmp_path, sandbox=sandbox)
        assert result.returncode == 0, result.stderr
        path, mode = result.stdout.split()
        assert mode == "700" and path != host
        assert not Path(path).exists(), "the cell outlived its run"
        dirs.append(path)
    assert dirs[0] != dirs[1]


def test_a_build_with_a_narrowed_environment_still_gets_its_scope(tmp_path: Path, scopes):
    # DVD v4, p1: the probe had answered with the full environment, and the run read
    # XDG_RUNTIME_DIR again from the narrowed one. KeyError, and no environment.json.
    from audit_core.phases.p1_fingerprinting.environment_setup import _scrubbed_environ

    REAL_SCOPE_PROBE()
    with _scrubbed_environ(None):
        assert "XDG_RUNTIME_DIR" not in os.environ
        assert run(["echo", "hi"], cwd=tmp_path).stdout == "hi\n"


def test_the_default_limit_is_a_share_of_ram_and_can_be_turned_off(monkeypatch):
    monkeypatch.setattr(runner, "_memory_scope_usable", lambda: True)
    monkeypatch.setattr(runner.os, "sysconf", lambda name: {"SC_PHYS_PAGES": 1024,
                                                            "SC_PAGE_SIZE": 1 << 20}[name])
    monkeypatch.delenv(MEM_LIMIT_VAR, raising=False)
    assert runner._default_memory_mb() == 768
    monkeypatch.setenv(MEM_LIMIT_VAR, "0")
    assert runner._default_memory_mb() is None


def test_no_user_session_means_no_scope(monkeypatch):
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    REAL_SCOPE_PROBE.cache_clear()
    try:
        assert REAL_SCOPE_PROBE() is False
    finally:
        REAL_SCOPE_PROBE.cache_clear()


def test_docker_limits_the_container_itself(tmp_path: Path):
    argv = confinement.docker_argv(["true"], tmp_path, network=False, image="i", env=[],
                                   memory_mb=512)
    assert {"--memory=512m", "--memory-swap=512m"} <= set(argv)


def test_signal_death_is_reported_as_a_reason(tmp_path: Path):
    # A child the kernel killed used to surface as an opaque rc=-9 (or a bare
    # 137 through the wrapper) with no reason attached, which reads like an
    # ordinary failed run. (#2887)
    result = run(["sh", "-c", "kill -9 $$"], cwd=tmp_path, timeout=30)
    assert result.returncode != 0
    assert result_skip_reason(result) == "killed by signal 9"
    assert "killed by signal 9" in result.stderr


def test_signal_death_under_a_ceiling_names_the_ceiling(tmp_path: Path):
    # The ceiling is named only when one was actually set — the runner states
    # the signal, it never guesses that a kill was an out-of-memory kill. (#2887)
    result = run(["sh", "-c", "kill -9 $$"], cwd=tmp_path, memory_mb=512)
    assert result_skip_reason(result) == (
        "killed by signal 9 under the 512 MiB memory ceiling"
    )


# ── sandbox policy for untrusted target code (#2875) ─────────────────────────

def test_unsandboxed_run_is_recorded_as_such(tmp_path: Path):
    # #2875: external tools build and analyse attacker-supplied source with the
    # auditor's full ambient authority (filesystem, network, SSH keys). A run
    # with no isolation must be a recorded fact — unsandboxed ≠ isolated.
    result = run(["sh", "-c", "exit 0"], cwd=tmp_path)
    assert result.sandbox == "none"


def _fake_bwrap_which(name, *args, **kwargs):
    return "/usr/bin/bwrap" if name == "bwrap" else shutil.which(name)


def test_relative_cwd_does_not_mount_the_repo_over_the_root(tmp_path: Path):
    # #3333 HIGH: bwrap resolves a relative bind destination against the NEW
    # root, so `Path(".")` — legal everywhere else here, since subprocess takes
    # cwd verbatim — produced `--bind . .` and mounted the target repo over `/`.
    # The system tree vanished and every tool died with
    # `execvp <tool>: No such file or directory`, i.e. the sandbox silently
    # looked broken, which is the surest way to get it switched off.
    from audit_core.confinement import bwrap_argv

    argv = bwrap_argv(["npx", "hardhat", "test"], Path("."), network=True)
    binds = [argv[i + 1] for i, a in enumerate(argv) if a == "--bind"]
    assert "." not in binds
    assert all(b.startswith("/") for b in binds), binds
    # …and the working directory is absolute too, or the tool starts in `/`.
    assert argv[argv.index("--chdir") + 1] == str(Path.cwd().resolve())


def test_duplicate_binds_are_collapsed(tmp_path: Path, monkeypatch):
    # $TMPDIR is very often /tmp, and a second --bind of the same source stacks
    # a mount on the first rather than being a harmless no-op. (#3333)
    from audit_core.confinement import bwrap_argv

    monkeypatch.setenv("TMPDIR", "/tmp")
    argv = bwrap_argv(["true"], tmp_path, network=True)
    binds = [argv[i + 1] for i, a in enumerate(argv) if a == "--bind"]
    assert len(binds) == len(set(binds)), binds


def test_sandbox_wraps_the_command_and_cuts_egress(tmp_path: Path):
    # A tool that has no reason to dial out runs in a network namespace of its
    # own, with the system tree read-only and the target repo bound. (#2875)
    captured: dict = {}

    def _capture(argv, **kwargs):
        captured["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, "", "")

    with patch("audit_core.runner.shutil.which", side_effect=_fake_bwrap_which), \
            patch("audit_core.runner._group_timeout_binary", return_value=""), \
            patch("audit_core.runner.subprocess.run", side_effect=_capture):
        result = run(["slither", "."], cwd=tmp_path, sandbox=True, network=False)

    argv = captured["argv"]
    assert argv[0] == "bwrap"
    assert "--unshare-net" in argv
    assert "--ro-bind" in argv
    assert str(tmp_path) in argv
    assert argv[-2:] == ["slither", "."]
    assert result.sandbox == "bwrap"


def test_sandboxed_tool_that_needs_the_network_keeps_it(tmp_path: Path):
    captured: dict = {}

    def _capture(argv, **kwargs):
        captured["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, "", "")

    with patch("audit_core.runner.shutil.which", side_effect=_fake_bwrap_which), \
            patch("audit_core.runner._group_timeout_binary", return_value=""), \
            patch("audit_core.runner.subprocess.run", side_effect=_capture):
        run(["forge", "test", "--fork-url", "u"], cwd=tmp_path, sandbox=True)

    assert "--unshare-net" not in captured["argv"]


def test_require_policy_refuses_to_run_untrusted_code_unsandboxed(
    tmp_path: Path, monkeypatch
):
    # AUDIT_CORE_SANDBOX=require fails closed: no backend, no run — and the
    # refusal carries a reason instead of an empty, clean-looking result. (#2875)
    monkeypatch.setenv(SANDBOX_VAR, "require")
    with patch("audit_core.runner.sandbox_backend", return_value=""):
        result = run(["forge", "build"], cwd=tmp_path, sandbox=True)

    assert result.returncode == SANDBOX_REFUSED_RC
    assert result.sandbox == "none"
    assert "refused to run unsandboxed" in result_skip_reason(result)


def test_tool_envelope_records_the_sandbox_for_untrusted_code():
    # The envelope of a tool that executes the target's own code carries the
    # isolation backend, so an unsandboxed run is visible in the artifact. (#2875)
    with patch("audit_core.runner.sandbox_backend", return_value=""):
        env, _ = tool_envelope("forge-build", "forge", sandbox=True)
    assert env["sandbox"] == "none"

    with patch("audit_core.runner.sandbox_backend", return_value="bwrap"):
        env, _ = tool_envelope("forge-build", "forge", sandbox=True)
    assert env["sandbox"] == "bwrap"


def test_tool_envelope_shape_unchanged_for_ordinary_tools():
    with patch("audit_core.runner.which", return_value=True):
        env, _ = tool_envelope("slither", "slither")
    assert "sandbox" not in env


# ── save_raw: the raw/ write must not depend on the host locale (#3232) ──────

#: Runs in a child interpreter so the locale can actually be non-UTF-8: the
#: default `open()` encoding is resolved in C and cannot be monkeypatched.
_NON_UTF8_PROBE = '''\
import pathlib, sys

from audit_core.runner import save_raw

out = pathlib.Path(sys.argv[1])
content = "value flow \\u2014 em dash"
save_raw(out, "doc-recon", content)
back = (out / "raw" / "doc-recon.txt").read_text(encoding="utf-8")
assert back == content, repr(back)
print("ok")
'''

_NON_UTF8_ENV = {
    "LC_ALL": "C",
    # PEP 538 coerces a plain C locale to C.UTF-8, which hides the bug; the
    # reported reproduction disables the coercion and UTF-8 mode with it.
    "PYTHONCOERCECLOCALE": "0",
    "PYTHONUTF8": "0",
}


def _run_probe(script: Path, out_dir: Path) -> subprocess.CompletedProcess:
    """Run *script* in a child whose locale encoding is not UTF-8."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        # Works whether audit_core is installed or imported from src/.
        "PYTHONPATH": str(Path(audit_core.__file__).resolve().parents[1]),
        **_NON_UTF8_ENV,
    }
    return subprocess.run(
        [sys.executable, str(script), str(out_dir)],
        capture_output=True, text=True, errors="replace", env=env, timeout=120,
    )


@pytest.mark.skipif(os.name != "posix", reason="needs a POSIX C locale")
def test_save_raw_survives_a_non_utf8_locale(tmp_path: Path):
    # `save_raw` wrote with no `encoding=`, so it encoded with
    # locale.getpreferredencoding(False): on a host whose locale is not UTF-8 a
    # single em-dash in a README or in a tool's captured output raised
    # UnicodeEncodeError straight out of a p1 module. That is not a
    # skippedReason degradation — it aborted the phase with no artifact
    # written, so an auditor lost the whole run to a punctuation mark. (#3232)
    probe = tmp_path / "encoding_probe.py"
    probe.write_text(_NON_UTF8_PROBE, encoding="utf-8")

    check = tmp_path / "locale_check.py"
    check.write_text(
        "import locale; print(locale.getpreferredencoding(False))", encoding="utf-8"
    )
    preferred = _run_probe(check, tmp_path / "unused").stdout.strip().lower()
    if preferred.replace("-", "").replace("_", "") in ("utf8", "cp65001"):
        pytest.skip(f"host forces a UTF-8 locale encoding ({preferred})")

    proc = _run_probe(probe, tmp_path / "out")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ok"


def test_save_raw_degrades_on_content_that_utf8_cannot_encode(tmp_path: Path):
    # A lone surrogate (what a surrogateescape-decoded read yields) is not
    # encodable even under UTF-8, so a strict write still aborted the phase.
    # Raw output is evidence, not a signal: it degrades to a replacement
    # character the same way run() decodes with errors="replace". (#3232)
    save_raw(tmp_path, "solc-out", "warning: \udcff byte")

    written = (tmp_path / "raw" / "solc-out.txt").read_text(encoding="utf-8")
    assert written.startswith("warning: ")
    assert written.endswith(" byte")


def test_save_raw_writes_utf8_bytes_regardless_of_locale(tmp_path: Path):
    # The bytes on disk are UTF-8, so a later phase reading the artifact back
    # with the repo's utf-8 convention gets the characters the tool emitted
    # rather than mojibake from whatever the writer's locale happened to be.
    # (#3232)
    save_raw(tmp_path, "doc-recon", "README — em dash")

    raw = (tmp_path / "raw" / "doc-recon.txt").read_bytes()
    assert raw == "README — em dash".encode()


# ── #3474 — a coverage run poisons the build cache ────────────────────────


class TestBuildCacheInvalidation:
    """solidity-coverage instruments every `.sol` in place, compiles, and
    restores the originals, so `artifacts/` survives describing text that is no
    longer on disk -- and NEWER than the sources, so every mtime freshness check
    reads it as maximally current. p1 runs coverage and p3 runs slither, so on
    the ordinary pipeline order slither died with `InvalidCompilation` and
    contributed 0 findings while 73 other detectors reported normally."""

    def _built(self, tmp_path):
        repo = tmp_path / "proto"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "A.sol").write_text("contract A {}")
        for d in ("artifacts/build-info", "out/build-info"):
            (repo / d).mkdir(parents=True)
            (repo / d / "x.json").write_text("{}")
        return repo

    def test_it_removes_every_platforms_build_info(self, tmp_path):
        repo = self._built(tmp_path)
        assert set(invalidate_build_info(repo)) == {
            "artifacts/build-info", "out/build-info"}
        assert not (repo / "artifacts" / "build-info").exists()
        assert not (repo / "out" / "build-info").exists()

    def test_a_repo_with_no_build_info_is_a_no_op(self, tmp_path):
        repo = tmp_path / "bare"
        repo.mkdir()
        assert invalidate_build_info(repo) == []

    def test_slither_stops_trusting_the_dropped_cache(self, tmp_path):
        # The point of dropping it: `--ignore-compile` is withheld, so the next
        # run recompiles from the sources actually on disk.
        repo = self._built(tmp_path)
        # Artifacts newer than sources: the poisoned-cache shape exactly.
        os.utime(repo / "artifacts" / "build-info" / "x.json", (2 ** 31, 2 ** 31))
        invalidate_build_info(repo)
        assert "--ignore-compile" not in slither_compile_flags(repo)


class TestSlitherRecoversFromAStaleCache:
    """A target can arrive with a cache someone else poisoned, so the retry is
    keyed on crytic-compile's own wording rather than on a blind re-run."""

    STALE = (
        "Traceback (most recent call last):\n"
        "crytic_compile.platform.exceptions.InvalidCompilation: Source map for "
        "'contracts/ITempusPool.sol' falls outside the cached source."
    )

    def test_the_signature_is_recognised(self):
        assert _is_stale_cache_failure(
            SimpleNamespace(returncode=1, stdout="", stderr=self.STALE))

    def test_an_unrelated_failure_is_not(self):
        assert not _is_stale_cache_failure(
            SimpleNamespace(returncode=1, stdout="", stderr="solc not found"))

    def test_the_retry_drops_the_flags_that_trusted_the_cache(self):
        cmd = ["slither", ".", "--skip-clean", "--ignore-compile",
               "--compile-force-framework", "hardhat", "--no-fail"]
        out = _drop_force_framework([a for a in cmd if a != "--ignore-compile"])
        assert out == ["slither", ".", "--skip-clean", "--no-fail"]

    def test_it_retries_once_and_the_second_run_wins(self, tmp_path, monkeypatch):
        repo = tmp_path / "proto"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "A.sol").write_text("contract A {}")
        (repo / "artifacts" / "build-info").mkdir(parents=True)
        (repo / "artifacts" / "build-info" / "x.json").write_text("{}")

        calls: list[list[str]] = []

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            if len(calls) == 1:
                return SimpleNamespace(
                    returncode=1, stdout="", stderr=TestSlitherRecoversFromAStaleCache.STALE)
            report = Path(cmd[cmd.index("--json") + 1])
            report.write_text('{"success": true, "results": {}}')
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("audit_core.runner.run", fake_run)
        result, raw = run_slither_json(
            ["slither", ".", "--ignore-compile",
             "--compile-force-framework", "hardhat"],
            repo, output_dir=None, raw_name="slither-full")

        assert len(calls) == 2
        assert "--ignore-compile" not in calls[1]
        assert "--compile-force-framework" not in calls[1]
        assert result.returncode == 0
        assert "success" in raw
        # The poisoned cache is gone, not merely bypassed for one call.
        assert not (repo / "artifacts" / "build-info").exists()

    def test_an_unrelated_failure_is_not_retried(self, tmp_path, monkeypatch):
        repo = tmp_path / "proto"
        repo.mkdir()
        calls: list[list[str]] = []

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            return SimpleNamespace(returncode=127, stdout="", stderr="not found")

        monkeypatch.setattr("audit_core.runner.run", fake_run)
        run_slither_json(["slither", "."], repo, output_dir=None,
                         raw_name="slither-full")
        assert len(calls) == 1


class TestPoisonedCacheIsDetectedNotEnumerated:
    """#3474 follow-up: the poisoning recurred inside ONE run from a second
    producer (p1 `hardhat_coverage`, then p3 `coverage_analysis`), so a fix that
    enumerates the tools that run coverage cannot hold. `solidity-coverage`
    injects `c_0x…` probes, so the surviving build-info records a source longer
    than the file on disk -- 11,716 vs 11,662 bytes on the reported target.
    Mtimes cannot see that; a length comparison can."""

    SRC = "contract A { function f() public {} }\n"

    def _repo(self, tmp_path, recorded):
        repo = tmp_path / "proto"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "A.sol").write_text(self.SRC)
        info = repo / "artifacts" / "build-info"
        info.mkdir(parents=True)
        (info / "x.json").write_text(json.dumps({
            "solcVersion": "0.8.20", "solcLongVersion": "0.8.20", "input": {
                "sources": {"contracts/A.sol": {"content": recorded}}},
            "output": {"contracts": {}},
        }))
        return repo

    def test_an_instrumented_build_is_detected(self, tmp_path):
        # The probe makes the recorded source longer than the file on disk.
        poisoned = self.SRC.replace("{ function", "{ function c_0x1234();")
        repo = self._repo(tmp_path, poisoned)
        assert build_info_is_instrumented(repo) == "contracts/A.sol"

    def test_a_matching_build_is_clean(self, tmp_path):
        repo = self._repo(tmp_path, self.SRC)
        assert build_info_is_instrumented(repo) == ""

    def test_a_source_absent_from_disk_is_not_evidence(self, tmp_path):
        # A build-info legitimately records dependency sources resolved
        # elsewhere; those are not proof of instrumentation.
        repo = self._repo(tmp_path, self.SRC)
        info = repo / "artifacts" / "build-info" / "x.json"
        data = json.loads(info.read_text())
        data["input"]["sources"]["node_modules/dep/B.sol"] = {"content": "x" * 999}
        info.write_text(json.dumps(data))
        assert build_info_is_instrumented(repo) == ""

    def test_slither_refuses_to_trust_it_and_cleans_up(self, tmp_path):
        poisoned = self.SRC.replace("{ function", "{ function c_0x1234();")
        repo = self._repo(tmp_path, poisoned)
        # Artifacts newer than sources: mtimes say maximally fresh.
        os.utime(repo / "artifacts" / "build-info" / "x.json", (2 ** 31, 2 ** 31))
        flags = slither_compile_flags(repo)
        assert "--ignore-compile" not in flags
        assert not (repo / "artifacts" / "build-info").exists()

    def test_a_clean_build_is_still_trusted(self, tmp_path):
        repo = self._repo(tmp_path, self.SRC)
        os.utime(repo / "artifacts" / "build-info" / "x.json", (2 ** 31, 2 ** 31))
        assert "--ignore-compile" in slither_compile_flags(repo)

    def test_a_malformed_build_info_is_not_called_instrumented(self, tmp_path):
        repo = tmp_path / "proto"
        (repo / "artifacts" / "build-info").mkdir(parents=True)
        (repo / "artifacts" / "build-info" / "x.json").write_text("not json")
        assert build_info_is_instrumented(repo) == ""


class TestHardhat3SourceIdsResolveToDisk:
    """#3776 — the #3474 length probe was inert on every Hardhat 3 project.

    Hardhat 3 does not key a build-info source by its project-relative path: it
    keys it by a *source name* whose first segment names the root it resolved
    from, ``project/contracts/Vault.sol`` for the package's own files and
    ``npm/<pkg>@<version>/…`` for a dependency. ``repo / rel`` therefore
    resolved nothing, the probe examined zero files, and every Hardhat 3
    build-info came back "not instrumented" -- so a coverage-poisoned cache
    kept ``--ignore-compile`` and crytic-compile died on the synthetic
    ``__NomicFoundationCoverage-<uuid>.sol`` source that has no file behind it.
    On the reported 11-root monorepo that cost ``taint_scan`` 8 roots.
    """

    SRC = "contract A { function f() public {} }\n"

    def _repo(self, tmp_path, recorded, *, extra=None):
        repo = tmp_path / "pkg"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "A.sol").write_text(self.SRC)
        sources = {
            # Hardhat 3 lists dependencies first and they resolve nowhere, so
            # a probe that counts them consumes its budget on nothing.
            "npm/@openzeppelin/contracts@5.6.1/utils/Context.sol":
                {"content": "// vendored\n"},
            "project/contracts/A.sol": {"content": recorded},
        }
        sources.update(extra or {})
        info = repo / "artifacts" / "build-info"
        info.mkdir(parents=True)
        (info / "solc-0_8_26-abc.json").write_text(json.dumps({
            "solcVersion": "0.8.26", "input": {"sources": sources},
        }))
        # The v3 layout: the compiler output is a sibling, not a key.
        (info / "solc-0_8_26-abc.output.json").write_text('{"contracts": {}}')
        return repo

    def test_a_coverage_instrumented_hardhat3_build_is_detected(self, tmp_path):
        repo = self._repo(
            tmp_path,
            self.SRC + "// coverage probe\n" * 20,
            extra={"__NomicFoundationCoverage-1fe87c59.sol":
                   {"content": "// synthetic\n"}},
        )
        assert build_info_is_instrumented(repo) == "project/contracts/A.sol"

    def test_a_clean_hardhat3_build_is_not_called_instrumented(self, tmp_path):
        repo = self._repo(tmp_path, self.SRC)
        assert build_info_is_instrumented(repo) == ""

    def test_the_poisoned_cache_is_dropped_before_slither_trusts_it(
        self, tmp_path,
    ):
        repo = self._repo(tmp_path, self.SRC + "// coverage probe\n" * 20)
        os.utime(repo / "artifacts" / "build-info" / "solc-0_8_26-abc.json",
                 (2 ** 31, 2 ** 31))
        assert "--ignore-compile" not in slither_compile_flags(repo)
        assert not (repo / "artifacts" / "build-info").exists()

    def test_a_clean_hardhat3_build_is_still_trusted(self, tmp_path):
        repo = self._repo(tmp_path, self.SRC)
        os.utime(repo / "artifacts" / "build-info" / "solc-0_8_26-abc.json",
                 (2 ** 31, 2 ** 31))
        assert "--ignore-compile" in slither_compile_flags(repo)


class TestHardhat3CompilerCache:
    """Hardhat 3 writes ``compilers-v3`` and the resolver knew v2 only. (#3697)

    The consequence is narrow and total: on a Hardhat 3 target the one compiler
    guaranteed to be on the box — the exact version the project just built with
    — is the one version audit-core reports as "not installed", so anything
    that recompiles the project's own sources (the p1 storage-layout baseline,
    the p3 solc-version pick, the p5 model checker) degrades on a host that has
    everything it needs.
    """

    def _cache(self, home: Path, cache: str, version: str) -> Path:
        directory = home / ".cache" / "hardhat-nodejs" / cache / "linux-amd64"
        directory.mkdir(parents=True, exist_ok=True)
        binary = directory / f"solc-linux-amd64-v{version}+commit.8a97fa7a"
        binary.write_text("#!/bin/sh\n")
        binary.chmod(0o755)
        return binary

    def test_a_hardhat_3_compiler_is_found_by_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from audit_core import runner

        binary = self._cache(tmp_path, "compilers-v3", "0.8.26")
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
        assert runner.local_solc_binary("0.8.26") == binary

    def test_a_hardhat_3_compiler_is_enumerated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The second copy of the same enumeration, fixed with the first."""
        from audit_core import runner

        self._cache(tmp_path, "compilers-v3", "0.8.26")
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
        monkeypatch.setattr(runner, "_solcx_dir", lambda: tmp_path / "absent")
        assert (0, 8, 26) in runner.installed_solc_versions()

    def test_the_older_caches_still_resolve(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from audit_core import runner

        binary = self._cache(tmp_path, "compilers-v2", "0.8.20")
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
        assert runner.local_solc_binary("0.8.20") == binary
