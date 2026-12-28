"""Subprocess and shell utilities shared across phases."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from functools import lru_cache
from pathlib import Path

from audit_core import confinement
from audit_core.artifact_io import write_text

try:  # POSIX only; on Windows the resource guard degrades to a no-op. (#2887)
    import resource
except ImportError:  # pragma: no cover - Windows
    resource = None  # type: ignore[assignment]

RAW_DIR_NAME = "raw"


def _flag(name: str) -> bool:
    """Whether an operator env var is set to a truthy value."""
    return os.environ.get(name, "").strip().lower() in ("1", "true", "on", "yes")


def _env_int(name: str) -> int | None:
    """A positive integer operator setting, or ``None`` when unset/garbage."""
    raw = os.environ.get(name, "").strip()
    if not raw.isdigit() or int(raw) <= 0:
        return None
    return int(raw)


def _name(cmd: Sequence[str]) -> str:
    """The tool name used in ``[runner]`` notes."""
    return cmd[0] if cmd else ""


# ── child environment: allowlist, not inheritance (#2878) ───────────────────

# Every wrapped tool runs over an untrusted target — a hostile ``foundry.toml``
# with ``ffi = true``, an npm ``postinstall``, a ``build.rs`` — so handing the
# child ``{**os.environ, ...}`` handed attacker-controlled code the auditor's
# Etherscan/GitHub tokens, private RPC URLs and seed mnemonics: exactly the
# values ``redact.py`` scrubs on the way *out* to a report. The child
# environment is now built by allowlist (``env -i`` semantics): toolchain
# variables a build genuinely needs — locations and caches, never credentials —
# plus whatever the caller explicitly declares. Three phases had already worked
# around the old inheritance by narrowing ``os.environ`` around their own runs
# (#1800/#1827/#1830); this is the shared home for that. (#2878)
_ENV_KEEP = frozenset({
    # process / toolchain discovery, user + session identity, locale
    "PATH", "PATHEXT", "HOME", "PWD", "SHELL", "TERM", "TZ",
    "USER", "LOGNAME", "TMPDIR", "TMP", "TEMP",
    "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE",
    # Where Logos keeps its solvers.
    "LOGOS_ROOT", "LOGOS_TOOLCHAIN",
    # TLS trust stores so dependency downloads can verify certificates
    "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
    # toolchain install roots / caches (locations, not secrets)
    "FOUNDRY_DIR", "FOUNDRY_PROFILE", "FOUNDRY_OFFLINE", "SOLC_CACHE",
    "RUSTUP_HOME", "CARGO_HOME", "RUSTUP_TOOLCHAIN",
    "NVM_DIR", "NVM_BIN", "FNM_DIR", "VOLTA_HOME", "NODE_PATH", "NODE_OPTIONS",
    "NPM_CONFIG_PREFIX", "NPM_CONFIG_CACHE",
    "GOPATH", "GOCACHE", "JAVA_HOME", "VIRTUAL_ENV", "PYTHONPATH",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    # proxy locations so a fetch still works behind a corporate proxy
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "no_proxy",
    # Windows essentials
    "SystemRoot", "SYSTEMROOT", "SystemDrive", "USERPROFILE",
    "APPDATA", "LOCALAPPDATA", "ComSpec", "COMSPEC", "WINDIR", "windir",
})
#: Locale variables (``LC_TIME``, …) are safe and affect tool output.
_ENV_KEEP_PREFIX = ("LC_",)

#: Operator escape hatches: widen the allowlist for a run, or (last resort)
#: restore the pre-#2878 inherit-everything behaviour.
ENV_PASSTHROUGH_VAR = "AUDIT_CORE_ENV_PASSTHROUGH"
ENV_INHERIT_VAR = "AUDIT_CORE_ENV_INHERIT"

#: The fork-RPC endpoint a test harness needs to reach a live chain. #2878 built
#: the allowlist and named "a fork harness its RPC URL" as the exemplar of a
#: declared need — but no caller ever declared one, so every fork-based suite ran
#: without its endpoint. The failure is quiet and expensive: the fork tests error
#: in `before all`, get tallied as ordinary *failures*, and a suite that is
#: perfectly healthy reads as broken (445/446 passing measured as 62/15). (#3333)
#:
#: These are credentials — an RPC URL usually embeds an API key — so handing them
#: to the target's own test code is a real exposure, not a formality. It is scoped
#: (only runners that declare it), and :func:`exposed_credentials` exists so the
#: phase can record what the target's code was actually given.
FORK_ENV: tuple[str, ...] = (
    "ALCHEMY_KEY", "ALCHEMY_API_KEY",
    "INFURA_KEY", "INFURA_API_KEY", "INFURA_PROJECT_ID",
    "ETH_RPC_URL", "MAINNET_RPC_URL", "FORK_URL", "FORK_RPC_URL",
    "FOUNDRY_ETH_RPC_URL", "ARCHIVE_NODE_URL", "QUICKNODE_URL",
)

#: The Certora prover's API key. `certora_spec` gates its run on this being
#: present in ``os.environ`` and then never passed it to the child, so the
#: precondition passed and the prover failed to authenticate anyway. (#3333)
PROVER_ENV: tuple[str, ...] = ("CERTORAKEY",)


def exposed_credentials(names: Sequence[str]) -> list[str]:
    """Which of *names* are actually set, i.e. really reach the child. (#3333)

    Declaring a passthrough is a decision to hand a credential to a tool; the
    phase records the ones that existed so the artifact says what the target's
    code was given rather than leaving it to be inferred from the code.
    """
    return [n for n in names if os.environ.get(n)]


def child_env(
    env: dict | None = None, *, passthrough: Sequence[str] = ()
) -> dict[str, str]:
    """Build a child's environment by allowlist rather than inheritance. (#2878)

    *passthrough* names the variables a tool genuinely needs — the Certora
    prover declares ``CERTORAKEY``, a fork harness its RPC URL — so a credential
    reaches exactly the tool that asked for it and nothing else. The caller's
    explicit *env* always wins. Operators can widen the allowlist for a run with
    ``AUDIT_CORE_ENV_PASSTHROUGH=A,B``, or restore full inheritance with
    ``AUDIT_CORE_ENV_INHERIT=1`` when a tool's requirement isn't declared yet.
    """
    if _flag(ENV_INHERIT_VAR):
        base = dict(os.environ)
    else:
        declared = {
            n.strip()
            for n in os.environ.get(ENV_PASSTHROUGH_VAR, "").split(",")
            if n.strip()
        }
        declared.update(passthrough or ())
        base = {
            k: v for k, v in os.environ.items()
            if k in _ENV_KEEP or k.startswith(_ENV_KEEP_PREFIX) or k in declared
        }
    base.update(env or {})
    # Last, so neither the host nor a caller can turn it back on. Necessary but
    # not sufficient: see confinement.foundry_config_without_ffi. (AUDIT-203)
    base["FOUNDRY_FFI"] = "false"
    return base


def build_hermetic_tool_env(cell_root: Path, base_env: Mapping[str, str]) -> dict[str, str]:
    """*base_env* plus a runtime directory that belongs to this one run. (BAS-FIX-02)

    A headless service has no ``XDG_RUNTIME_DIR``, and tools that keep a socket or a
    lock there fail without one. Passing on the host's, where there is one, would give
    the target the user's session bus. So every run gets an empty private directory.

    ``HOME`` and the cache locations stay: solc, solc-select and Foundry keep their
    compilers there, and an empty home makes an offline build fail. What else is in
    the home is hidden by :mod:`audit_core.confinement`.
    """
    runtime = cell_root / ".run"
    runtime.mkdir(parents=True, exist_ok=True)
    runtime.chmod(0o700)
    return {
        "XDG_RUNTIME_DIR": str(runtime),
        "FOUNDRY_DISABLE_NIGHTLY_WARNING": "1",
        # The target is evidence; a tool must not leave __pycache__ in it.
        "PYTHONDONTWRITEBYTECODE": "1",
        **base_env,
    }


def semgrep_env(env: dict | None = None) -> dict[str, str]:
    """Extra environment a ``semgrep`` child needs on this host.

    semgrep-core (>=1.9x) schedules its workers with Eio, whose Linux backend
    initialises an ``io_uring``. ``io_uring_queue_init`` locks memory, so on a
    host with a low ``RLIMIT_MEMLOCK`` it fails with ``ENOMEM`` and
    semgrep-core dies before it parses a single rule. The wrapper then reports
    the generic "semgrep-core rule validation failed (PatternParseError)",
    which reads like a broken *rule* rather than an exhausted *resource* — so
    the whole ruleset is recorded as a failed run and its coverage is silently
    lost. (Observed on a container with an 8 MiB memlock cap and a hard limit
    that an unprivileged process cannot raise.)

    Eio can be told to use its portable backend instead, which needs no locked
    memory. Force it only when the limit is actually too low, so a healthy host
    keeps the faster io_uring scheduler.
    """
    extra = dict(env or {})
    if extra.get("EIO_BACKEND"):
        return extra
    try:
        import resource

        soft, _hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)
    except (ImportError, OSError, ValueError):  # pragma: no cover - non-Linux
        return extra
    # RLIM_INFINITY (-1) is plenty; otherwise io_uring wants tens of MiB.
    if soft != -1 and soft < _IO_URING_MEMLOCK_FLOOR:
        extra["EIO_BACKEND"] = "posix"
    return extra


#: Locked-memory floor below which we stop trusting Eio's io_uring backend.
_IO_URING_MEMLOCK_FLOOR = 64 * 1024 * 1024


# ── sandbox policy (#2875) ──────────────────────────────────────────────────

#: Unset / ``targets`` (default): confine every tool that executes the target's
#: code and refuse to run it bare. ``require``: confine everything. ``auto``:
#: confine everything where a backend exists. ``off``: confine only calls that
#: ask for it.
SANDBOX_VAR = "AUDIT_CORE_SANDBOX"
#: Operator consent for target code with no isolation (see ``untrusted``).
UNTRUSTED_VAR = "AUDIT_CORE_ALLOW_UNTRUSTED_BUILD"
#: Return code for a run refused because it could not be confined — distinct
#: from 124 (timeout) and 127 (no such binary).
SANDBOX_REFUSED_RC = 126
#: macOS equivalent: no egress, no reading the home's credential stores.
_MACOS_PROFILE = (
    '(version 1)(allow default){net}'
    '(deny file-read* (subpath "{home}/.ssh") (subpath "{home}/.aws")'
    ' (subpath "{home}/.gnupg") (subpath "{home}/.config")'
    ' (subpath "{home}/.foundry/keystores") (subpath "{home}/Library/Keychains")'
    ' (literal "{home}/.netrc") (literal "{home}/.npmrc")'
    ' (literal "{home}/.cargo/credentials.toml"))'
)


def sandbox_policy() -> str:
    """The operator's policy: ``targets`` (default), ``require``, ``auto``, ``off``."""
    value = os.environ.get(SANDBOX_VAR, "").strip().lower()
    return value if value in ("off", "auto", "require") else "targets"


@lru_cache(maxsize=1)
def _bwrap_usable() -> bool:
    """Whether bwrap can really create a namespace here.

    Installed is not enough: several distributions and most containers forbid
    unprivileged user namespaces, and every wrapped tool would then fail in a
    way that reads as the target's build being broken.
    """
    try:
        return subprocess.call(
            ["bwrap", "--ro-bind", "/", "/", "--unshare-pid", "--unshare-net", "true"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
        ) == 0
    except (OSError, subprocess.SubprocessError):
        return False


def sandbox_backend() -> str:
    """The isolation backend available on this host, or ``""``.

    ``bwrap`` on Linux, ``sandbox-exec`` on macOS, or ``docker`` when the
    operator named a toolchain image in ``AUDIT_CORE_SANDBOX_IMAGE``. Nothing is
    emulated: "unsandboxed ≠ isolated" the same way "empty ≠ clean".
    """
    if shutil.which("bwrap") and _bwrap_usable():
        return "bwrap"
    if shutil.which("sandbox-exec"):
        return "sandbox-exec"
    if os.environ.get(confinement.DOCKER_IMAGE_VAR) and shutil.which("docker"):
        return "docker"
    return ""


def sandboxed_argv(
    cmd: list[str], cwd: Path, *, network: bool | None = None
) -> tuple[list[str], str]:
    """Public wrapper of :func:`_sandboxed_argv` for callers that spawn locally.

    Hardhat coverage spawns its own process, to replace rather than merge the
    child environment, and still needs the boundary. (#3332)
    """
    return _sandboxed_argv(cmd, cwd, sandbox=True, network=network)


def _sandboxed_argv(
    cmd: list[str], cwd: Path, *, sandbox: bool | None, network: bool | None,
    env: dict[str, str] | None = None, passthrough: Sequence[str] = (),
    read_only: Sequence[Path] = (), overlays: dict[Path, Path] | None = None,
    memory_mb: int | None = None, runtime_dir: Path | None = None,
) -> tuple[list[str], str]:
    """Wrap *cmd* in the sandbox backend; return ``(argv, status)``. (#2875)

    *status* is the backend that applied, ``none`` when the command ran with the
    auditor's ambient authority, or ``refused: <why>``. *sandbox* ``None``
    leaves it to policy, which confines anything that runs target code; the
    old default confined nothing unless a call site remembered to ask.
    """
    policy = sandbox_policy()
    if not cmd:
        return [], "none"
    if sandbox is None:
        want = policy in ("auto", "require") or (
            policy == "targets" and confinement.executes_target(cmd))
    else:
        want = bool(sandbox)
    if not want:
        return list(cmd), "none"
    if network is None:
        network = confinement.needs_network(cmd, passthrough)

    backend = sandbox_backend()
    if not backend:
        if policy == "require":
            return list(cmd), f"refused: {SANDBOX_VAR}=require, no backend"
        if policy == "targets" and confinement.executes_target(cmd) \
                and not _flag(UNTRUSTED_VAR):
            return list(cmd), (
                "refused: it executes the target's code and this host has no "
                "working sandbox. Install bubblewrap, name a toolchain image in "
                f"{confinement.DOCKER_IMAGE_VAR}, or accept the risk with "
                f"{UNTRUSTED_VAR}=1")
        return list(cmd), "none"
    git = confinement.protected_git(cmd, cwd)
    read_only = [*read_only, *git]
    if backend == "sandbox-exec":
        profile = _MACOS_PROFILE.format(
            net="" if network else "(deny network*)", home=os.environ.get("HOME", "/"))
        # The last matching rule wins, so these go after the profile's allows.
        profile += "".join(
            f"(deny file-write* (subpath {json.dumps(str(p))}))"
            for p in git)
        return ["sandbox-exec", "-p", profile, *cmd], backend
    why = confinement.unsafe_root(cwd)
    if why:
        return list(cmd), f"refused: {why}"
    if backend == "docker":
        return confinement.docker_argv(
            cmd, cwd, network=network, env=env or {}, read_only=read_only, overlays=overlays,
            memory_mb=memory_mb, image=os.environ[confinement.DOCKER_IMAGE_VAR],
            runtime_dir=runtime_dir), backend
    return confinement.bwrap_argv(
        cmd, cwd, network=network, read_only=read_only, overlays=overlays,
        runtime_dir=runtime_dir), backend


# ── kill boundary: the process group, not just the direct child (#2884) ─────

#: Seconds a timed-out process group gets to exit on SIGTERM before SIGKILL.
KILL_GRACE = 10
#: Slack on the Python-level backstop timeout so the wrapper's own escalation
#: (SIGTERM → grace → SIGKILL) runs to completion first.
_BACKSTOP_MARGIN = 5


@lru_cache(maxsize=1)
def _group_timeout_binary() -> str:
    """A coreutils-style ``timeout`` that kills the whole process group, or ``""``.

    The wrapped tools are process-spawning supervisors — ``forge`` spawns
    ``solc`` and ``anvil``, ``medusa``/``echidna`` a worker per core, hardhat
    ``node`` — and ``subprocess.run(timeout=)`` signals only the direct child, so
    a timed-out p5 campaign returned a clean rc=124 while its workers and an
    ``anvil`` holding port 8545 kept running into the next phase. ``timeout``
    puts the tool in its own process group and signals the *group*, and it
    outlives us: if the supervisor is itself OOM-killed mid-run the deadline is
    still enforced, which a parent-side ``killpg`` cannot promise. Probed with
    the exact flag form used below so a busybox build that lacks ``-k`` degrades
    to the old single-child kill rather than failing every run. (#2884)
    """
    if os.name != "posix":
        return ""
    for candidate in ("timeout", "gtimeout"):
        path = shutil.which(candidate)
        if not path:
            continue
        try:
            probe = subprocess.run(
                [path, "-k", "1", "1", "true"], capture_output=True, timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if probe.returncode == 0:
            return path
    return ""


# ── resource ceilings (#2887) ───────────────────────────────────────────────

#: Operator-set ceilings, applied when a caller does not pass its own.
MEM_LIMIT_VAR = "AUDIT_CORE_MEM_LIMIT_MB"
MAX_PROCS_VAR = "AUDIT_CORE_MAX_PROCS"
MAX_FILE_VAR = "AUDIT_CORE_MAX_FILE_MB"
#: Make the tool, not us, the kernel's preferred OOM victim: the supervisor
#: being picked means a kill mid-artifact-write, and the next phase reading a
#: truncated JSON. Raising the *child's* score needs no privileges, where
#: lowering the parent's below its current value does.
_CHILD_OOM_SCORE_ADJ = 500


#: Share of physical RAM one tool may use when nobody set a ceiling. The rest is
#: for this process, and for the user's own work beside it.
_DEFAULT_MEMORY_SHARE = 0.75
#: Memory properties of the scope: no escape into swap, which would trade a kill
#: for a machine that stops responding, and the whole tool dies together. With
#: only the largest process killed, a forge without its solc reports a build error.
_SCOPE_PROPERTIES = ("MemorySwapMax=0", "OOMPolicy=kill")


#: The runtime directory whose bus the scope probe reached. Kept, because
#: ``environment_setup`` empties ``os.environ`` around a build and the answer of the
#: probe outlives that: reading the variable again raised ``KeyError`` and lost the
#: whole phase. (BAS-FIX-02)
_scope_runtime_dir = ""


def _scope_argv(memory_mb: int, env: dict[str, str]) -> list[str]:
    """The prefix that runs a command in a cgroup of its own.

    ``systemd-run`` execs the command, so the exit code, the process group and
    the timeout are those of the command. It needs the user's bus, which must not
    reach the command: a target could start processes outside its limits with it.
    """
    argv = ["systemd-run", "--user", "--scope", "--quiet", "--collect",
            "-p", f"MemoryMax={memory_mb}M"]
    for prop in _SCOPE_PROPERTIES:
        argv += ["-p", prop]
    argv.append("--")
    own = env.get("XDG_RUNTIME_DIR")
    argv += ["env", f"XDG_RUNTIME_DIR={own}"] if own else ["env", "-u", "XDG_RUNTIME_DIR"]
    return argv


@lru_cache(maxsize=1)
def _memory_scope_usable() -> bool:
    """Whether a command can be given a memory cgroup here.

    Most containers and CI runners have no user service manager, and before
    systemd 253 a scope takes no ``OOMPolicy``.
    """
    global _scope_runtime_dir
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not runtime or not shutil.which("systemd-run"):
        return False
    _scope_runtime_dir = runtime
    try:
        return subprocess.call(
            [*_scope_argv(64, {}), "true"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
            env={"PATH": os.environ.get("PATH", ""), "XDG_RUNTIME_DIR": runtime},
        ) == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _default_memory_mb() -> int | None:
    """The ceiling when nobody set one, or ``None`` where it cannot be real memory.

    ``AUDIT_CORE_MEM_LIMIT_MB=0`` turns it off.
    """
    if os.environ.get(MEM_LIMIT_VAR, "").strip() == "0" or not _memory_scope_usable():
        return None
    try:
        total = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError):  # pragma: no cover - no such value on this host
        return None
    return int(total * _DEFAULT_MEMORY_SHARE) // (1024 * 1024) or None


def _limits(
    memory_mb: int | None, max_procs: int | None, max_file_mb: int | None
) -> tuple[int | None, int | None, int | None]:
    """Resolve the effective ceilings: caller's value, else the operator's."""
    return (
        memory_mb if memory_mb is not None else _env_int(MEM_LIMIT_VAR),
        max_procs if max_procs is not None else _env_int(MAX_PROCS_VAR),
        max_file_mb if max_file_mb is not None else _env_int(MAX_FILE_VAR),
    )


def _resource_guard(memory_mb: int | None, max_procs: int | None,
                    max_file_mb: int | None):
    """Build the ``preexec_fn`` that caps the child. (#2887)

    ``halmos``/``mythril`` (symbolic execution) and ``echidna``/``medusa``
    (long campaigns) are unbounded in memory by design, and the only bound
    ``run()`` used to place on a child was wall-clock: on a large target the
    kernel's OOM killer picked a victim, which could be the pipeline itself.
    The default memory ceiling is a cgroup (:func:`_scope_argv`) and never this
    one: ``RLIMIT_AS`` caps *virtual* address space — node/V8 and the JVM-based
    tools reserve far more than they ever fault in, so it would turn working
    tools into spurious failures — and ``preexec_fn`` forks Python code, which is
    unsafe to do on every call from the threaded MCP server. Here it is what an
    explicit ceiling falls back to on a host without cgroups. Each limit is
    applied best-effort: a platform without one degrades, it never raises out of
    the child.
    """
    def _apply() -> None:  # runs in the child, between fork and exec
        with contextlib.suppress(OSError, ValueError):
            with open("/proc/self/oom_score_adj", "r+") as fh:
                # Only ever raise it: an unprivileged process cannot lower the
                # value it inherited, and trying would just fail.
                if int(fh.read().strip() or 0) < _CHILD_OOM_SCORE_ADJ:
                    fh.seek(0)
                    fh.write(str(_CHILD_OOM_SCORE_ADJ))
        if resource is None:  # pragma: no cover - Windows
            return
        for name, value in (
            ("RLIMIT_AS", (memory_mb or 0) * 1024 * 1024),
            ("RLIMIT_NPROC", max_procs or 0),
            ("RLIMIT_FSIZE", (max_file_mb or 0) * 1024 * 1024),
        ):
            limit = getattr(resource, name, None)
            if not value or limit is None:
                continue
            with contextlib.suppress(OSError, ValueError):
                resource.setrlimit(limit, (value, value))

    return _apply


def _stamp(proc: subprocess.CompletedProcess, *, args: list[str] | None = None,
           sandbox: str = "none", skip_reason: str = "") -> subprocess.CompletedProcess:
    """Record how the run was bounded on the result object.

    ``sandbox`` is stamped on every result — including ``"none"`` — so a caller
    folding the run into an artifact can say whether the tool was isolated
    instead of leaving the reader to assume it was. (#2875, #2887)
    """
    with contextlib.suppress(AttributeError, TypeError):
        if args is not None:
            # The caller-visible argv stays the tool's own command, not the
            # timeout/sandbox wrapper prefixed onto it. (#2884)
            proc.args = args
        proc.sandbox = sandbox  # type: ignore[attr-defined]
        proc.skipped_reason = skip_reason  # type: ignore[attr-defined]
    return proc


def result_skip_reason(proc: subprocess.CompletedProcess) -> str:
    """The ``skippedReason`` a finished run implies, or ``""`` when it ran.

    Lets a caller fold a timeout, an unrunnable binary, a refused-unsandboxed
    run or a resource-guard kill into the same envelope vocabulary
    :func:`tool_skip_reason` produces for a missing binary, so none of them can
    read as a clean, empty result. (#2887)
    """
    stamped = getattr(proc, "skipped_reason", "") or ""
    if stamped:
        return stamped
    rc = getattr(proc, "returncode", 0)
    if rc == 124:
        return "timed out"
    if rc == 127:
        return "could not be executed"
    return ""


def run(
    cmd: list[str],
    cwd: Path,
    timeout: int = 600,
    env: dict | None = None,
    *,
    env_passthrough: Sequence[str] = (),
    sandbox: bool | None = None,
    network: bool | None = None,
    memory_mb: int | None = None,
    max_procs: int | None = None,
    max_file_mb: int | None = None,
) -> subprocess.CompletedProcess:
    """Run a subprocess, capture output, never raise on non-zero exit or timeout.

    On timeout the child is killed and a ``CompletedProcess`` with return code
    124 (the conventional timeout code) and any partial output is returned rather
    than propagating ``TimeoutExpired`` — so one hanging tool degrades gracefully
    (callers see a non-zero run and can fall back) instead of aborting the whole
    phase. (#1060)

    A missing or non-executable binary is treated the same way: ``FileNotFoundError``
    (binary not on PATH) and other ``OSError`` (e.g. present but not executable)
    are caught and returned as a return-code-127 ``CompletedProcess`` — the
    conventional "command not found" code — so a stale/incorrect ``which`` guard
    can never abort the phase. (#1060)

    Decoding uses ``errors="replace"``. ``UnicodeDecodeError`` is not an
    ``OSError`` and not a ``TimeoutExpired``, so strict decoding let a single
    non-UTF-8 byte anywhere in a tool's output (a Latin-1 source line echoed
    back by solc, say) propagate straight out of the phase — breaking the
    never-crash degradation contract. Mirrors the ``errors="replace"``
    convention every file read in the phases already uses. (#3046)

    The child is bounded, not merely watched:

    * its environment is built by allowlist plus *env_passthrough*, so a tool
      that did not declare a credential never sees one (#2878);
    * the timeout kills the tool's whole process group, not just the direct
      child, so ``anvil``/fuzz workers are not orphaned into the next phase
      (#2884);
    * *memory_mb* / *max_procs* / *max_file_mb* (or the ``AUDIT_CORE_*``
      operator equivalents) cap an unbounded tool, and a kill under them is
      reported as a reason rather than an opaque signal (#2887). Where the host
      can limit real memory, a tool may use three quarters of the RAM unless
      told otherwise;
    * a command that executes the target's code is confined without being
      asked, has no network unless it is a fetch or a declared fork run, and
      never gets FFI; *sandbox* / *network* override the first two. The backend
      that applied is stamped on the result, ``none`` included, because
      unsandboxed ≠ isolated (#2875, AUDIT-203).
    """
    merged_env = child_env(env, passthrough=env_passthrough)
    cmd = confinement.without_ffi_flag(cmd)
    config = (confinement.foundry_config_without_ffi(cwd)
              if confinement.executes_target(cmd) else None)
    if config is not None:
        merged_env["FOUNDRY_CONFIG"] = str(config)
    if network is None:
        network = confinement.needs_network(cmd, env_passthrough)
    mem, procs, fsize = _limits(memory_mb, max_procs, max_file_mb)
    mem = mem or _default_memory_mb()
    overlays, ffi_refusal = confinement.other_ffi_switches(cmd, cwd)
    if "XDG_RUNTIME_DIR" not in merged_env:
        with tempfile.TemporaryDirectory(
                prefix="audit-core-cell-", ignore_cleanup_errors=True) as cell:
            return _run_in(
                build_hermetic_tool_env(Path(cell), merged_env), cmd, cwd, timeout,
                env_passthrough, sandbox, network, config, overlays, ffi_refusal,
                mem, procs, fsize)
    return _run_in(merged_env, cmd, cwd, timeout, env_passthrough, sandbox, network,
                   config, overlays, ffi_refusal, mem, procs, fsize)


def _run_in(
    merged_env: dict[str, str], cmd: list[str], cwd: Path, timeout: int,
    env_passthrough: Sequence[str], sandbox: bool | None, network: bool,
    config: Path | None, overlays: dict[Path, Path], ffi_refusal: str,
    mem: int | None, procs: int | None, fsize: int | None,
) -> subprocess.CompletedProcess:
    """The part of :func:`run` that needs the run's own runtime directory."""
    argv, sandbox_status = _sandboxed_argv(
        cmd, cwd, sandbox=sandbox, network=network, env=merged_env,
        passthrough=env_passthrough, read_only=[config] if config else [],
        overlays=overlays, memory_mb=mem, runtime_dir=Path(merged_env["XDG_RUNTIME_DIR"]),
    )
    if overlays and sandbox_status not in ("bwrap", "docker"):
        ffi_refusal = (f"{next(iter(overlays)).name} turns FFI on, and only bubblewrap or "
                       "Docker can hide that from the tool")
    if ffi_refusal and not sandbox_status.startswith("refused"):
        return _stamp(
            subprocess.CompletedProcess(cmd, returncode=SANDBOX_REFUSED_RC, stdout="",
                                        stderr=f"[runner] `{_name(cmd)}` refused: {ffi_refusal}"),
            sandbox=sandbox_status, skip_reason=f"refused: {ffi_refusal}")
    if sandbox_status != "none" and not network:
        # npx otherwise retries the registry until the timeout kills it.
        merged_env.setdefault("npm_config_offline", "true")
        merged_env.setdefault("FOUNDRY_OFFLINE", "true")
    if sandbox_status.startswith("refused"):
        reason = f"refused to run unsandboxed ({sandbox_status.removeprefix('refused: ')})"
        return _stamp(
            subprocess.CompletedProcess(
                cmd, returncode=SANDBOX_REFUSED_RC, stdout="",
                stderr=f"[runner] `{_name(cmd)}` {reason}",
            ),
            skip_reason=reason,
        )

    wrapper = _group_timeout_binary() if (cmd and timeout and timeout > 0) else ""
    if wrapper:
        # Bare integers (seconds): the suffix forms GNU accepts are not
        # portable to the busybox build the probe also admits. Never 0 — to
        # ``timeout`` that means "no deadline", i.e. no kill boundary at all.
        argv = [wrapper, "-k", str(KILL_GRACE), str(max(1, int(timeout))), *argv]
        wait: int | None = timeout + KILL_GRACE + _BACKSTOP_MARGIN
    else:
        wait = timeout

    # A container is not a child of the client, so Docker sets its limit itself.
    scoped = bool(mem and cmd and sandbox_status != "docker" and _memory_scope_usable())
    if scoped and mem:
        argv = [*_scope_argv(mem, merged_env), *argv]
        merged_env["XDG_RUNTIME_DIR"] = (
            _scope_runtime_dir or os.environ.get("XDG_RUNTIME_DIR", ""))
    spawn: dict = {}
    if os.name == "posix":
        # setsid gives the tool's descendants a process group of their own — the
        # boundary the timeout wrapper kills, and one a hostile tool cannot use
        # to signal the auditor's own group. (#2884)
        spawn["start_new_session"] = True
        if (mem and not scoped) or procs or fsize:
            spawn["preexec_fn"] = _resource_guard(None if scoped else mem, procs, fsize)

    try:
        with confinement.git_guard(cmd, cwd, confined=sandbox_status != "none"):
            proc = subprocess.run(
                argv,
                cwd=cwd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=wait,
                env=merged_env,
                **spawn,
            )
    except subprocess.TimeoutExpired as exc:
        def _text(v: object) -> str:
            if v is None:
                return ""
            return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)

        stderr = _text(exc.stderr)
        note = f"[runner] `{_name(cmd)}` timed out after {timeout}s"
        if not wrapper:
            # Honest about the boundary we could not enforce: without the
            # wrapper only the direct child is signalled. (#2884)
            note += " (descendants may survive: no process-group `timeout` on PATH)"
        return _stamp(
            subprocess.CompletedProcess(
                cmd, returncode=124, stdout=_text(exc.stdout),
                stderr=(stderr + "\n" + note) if stderr else note,
            ),
            sandbox=sandbox_status, skip_reason=f"timed out after {timeout}s",
        )
    except OSError as exc:
        note = f"[runner] `{_name(cmd)}` could not be executed: {exc}"
        return _stamp(
            subprocess.CompletedProcess(cmd, returncode=127, stdout="", stderr=note),
            sandbox=sandbox_status, skip_reason="could not be executed",
        )

    return _finish(proc, cmd, timeout, wrapper, sandbox_status, mem)


def _finish(
    proc: subprocess.CompletedProcess,
    cmd: list[str],
    timeout: int,
    wrapper: str,
    sandbox_status: str,
    memory_mb: int | None,
) -> subprocess.CompletedProcess:
    """Translate a wrapped run's outcome back into the runner's own vocabulary.

    The ``timeout`` wrapper reports its own exit codes: 124 when it killed the
    group, and 126/127 when *it* could not exec the tool. Both are folded back
    into the envelope :func:`run` documents — a 124 carries the same ``[runner]``
    timed-out note the un-wrapped path writes, and a wrapper-side exec failure
    reads as the runner's own "could not be executed" rather than a coreutils
    message about a binary the caller never invoked. (#2884)

    A child that died by signal is reported as such instead of surfacing as an
    opaque rc=-9 (or, through the wrapper, a bare 137). The memory ceiling is
    only *mentioned* when one was actually set: a signal death is stated as a
    signal death, never guessed to be an out-of-memory kill. (#2887)
    """
    rc = getattr(proc, "returncode", 0)
    stderr = getattr(proc, "stderr", "") or ""
    skip_reason = ""
    signal_num = _signal_death(rc, wrapper)

    if wrapper and rc in (126, 127) and not _resolvable(_name(cmd)):
        note = f"[runner] `{_name(cmd)}` could not be executed: {stderr.strip()}"
        return _stamp(
            subprocess.CompletedProcess(cmd, returncode=127, stdout="", stderr=note),
            sandbox=sandbox_status, skip_reason="could not be executed",
        )
    if wrapper and rc == 124:
        skip_reason = f"timed out after {timeout}s"
        note = (f"[runner] `{_name(cmd)}` timed out after {timeout}s"
                " (process group killed)")
        stderr = (stderr + "\n" + note) if stderr else note
        with contextlib.suppress(AttributeError, TypeError):
            proc.stderr = stderr
    elif signal_num:
        skip_reason = f"killed by signal {signal_num}"
        if memory_mb:
            skip_reason += f" under the {memory_mb} MiB memory ceiling"
        note = f"[runner] `{_name(cmd)}` {skip_reason}"
        with contextlib.suppress(AttributeError, TypeError):
            proc.stderr = (stderr + "\n" + note) if stderr else note

    return _stamp(proc, args=cmd, sandbox=sandbox_status, skip_reason=skip_reason)


def _signal_death(rc: object, wrapper: str) -> int:
    """The signal that killed the child, or 0 when it exited normally.

    A direct child reports a signal death as a negative return code. The
    process-group wrapper execs the tool, so it reports one the way every shell
    does — 128 + signal — which a tool could in principle also return by
    choosing to exit 137; the shell convention is the right reading of that
    range and the note says only what is known (which signal), never why.
    """
    if not isinstance(rc, int) or isinstance(rc, bool):
        return 0
    if rc < 0:
        return -rc
    if wrapper and 128 < rc <= 192:
        return rc - 128
    return 0


def _resolvable(binary: str) -> bool:
    """Whether *binary* names something this host could actually exec."""
    if not binary:
        return False
    if os.sep in binary:
        return Path(binary).exists()
    return shutil.which(binary) is not None


def save_raw(output_dir: Path | None, name: str, content: str | None) -> None:
    """Persist raw tool output to <output_dir>/raw/<name>.txt.

    The write is pinned to UTF-8. Without an explicit ``encoding=``,
    ``write_text`` encodes with ``locale.getpreferredencoding(False)``, so on a
    host whose locale is not UTF-8 — an ISO-8859-1 ``LANG``, a non-UTF-8 Windows
    codepage, or ``PYTHONCOERCECLOCALE=0`` defeating PEP 538's C-locale
    coercion — a single em-dash in a README or in a tool's captured output
    raised ``UnicodeEncodeError``. This is called by 21 of the 28 p1 modules
    right after a tool run or a source read, and the exception is not a
    ``skippedReason`` degradation: it propagated out and aborted the phase with
    no artifact written. The sibling JSON write hid the bug because
    ``json.dumps`` defaults to ``ensure_ascii=True``. ``errors="replace"``
    mirrors the decode convention :func:`run` already uses (#3046), so a lone
    surrogate degrades to a replacement character rather than taking the phase
    down the same way. (#3232)
    """
    if output_dir is None or not content:
        return
    raw_dir = output_dir / RAW_DIR_NAME
    raw_dir.mkdir(parents=True, exist_ok=True)
    write_text(raw_dir / f"{name}.txt", content, encoding="utf-8", errors="replace")


def which(name: str) -> bool:
    """Check whether a binary is on PATH."""
    return shutil.which(name) is not None


# ── slither / crytic-compile invocation flags (#3302) ───────────────────────

#: Where crytic-compile's framework platforms write and re-read the
#: standard-json build info they parse, paired with the ``--compile-force-
#: framework`` name of the platform that owns each: hardhat
#: ``artifacts/build-info``, foundry ``<out>/build-info`` (``out`` unless
#: ``foundry.toml`` renames it).
_BUILD_INFO_PLATFORMS = (
    ("artifacts/build-info", "hardhat"),
    ("out/build-info", "foundry"),
)

#: Kept for callers that only need the directories.
_BUILD_INFO_DIRS = tuple(d for d, _ in _BUILD_INFO_PLATFORMS)

#: Directories never worth walking when dating a project's Solidity sources.
_MTIME_SKIP_DIRS = frozenset({
    "node_modules", ".git", "out", "artifacts", "cache", "target",
    "audit-output", "forge-out",
})

#: Set to force a full recompile — drops ``--ignore-compile`` even when the
#: build artifacts look current. The escape hatch for a build whose freshness
#: mtimes cannot express (a changed remapping, a bumped solc, a dirty submodule).
SLITHER_FORCE_COMPILE_VAR = "AUDIT_CORE_SLITHER_FORCE_COMPILE"


def invalidate_build_info(repo: Path | str) -> list[str]:
    """Delete *repo*'s build-info so the next slither run recompiles. (#3474)

    A coverage run is the one build whose staleness mtimes cannot express.
    ``solidity-coverage`` instruments every ``.sol`` in place, compiles, then
    restores the originals -- so what survives is an ``artifacts/`` + ``cache/``
    whose source maps describe the *instrumented* text, which is longer than
    what is now on disk. The artifacts are NEWER than the sources, so
    :func:`current_build_info_platform` reads them as maximally fresh, passes
    ``--ignore-compile``, and crytic-compile hands slither an offset past the
    end of the real file::

        InvalidCompilation: Source map for 'contracts/ITempusPool.sol' falls
        outside the cached source.

    p1 runs coverage and p3 runs slither, so this is the ordinary pipeline
    order: on the reported target slither contributed 0 of the phase's findings
    while 73 other detectors reported normally, and only a `degradedTools` row
    distinguished it from a clean pass.

    Deleting the build info rather than setting a force-compile env var,
    because the wrong artifacts are wrong for every consumer and every later
    process, not only for the slither call that happens to look next.

    Returns the directories removed, for the caller to log.
    """
    repo = Path(repo)
    removed: list[str] = []
    for directory in _BUILD_INFO_DIRS:
        target = repo / directory
        if not target.is_dir():
            continue
        try:
            shutil.rmtree(target)
        except OSError:
            continue
        removed.append(directory)
    return removed


def _newest_mtime(paths: Iterable[Path]) -> float:
    """Newest mtime among *paths*, or ``0.0`` when there are none/unreadable."""
    newest = 0.0
    for p in paths:
        try:
            newest = max(newest, p.stat().st_mtime)
        except OSError:
            continue
    return newest


def _newest_sol_mtime(repo: Path) -> float:
    """Newest ``.sol`` mtime under *repo*, or ``0.0`` when there are none."""
    sources: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in _MTIME_SKIP_DIRS]
        sources.extend(
            Path(dirpath) / n for n in filenames if n.endswith(".sol")
        )
    return _newest_mtime(sources) if sources else 0.0


#: A build-info file at least this big must carry an ``input``/``output``
#: payload — a metadata stub cannot reach it — so it is accepted without being
#: parsed. Reading a 46 MB standard-json blob to check three keys is not worth
#: it when the pipeline drives slither 13 times per run.
_BUILD_INFO_LARGE_BYTES = 1_000_000

#: What crytic-compile reads out of a build-info file (``hardhat.py``): the
#: compiler version, the standard-json input, and the output — the last either
#: inline or, in the v3 layout, from a sibling ``<id>.output.json``.
_BUILD_INFO_REQUIRED_KEYS = ("input", "solcVersion")


def _build_info_file_usable(path: Path) -> bool:
    """Whether crytic-compile can parse one build-info file.

    ``forge`` writes two shapes into ``out/build-info``: a full standard-json
    record, and a small metadata stub holding only ``id``/``language``/
    ``source_id_to_path`` for a cached or incremental build. crytic-compile
    iterates over **every** non-``.output.json`` file in the directory and
    indexes each one's ``output``/``input``/``solcVersion``, so a single stub
    aborts the whole parse — and it aborts it with a ``FileNotFoundError`` for
    the ``.output.json`` it falls back to, which reads like a missing file
    rather than an unusable one. (#3311)
    """
    if path.with_suffix(".output.json").is_file():
        return True  # v3 layout: the output lives beside the input
    try:
        if path.stat().st_size >= _BUILD_INFO_LARGE_BYTES:
            return True
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and "output" in data and all(
        k in data for k in _BUILD_INFO_REQUIRED_KEYS
    )


#: How many sources to length-check per build-info file. The instrumentation is
#: applied to every file in the project, so a handful is as conclusive as all of
#: them and keeps the check cheap enough to run before every slither call.
_INSTRUMENTATION_PROBE_SOURCES = 12

#: How Hardhat 3 spells a build-info source id. Hardhat 2 and forge write the
#: project-relative path (``contracts/Vault.sol``); Hardhat 3 writes a *source
#: name* whose first segment is the root it resolved from — ``project/`` for
#: the package's own files, ``npm/<pkg>@<version>/`` for a dependency. Only the
#: ``project/`` half can be resolved back to disk, and it is the only half that
#: matters here: instrumentation rewrites the package's own sources. (#3776)
_HARDHAT3_PROJECT_ROOT = "project/"


def build_info_source_path(repo: Path, rel: str) -> Path:
    """Where a build-info source id *rel* lives under *repo*. Pure.

    A Hardhat 3 id is stripped of its ``project/`` source-name root; anything
    else is already a project-relative path and is returned as one. A ``npm/``
    id resolves nowhere and is left to fail the caller's existence check, which
    is correct — a dependency's copy is not what we are dating. (#3776)
    """
    if rel.startswith(_HARDHAT3_PROJECT_ROOT):
        rel = rel[len(_HARDHAT3_PROJECT_ROOT):]
    return repo / rel


def build_info_is_instrumented(repo: Path | str) -> str:
    """The first source whose build-info length disagrees with disk, or ``""``.

    The **semantic** freshness check, and the one that catches the whole class.
    Enumerating the producers that run coverage does not hold: the reported
    poisoning recurred inside a single run from a second producer (p1
    ``hardhat_coverage``, then p3 ``coverage_analysis``), and any future caller
    of ``solidity-coverage`` reintroduces it. (#3474)

    ``solidity-coverage`` injects ``c_0x…`` probes into every ``.sol``, compiles,
    and restores the originals -- so the surviving build-info records a source
    LONGER than the file now on disk (11,716 vs 11,662 bytes on the reported
    target). Mtimes cannot see this: the artifacts are newer than the sources,
    so they look maximally fresh while describing text that no longer exists,
    and crytic-compile hands slither an offset past the end of the file.

    Comparing the recorded source length against the file is exact, cheap, and
    independent of which tool did the instrumenting.
    """
    repo = Path(repo)
    for directory, _ in _BUILD_INFO_PLATFORMS:
        for path in _build_info_files(repo / directory):
            mismatch = _instrumented_source(repo, path)
            if mismatch:
                return mismatch
    return ""


def _instrumented_source(repo: Path, build_info: Path) -> str:
    """The first source in *build_info* whose length disagrees with disk."""
    try:
        data = json.loads(build_info.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return ""
    sources = data.get("input", {}).get("sources") if isinstance(data, dict) else None
    if not isinstance(sources, dict):
        return ""
    checked = 0
    for rel, entry in sources.items():
        if checked >= _INSTRUMENTATION_PROBE_SOURCES:
            break
        content = entry.get("content") if isinstance(entry, dict) else None
        if not isinstance(content, str):
            continue
        # Not `repo / rel`: on Hardhat 3 EVERY id carries a source-name root
        # (`project/contracts/Vault.sol`), so the naive join resolved nothing,
        # `checked` never left 0, and the guard returned "not instrumented" for
        # every Hardhat 3 project — instrumented or not. A coverage-poisoned
        # build then kept `--ignore-compile`, and crytic-compile died on the
        # synthetic `__NomicFoundationCoverage-<uuid>.sol` source that has no
        # file behind it, so slither analysed nothing on that root. (#3776)
        path = build_info_source_path(repo, rel)
        try:
            on_disk = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            # Absent from disk is not evidence of instrumentation: a build-info
            # legitimately records dependency sources resolved from elsewhere.
            continue
        checked += 1
        if len(content) != len(on_disk):
            return str(rel)
    return ""


def build_info_input_files(directory: Path) -> list[Path]:
    """The build-info files in *directory* that carry ``solcVersion``/``input``.

    Hardhat 3 and forge both split one compilation job across two siblings:
    ``<id>.json`` holds the standard-json *input* plus ``solcVersion``, and
    ``<id>.output.json`` holds the compiler output and neither of those keys.
    Both match ``*.json``, so a consumer that globs the directory sees twice
    the files it should and half of them parse to nothing — which is invisible
    until the caller also caps how many it reads, at which point the cap is
    spent on sidecars and the real compilation jobs are never reached.

    Public because this predicate was living only inside the slither path while
    the p1 producers each re-globbed the directory raw.
    """
    return sorted(
        p for p in directory.glob("*.json")
        if not p.name.endswith(".output.json")
    )


def _build_info_files(directory: Path) -> list[Path]:
    """The build-info files crytic-compile would try to parse in *directory*."""
    return build_info_input_files(directory)


def current_build_info_platform(repo: Path | str) -> str | None:
    """The crytic-compile platform whose build info is current, or ``None``.

    Returns the ``--compile-force-framework`` name of the platform holding
    build artifacts that are both **parseable** and at least as new as *repo*'s
    newest ``.sol``. When several qualify the newest wins, because that is the
    build a fresh compile would have produced.

    Which platform this is matters as much as whether one exists. crytic-compile
    picks a framework by *marker file* and fixed priority (foundry over hardhat
    over truffle), not by which one actually has parseable artifacts — so a repo
    carrying several markers gets a framework chosen for it, and with
    ``--ignore-compile`` slither then reads that framework's build directory.
    Add a ``foundry.toml`` to a hardhat project whose ``artifacts/build-info``
    is the only real build (which is what the p5/p6 Foundry harness does to its
    own target) and slither dies on the missing ``out/build-info/*.output.json``.
    Pinning the framework to the artifacts we validated keeps the freshness
    check and the compile path talking about the same build. (#3311)
    """
    repo = Path(repo)
    newest_src = _newest_sol_mtime(repo)
    # No sources at all is not evidence of a current build.
    if not newest_src:
        return None
    best: tuple[float, str] | None = None
    for directory, platform in _BUILD_INFO_PLATFORMS:
        files = _build_info_files(repo / directory)
        if not files or not all(_build_info_file_usable(f) for f in files):
            continue
        stamp = _newest_mtime(files)
        if stamp and newest_src <= stamp and (best is None or stamp > best[0]):
            best = (stamp, platform)
    return best[1] if best else None


def _build_info_is_current(repo: Path | str) -> bool:
    """Whether *repo* holds build artifacts at least as new as its sources."""
    return current_build_info_platform(repo) is not None


def slither_compile_flags(repo: Path | str) -> list[str]:
    """Compile-control flags every project-mode ``slither`` invocation must carry.

    ``--skip-clean`` is unconditional. Before compiling, crytic-compile calls
    the platform's ``clean()`` (``crytic_compile.py``, gated only on
    ``skip_clean``/``ignore_compile``), and hardhat's implementation runs
    ``npx hardhat clean`` **and then** ``npx hardhat clean --global`` — which
    empties the shared ``~/.cache/hardhat-nodejs/compilers`` solc download
    cache. The immediately following ``compile --force`` must then re-download
    solc, so offline, rate-limited, or on a pragma with no fetchable build it
    fails and slither exits having analysed nothing. The run is recorded as an
    error, but its *zero findings* still flow into ``static-analysis.json`` and
    read there as coverage. Nothing is bought by the clean: ``--force``
    rebuilds regardless. Worse, the damage is global rather than per-target —
    one scan degrades every later run on the host. (#3302)

    ``--ignore-compile`` is added only when the project already holds build
    artifacts at least as new as its newest ``.sol`` — a pipeline drives
    slither 13 times across p1/p3/p4, and without this each invocation runs a
    fresh ``compile --force``. It is deliberately withheld when the artifacts
    are stale or absent, because analysing an out-of-date build would trade
    this failure for a quieter one: findings that describe code that is no
    longer there. Override with ``AUDIT_CORE_SLITHER_FORCE_COMPILE=1``.

    ``--compile-force-framework`` rides along with ``--ignore-compile``, naming
    the platform whose build info was just validated. Skipping the compile means
    trusting *some* framework's build directory, and letting crytic-compile pick
    that framework by marker-file priority while we picked the artifacts by
    mtime let the two disagree — see :func:`current_build_info_platform`. (#3311)
    """
    flags = ["--skip-clean"]
    if _flag(SLITHER_FORCE_COMPILE_VAR):
        return flags
    # Semantic staleness, which mtimes cannot express: a build cache left behind
    # by a coverage run describes instrumented sources that are longer than the
    # files now on disk. Checked here rather than fixed in each coverage
    # producer, because the poisoning recurred inside one run from a second
    # producer and any future caller reintroduces it. (#3474)
    instrumented = build_info_is_instrumented(repo)
    if instrumented:
        log("slither", (
            f"build cache records a different {instrumented} than the one on "
            f"disk (a coverage run instrumented it), so recompiling rather "
            f"than trusting it"
        ))
        invalidate_build_info(repo)
        return flags
    platform = current_build_info_platform(repo)
    if platform:
        flags += ["--ignore-compile", "--compile-force-framework", platform]
    return flags


# ── echidna / medusa: getting past crytic-compile (#3433) ───────────────────

#: The compiler driver both fuzz engines shell out to, and neither ships. On a
#: stock install it exists only inside the slither-analyzer venv, so
#: ``which("echidna")`` says the p5 fuzz lane is ready and every campaign then
#: dies at compile time. :data:`tools_report.TOOLS` registers it as a real
#: dependency of both engines so the ✓/✗ table stops lying about it.
CRYTIC_COMPILE = "crytic-compile"

#: What ``--compile-force-framework solc`` needs alongside it: compiling the
#: sources directly drops the project's own optimizer settings, and an engine
#: that dies on ``Contract code size exceeds 24576 bytes`` is as unusable as one
#: that cannot find the contract at all.
CRYTIC_SOLC_ARGS = "--optimize --optimize-runs 1"


def crytic_solc_version(repo: Path | str) -> str:
    """The version to hand ``--solc-solcs-select``, or ``""`` when none fits.

    Only a version that is actually installed is named: ``solc-solcs-select``
    with an absent version fails the compile outright, which trades one dead
    engine for another. (#3433)
    """
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        _project_solc_pin,
    )
    from audit_core.phases.p5_dynamic_analysis.smtchecker import pragma_allows

    installed = installed_solc_versions()
    if not installed:
        return ""
    pin = _project_solc_pin(Path(repo))
    if pin:
        try:
            parts = tuple(int(x) for x in pin.split("."))
        except ValueError:
            parts = ()
        if parts in installed:
            return pin
    from audit_core.foundry_env import target_pragma

    constraint = target_pragma(Path(repo))
    for cand in installed:  # newest first
        if pragma_allows(constraint, cand):
            return ".".join(str(part) for part in cand)
    return ""


def crytic_compile_args(repo: Path | str) -> list[str]:
    """crytic-compile arguments that make ``echidna`` / ``medusa`` usable.

    On a Foundry target, crytic-compile auto-detects ``foundry.toml`` and drives
    the framework backend, which is fatal twice over:

    * it builds with ``--skip <test dir>``, and a generated fuzz harness lives
      *in* the test dir, so the engine compiles the project without the very
      contract it was asked to fuzz and exits ``contract "X" not found``;
    * it runs ``forge clean`` first, which wipes the build cache of the Foundry
      invariant campaign running in the same phase. The two p5 fuzz lanes
      actively destroy each other's work, and neither says so.

    ``--compile-force-framework solc`` compiles the sources directly instead,
    which is what makes either engine usable on a Foundry target. Forced only
    when there IS a ``foundry.toml`` — on a Hardhat or plain-solc target the
    framework backend is fine and overriding it would lose the remappings.
    Empty means "leave crytic-compile alone". (#3433)
    """
    repo = Path(repo)
    if not (repo / "foundry.toml").is_file():
        return []
    args = ["--compile-force-framework", "solc"]
    version = crytic_solc_version(repo)
    # `--solc-solcs-select` is a solc-select front-end; without solc-select on
    # PATH the flag is an error rather than a preference.
    if version and which("solc-select"):
        args += ["--solc-solcs-select", version]
    return args


def crytic_engine_flags(repo: Path | str) -> list[str]:
    """The full crytic-compile argument list, for a caller that passes it whole.

    This is medusa's shape: its ``compilation.platformConfig.args`` is handed to
    crytic-compile verbatim, so ``--solc-args`` belongs in the same list. (#3433)
    """
    args = crytic_compile_args(repo)
    return (args + ["--solc-args", CRYTIC_SOLC_ARGS]) if args else []


def echidna_compile_flags(repo: Path | str) -> list[str]:
    """The echidna CLI form of :func:`crytic_compile_args`.

    echidna owns ``--solc-args`` itself and forwards everything else to
    crytic-compile through ``--crytic-args``, so the arguments cannot simply be
    appended the way medusa's config list can. (#3433)
    """
    args = crytic_compile_args(repo)
    if not args:
        return []
    return ["--crytic-args", " ".join(args), "--solc-args", CRYTIC_SOLC_ARGS]


# ── where a generated harness has to live (#3313) ───────────────────────────

#: Subdirectory of the project's Foundry test root that audit-core writes into.
AUDIT_CORE_TEST_SUBDIR = "audit-core"


def foundry_test_dir(repo: Path | str) -> Path:
    """The directory ``forge test`` actually collects from, under *repo*.

    Six p5 producers hardcoded ``test/``, which is wrong whenever
    ``foundry.toml`` says otherwise — and wrong in a way that hides: the harness
    still *compiles* (``forge build`` reaches every source), so a build check
    passes while ``forge test`` never collects it. The symptom was known and
    guarded (#2261 records "forge executed no tests (nothing matched the
    invariant suite path)" instead of a false pass) but the cause was not fixed.
    The reference target sets ``test = "test-foundry"``.

    Keyed on the active profile like :func:`_foundry_evm_version`, so a
    ``[profile.ci]`` block cannot answer for ``default``.
    """
    repo = Path(repo)
    toml = repo / "foundry.toml"
    if not toml.is_file():
        return repo / "test"
    try:
        import tomllib

        data = tomllib.loads(toml.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, ImportError):
        return repo / "test"
    profile = os.environ.get("FOUNDRY_PROFILE", "").strip() or "default"
    profiles = data.get("profile") if isinstance(data, dict) else None
    if isinstance(profiles, dict):
        for name in (profile, "default"):
            section = profiles.get(name)
            if isinstance(section, dict) and isinstance(section.get("test"), str):
                return repo / section["test"]
    return repo / "test"


def foundry_source_roots(repo: Path | str) -> tuple[Path, ...]:
    """The directories ``forge build`` compiles as sources, under *repo*.

    The profile's ``src`` plus its ``libs``, defaulting to Foundry's own
    ``src`` / ``lib``, and filtered to the ones that exist — an absent root
    would otherwise let a caller conclude that NOTHING is in the build.

    A generator that imports a contract by relative path has to know this: a
    ``.sol`` file outside these roots is not part of the compilation, so its own
    imports resolve under no remapping context. A target staged as several
    independent verified-source trees routinely carries the same contract twice
    — once in the pristine explorer dump, once in the buildable harness — and
    importing the pristine copy produces ``Source "@openzeppelin/…" not found``
    however correct the harness is. (#3737)

    Empty when there is no ``foundry.toml`` or none of the roots exists, which
    is what leaves a non-Foundry target's resolution exactly as it was.
    """
    repo = Path(repo)
    toml = repo / "foundry.toml"
    if not toml.is_file():
        return ()
    try:
        import tomllib

        data = tomllib.loads(toml.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, ImportError):
        return ()
    profile = os.environ.get("FOUNDRY_PROFILE", "").strip() or "default"
    section: dict = {}
    profiles = data.get("profile") if isinstance(data, dict) else None
    if isinstance(profiles, dict):
        for name in (profile, "default"):
            candidate = profiles.get(name)
            if isinstance(candidate, dict):
                section = candidate
                break
    names: list[str] = []
    src = section.get("src")
    names.append(src if isinstance(src, str) and src else "src")
    libs = section.get("libs")
    if isinstance(libs, list):
        names += [x for x in libs if isinstance(x, str) and x]
    else:
        names.append("lib")
    out: list[Path] = []
    for name in dict.fromkeys(names):
        root = repo / name
        if root.is_dir() and root not in out:
            out.append(root)
    return tuple(out)


def audit_core_test_dir(repo: Path | str) -> Path:
    """Where audit-core writes generated harnesses for *repo*."""
    return foundry_test_dir(repo) / AUDIT_CORE_TEST_SUBDIR


def audit_core_test_rel(repo: Path | str, *parts: str) -> str:
    """A repo-relative POSIX path under the generated-harness directory.

    Producers record this in their manifests and pass it to
    ``forge test --match-path``, so it has to agree with where the file was
    actually written.
    """
    root = Path(audit_core_test_dir(repo))
    rel = root.relative_to(Path(repo)) if root.is_absolute() else root
    return "/".join((rel.as_posix(), *parts)) if parts else rel.as_posix()


# ── isolating third-party slither detectors (#3311) ─────────────────────────

#: Name prefixes of slither detectors that come from a *plugin* rather than
#: slither itself. slitherin (``pess-``) is the one audit-core installs; each
#: gets its own dedicated run, so the general run does not need them.
SLITHER_PLUGIN_PREFIXES = ("pess-",)


@lru_cache(maxsize=1)
def slither_plugin_detectors() -> tuple[str, ...]:
    """Third-party slither detector names registered on this host.

    Enumerated from ``slither --list-detectors-json`` rather than hardcoded, so
    the set tracks whatever version of the plugin is installed. Any failure to
    list yields ``()``: excluding nothing is the safe default, since the cost is
    the pre-existing behaviour rather than a silently narrowed run.
    """
    if not which("slither"):
        return ()
    # Listing detectors needs no project, so run it somewhere neutral rather
    # than in a target whose config could influence the load.
    proc = run(["slither", "--list-detectors-json"], cwd=Path.home(), timeout=120)
    if proc.returncode != 0:
        return ()
    try:
        listed = json.loads(proc.stdout or "")
    except ValueError:
        return ()
    if not isinstance(listed, list):
        return ()
    return tuple(sorted({
        name
        for entry in listed
        if isinstance(entry, dict)
        and isinstance(name := entry.get("check"), str)
        and name.startswith(SLITHER_PLUGIN_PREFIXES)
    }))


def slither_detector_exclusions() -> list[str]:
    """``--exclude`` args keeping plugin detectors out of a general slither run.

    slither loads plugin detectors through entry points, so merely having
    slitherin installed makes a bare ``slither .`` run them — and an exception
    inside **one** third-party detector propagates out of the detector loop and
    aborts the entire analysis. The 101 builtin detectors that already ran
    produce nothing, slither exits non-zero, and the phase records zero
    findings for a codebase it did in fact analyse. Observed with slitherin's
    ``pess-nft-approve-warning`` raising ``TypeError: 'LibraryCall' object is
    not subscriptable`` on a healthy target, which cost a whole run's worth of
    slither coverage.

    The plugin detectors are not lost: :func:`run_slitherin` runs them under
    their own record, where a crash degrades that run alone. (#3311)
    """
    plugins = slither_plugin_detectors()
    return ["--exclude", ",".join(plugins)] if plugins else []


def run_slither_json(
    cmd: list[str],
    repo: Path,
    *,
    output_dir: Path | None,
    raw_name: str,
    timeout: int = 600,
) -> tuple[subprocess.CompletedProcess, str]:
    """Run a slither command that emits JSON, returning ``(result, json_text)``.

    *cmd* must not already carry ``--json``: this appends it, pointed at a
    temporary file rather than at ``-``.

    ``--json -`` cost a whole analyzer's coverage and left nothing to debug it
    with. Writing the report to stdout makes slither treat stdout as a data
    channel, so it routes its own diagnostics into the JSON document it is
    assembling — and when it dies *before* that document exists (a
    crytic-compile failure, a detector raising), the process exits non-zero with
    **both streams empty**. The wrapper stored ``error: ""`` and ``save_raw``
    wrote a 1-byte file holding just the newline joining two empty strings.

    With the report in a file, stderr stays a diagnostic channel and the
    traceback survives into the artefact and the raw capture. The raw capture
    keeps stdout, stderr *and* the JSON, so a parse regression can still be
    diagnosed after the fact. (#3311)
    """
    result, raw_json = _slither_once(cmd, repo, timeout)

    # A stale-cache failure is recoverable, and the message says so precisely.
    # `invalidate_build_info` stops audit-core's OWN coverage runs poisoning the
    # cache (#3474), but a target can arrive with one already poisoned -- the
    # operator ran `npx hardhat coverage` before handing it over, or a previous
    # audit-core version left it. Retrying blind would be wrong; retrying on
    # this exact signature is not, because it names the cause.
    # `getattr`, not `result.returncode`: `run` is monkeypatched in several
    # callers' tests with a stand-in that carries only the streams, and a
    # recovery path must never be the thing that raises.
    retry = stale_cache_retry_argv(cmd, repo, result)
    if retry is not None:
        result, raw_json = _slither_once(retry, repo, timeout)
        cmd = retry

    # A third-party detector that raises takes the whole detector loop with it,
    # including the 101 builtins that had already run. `slither_detector_exclusions`
    # (#3311) keeps the plugins out of the general run, but it depends on
    # `--list-detectors-json` succeeding and on the plugin naming its detectors
    # with a known prefix, and it demonstrably still lets one through: one
    # slitherin detector raising `TypeError: 'LibraryCall' object is not
    # subscriptable` cost a run that, re-run with an explicit builtin `--detect`
    # list, produced 125 findings. A plugin is a moving dependency and any of its
    # detectors can fail on any future target, so the recovery belongs here
    # rather than in the exclusion list. Cost: one detector, never the other 101.
    # (#3517)
    crashed = _crashed_detector(result)
    if crashed and not _has_detect_flag(cmd):
        builtins = slither_builtin_detectors()
        if builtins:
            log("slither", (
                f"detector '{crashed}' raised and aborted the run; retrying "
                f"with the {len(builtins)} builtin detectors only"
            ))
            retry = cmd + ["--detect", ",".join(builtins)]
            result, raw_json = _slither_once(retry, repo, timeout)
            cmd = retry
            _stamp_plugin_drop(result, crashed)

    save_raw(output_dir, raw_name, "\n".join((
        result.stdout or "",
        "--- stderr ---",
        result.stderr or "",
        "--- json ---",
        raw_json,
    )))
    return result, raw_json


def _slither_once(
    cmd: list[str], repo: Path, timeout: int,
) -> tuple[subprocess.CompletedProcess, str]:
    with tempfile.TemporaryDirectory(prefix="audit-core-slither-") as tmp:
        report = Path(tmp) / "slither.json"
        result = run(cmd + ["--json", str(report)], cwd=repo, timeout=timeout)
        try:
            raw_json = report.read_text(encoding="utf-8", errors="replace")
        except OSError:
            raw_json = ""
    return result, raw_json


#: The detector name in slither's own traceback frame. slither loads each
#: detector from ``<package>/detectors/<name>.py``, so the failing module names
#: the failing detector even when the exception itself does not.
_DETECTOR_FRAME_RE = re.compile(
    r'File "[^"]*?/([\w.-]+)/detectors/([\w]+)\.py"')

#: The traceback marker. A slither run that exits non-zero with no traceback
#: died for some other reason (a compile failure), and re-running it with a
#: narrower detector list would not help.
_TRACEBACK_RE = re.compile(r"^Traceback \(most recent call last\)", re.MULTILINE)


def _crashed_detector(result: object) -> str:
    """The plugin detector whose exception aborted the run, or ``""``. (#3517)"""
    # Newline-joined: the traceback marker is line-anchored, and a space join
    # put the second stream's first line mid-line where ^ cannot match.
    blob = "\n".join(
        str(getattr(result, name, "") or "") for name in ("stdout", "stderr")
    )
    if getattr(result, "returncode", 0) == 0 or not _TRACEBACK_RE.search(blob):
        return ""
    hits = _DETECTOR_FRAME_RE.findall(blob)
    for package, module in hits:
        if package != "slither":       # a PLUGIN's detectors directory
            return f"{package}/{module}"
    return ""


def _has_detect_flag(cmd: list[str]) -> bool:
    return "--detect" in cmd


@lru_cache(maxsize=1)
def slither_builtin_detectors() -> tuple[str, ...]:
    """slither's OWN detector names — every one that is not from a plugin.

    The explicit ``--detect`` list is what makes the recovery in
    :func:`run_slither_json` deterministic: naming the builtins is the only way
    to guarantee no plugin detector is loaded, whatever prefix it uses. (#3517)
    """
    if not which("slither"):
        return ()
    proc = run(["slither", "--list-detectors-json"], cwd=Path.home(), timeout=120)
    if proc.returncode != 0:
        return ()
    try:
        listed = json.loads(proc.stdout or "")
    except ValueError:
        return ()
    if not isinstance(listed, list):
        return ()
    return tuple(sorted({
        name
        for entry in listed
        if isinstance(entry, dict)
        and isinstance(name := entry.get("check"), str)
        and not name.startswith(SLITHER_PLUGIN_PREFIXES)
    }))


#: Appended to a recovered run's stderr so the wrapper's `_run_meta` records the
#: narrowed coverage rather than reporting the retry as an ordinary clean run.
PLUGIN_DROPPED_NOTE = (
    "audit-core: the slitherin plugin detector set was DROPPED for this run "
    "because one of its detectors raised and aborted slither's whole detector "
    "loop. The builtin detectors below did run. The plugin detectors are "
    "UNDECIDED for this target, not clean"
)


def _stamp_plugin_drop(result: object, detector: str) -> None:
    """Record the dropped plugin set on *result*'s stderr. (#3517)"""
    note = f"{PLUGIN_DROPPED_NOTE} (the detector that raised: {detector})."
    try:
        result.stderr = f"{getattr(result, 'stderr', '') or ''}\n{note}"  # type: ignore[attr-defined]
    except (AttributeError, TypeError):
        pass


#: crytic-compile's own wording when a cached source map outruns the file it
#: claims to describe. Matched on the message rather than the exception type
#: because it reaches us as subprocess output, not as a Python exception.
_STALE_CACHE_RE = re.compile(
    r"falls outside the cached source|InvalidCompilation", re.IGNORECASE)


def _is_stale_cache_failure(result: object) -> bool:
    """Whether a slither run died because its build cache is stale. (#3474)"""
    blob = " ".join(
        str(getattr(result, stream, "") or "") for stream in ("stdout", "stderr")
    )
    return bool(_STALE_CACHE_RE.search(blob))


def stale_cache_retry_argv(
    cmd: list[str], repo: Path | str, result: object,
) -> list[str] | None:
    """The argv that retries *cmd* on a dropped build cache, or ``None``.

    Returns ``None`` when *result* is not a stale-cache failure, so a caller is
    one ``if`` away from the recovery. Dropping the poisoned cache is a side
    effect and happens here, because a retry that keeps ``--ignore-compile``
    would read the same broken build again.

    Public, and factored out of :func:`run_slither_json`, because the recovery
    lived only on the ``--json`` path: a caller that shells slither for a
    *printer* (``--print data-dependency``) got no retry at all. In one run
    that difference was ``slither`` reporting 9 of 9 project roots analysed
    while ``taint_scan``, over the same tree at the same minute, reported 3 of
    11 — the six roots the JSON path silently recovered were six roots the
    taint path silently lost. (#3776)
    """
    # `getattr`, not `result.returncode`: `run` is monkeypatched in several
    # callers' tests with a stand-in that carries only the streams, and a
    # recovery path must never be the thing that raises.
    if getattr(result, "returncode", 0) == 0 or not _is_stale_cache_failure(result):
        return None
    dropped = invalidate_build_info(repo)
    log("slither", (
        f"build cache describes sources that are no longer on disk "
        f"(dropped {', '.join(dropped) or 'nothing'}); recompiling and "
        f"retrying once"
    ))
    # Without the flags the freshness check produced, so the retry compiles.
    return _drop_force_framework([a for a in cmd if a != "--ignore-compile"])


def _drop_force_framework(cmd: list[str]) -> list[str]:
    """*cmd* without ``--compile-force-framework <name>``.

    It only ever rides along with ``--ignore-compile`` (see
    :func:`slither_compile_flags`), so dropping one without the other would pin
    the retry to a framework chosen for a build that no longer exists.
    """
    out: list[str] = []
    skip = False
    for arg in cmd:
        if skip:
            skip = False
            continue
        if arg == "--compile-force-framework":
            skip = True
            continue
        out.append(arg)
    return out


# ── diagnosing a failed run that said nothing (#3311) ───────────────────────

#: Return codes :func:`run` synthesises, mapped to what each one means. A tool
#: never emits these itself, so they explain a failure no stream can.
_SYNTHETIC_RC = {
    124: "timed out and was killed",
    127: "not found on PATH, or present but not executable",
    SANDBOX_REFUSED_RC: "refused to run unsandboxed",
}


#: A line that reads like a failure rather than progress. Deliberately broad —
#: the alternative is capturing a build log and calling it a diagnostic — and
#: only ever used to *rank* lines within a stream that already exists. (#3414)
_DIAGNOSTIC_LINE_RE = re.compile(
    r"(?i)\b(error|errors|exception|traceback|panicked|panic|fatal|abort"
    r"|assertion|no such option|usage:|not found|denied|refused|invalid"
    r"|cannot|could not|unable to|failed)\b"
)


def _fit_lines(lines: list[str], budget: int) -> str:
    """Join *lines* within *budget* chars, dropping whole lines from the FRONT.

    A line that alone exceeds the budget is truncated from its right and marked,
    so the identifying head of the message always survives. Pure. (#3578)
    """
    kept: list[str] = []
    used = 0
    for line in reversed(lines):
        cost = len(line) + (1 if kept else 0)
        if used + cost > budget:
            if kept:
                break
            return line[:max(budget - 1, 1)] + "…"
        kept.append(line)
        used += cost
    return "\n".join(reversed(kept))


def describe_process_failure(
    result: object, *, raw_name: str = "", tail: int = 200
) -> str:
    """A non-empty explanation of why a process failed.

    A failed run must never be recorded with an empty diagnostic. Reading the
    reason straight off ``stderr`` assumed a failing tool always says something
    there, and slither under ``--json -`` does not: it routes its diagnostics
    into the JSON payload it is building, so a crash before that payload exists
    exits non-zero with **both streams empty**. The wrapper stored ``error: ""``,
    ``save_raw`` wrote a 1-byte file holding just the newline joining two empty
    strings, and a dead analyzer's zero findings flowed into
    ``static-analysis.json`` with nothing at all to explain them. Recovering the
    cause afterwards was impossible — the evidence was destroyed at write time.

    Prefer stderr, fall back to stdout, and when a tool says nothing on either,
    say so explicitly and name what *is* known: the return code, its meaning
    when :func:`run` synthesised it, any kill or skip reason the runner stamped
    on, and where the raw capture landed. (#3311)

    Within a stream, prefer the lines that look like a diagnostic, then the
    **end** of the output. A tool that logs progress writes it first and its
    error last, so taking the head of the stream captured the log and threw the
    reason away: wake exited 2 and the recorded ``error`` was
    ``"Found 6 *.sol files in 0.00 s / Failed to load previous build artifacts /
    Compiled 18 files"`` — progress logging, with the actual failure never
    captured, so the run was undiagnosable from the artefact. The parameter has
    always been called ``tail``. (#3414)
    """
    for stream in ("stderr", "stdout"):
        text = (getattr(result, stream, "") or "").strip()
        if not text:
            continue
        diagnostic = [
            line.strip() for line in text.splitlines()
            if _DIAGNOSTIC_LINE_RE.search(line)
        ]
        if diagnostic:
            # Truncate PER LINE, never across the joined block. The slice used
            # to run after the join, so the first surviving line was decapitated
            # mid-word — an artefact read `"ocations:"` because "Searched the
            # following l" had been cut off, and with it the line naming the
            # missing file. Taking lines from the tail is deliberate (#3414);
            # cutting one of them from the left destroys exactly the part of a
            # diagnostic that says WHAT was missing. (#3578)
            return _fit_lines(diagnostic[-5:], tail)
        return text[-tail:]

    rc = getattr(result, "returncode", None)
    parts: list[str] = []
    if rc is None:
        parts.append("the tool never ran")
    else:
        parts.append(f"exited {rc}")
        meaning = _SYNTHETIC_RC.get(rc)
        if meaning:
            parts.append(meaning)
        elif rc < 0:
            parts.append(f"killed by signal {-rc}")
    for attr, label in (("skip_reason", "reason"), ("sandbox", "sandbox")):
        value = getattr(result, attr, None)
        if value and value != "none":
            parts.append(f"{label}={value}")
    where = f"; raw capture: {RAW_DIR_NAME}/{raw_name}.txt" if raw_name else ""
    return (
        "no diagnostic: the tool wrote nothing to stdout or stderr ("
        + ", ".join(parts) + ")" + where
    )


# ── resolving solc without the network (#3311) ──────────────────────────────

#: py-solc-x (mythril's compiler manager) reads this for its binary directory.
SOLCX_BINARY_PATH_VAR = "SOLCX_BINARY_PATH"

#: The retired solc mirror. ``py-solc-x`` and Hardhat 2.1.x still point here,
#: and it no longer resolves, so any download attempt fails with a DNS error
#: rather than a 404 — which surfaces as a confusing ``ConnectionError`` deep in
#: urllib3 rather than "solc is missing".
DEAD_SOLC_HOST = "solc-bin.ethereum.org"


def _solcx_dir() -> Path:
    """py-solc-x's binary directory, honouring its env override."""
    override = os.environ.get(SOLCX_BINARY_PATH_VAR, "").strip()
    return Path(override) if override else Path.home() / ".solcx"


#: Hardhat's downloaded-compiler directories, newest layout first. The list was
#: ``("compilers-v2", "compilers")`` and Hardhat 3 writes ``compilers-v3``, so
#: on a Hardhat 3 target the one compiler guaranteed to be present — the exact
#: version the project just built with — was the one version this could not
#: find, and every caller reported "solc <v> is not installed" against a box
#: that has it. (#3697)
_HARDHAT_COMPILER_CACHES = ("compilers-v3", "compilers-v2", "compilers")


def local_solc_binary(version: str) -> Path | None:
    """An already-installed ``solc`` *version* on this host, or ``None``.

    Searches every cache the toolchains on a normal audit box populate:
    py-solc-x, solc-select, and Hardhat's compiler downloads. *version* is a
    bare ``0.8.7``-style string.
    """
    if not version:
        return None
    home = Path.home()
    candidates = [
        _solcx_dir() / f"solc-v{version}",
        home / ".solc-select" / "artifacts" / f"solc-{version}" / f"solc-{version}",
    ]
    for cache in _HARDHAT_COMPILER_CACHES:
        # Hardhat stamps the commit hash into the filename, so glob for it.
        candidates.extend(sorted(
            (home / ".cache" / "hardhat-nodejs" / cache / "linux-amd64").glob(
                f"solc-linux-amd64-v{version}+commit.*"
            )
        ))
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return path
    return None


def installed_solc_versions() -> list[tuple[int, int, int]]:
    """Every ``solc`` version cached on this host, newest first.

    The companion enumerator to :func:`local_solc_binary`, which can only answer
    "is *this* version here". A caller resolving a *range* pragma (``^0.8.0``)
    needs the set to choose from: the exact literal in the pragma is frequently
    a version nobody installed, while a satisfying one sits in solc-select.
    (#3313)
    """
    home = Path.home()
    found: set[tuple[int, int, int]] = set()

    def _add(text: str) -> None:
        m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", text)
        if m:
            found.add((int(m.group(1)), int(m.group(2)), int(m.group(3))))

    for path in _solcx_dir().glob("solc-v*"):
        if path.is_file():
            _add(path.name[len("solc-v"):])
    for path in (home / ".solc-select" / "artifacts").glob("solc-*"):
        if path.is_dir():
            _add(path.name[len("solc-"):])
    # The second copy of the same enumeration; #3697 fixed one and this one
    # would have kept a Hardhat 3 compiler invisible to every range-pragma
    # resolution while `local_solc_binary` could name it exactly.
    for cache in _HARDHAT_COMPILER_CACHES:
        base = home / ".cache" / "hardhat-nodejs" / cache / "linux-amd64"
        for path in base.glob("solc-linux-amd64-v*+commit.*"):
            _add(path.name.split("+", 1)[0][len("solc-linux-amd64-v"):])
    return sorted(found, reverse=True)


def ensure_solcx_version(version: str) -> tuple[Path | None, str]:
    """Make *version* available to py-solc-x from a local copy.

    Returns ``(solcx_dir, "")`` when py-solc-x can now compile with *version*
    offline, or ``(None, reason)`` when no local copy exists.

    mythril pins the compiler to the source pragma and, when py-solc-x has no
    matching binary, *downloads* one from :data:`DEAD_SOLC_HOST` — a host that
    no longer resolves. Every target then dies in urllib3 with a name-resolution
    error, and a whole analyzer reports zero findings for a reason that has
    nothing to do with the code. The binary is usually already on the box under
    a different manager's cache: link it into py-solc-x's directory instead of
    reaching for the network. (#3311)
    """
    if not version:
        return None, "no pragma version to resolve"
    target_dir = _solcx_dir()
    installed = target_dir / f"solc-v{version}"
    if installed.is_file() and os.access(installed, os.X_OK):
        return target_dir, ""
    local = local_solc_binary(version)
    if local is None:
        return None, (
            f"solc {version} is not installed locally and {DEAD_SOLC_HOST} no "
            f"longer resolves (fix: solc-select install {version})"
        )
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        # Copy rather than symlink: py-solc-x stats the path and some versions
        # reject a link, and a copy survives the source cache being cleaned.
        shutil.copy2(local, installed)
        installed.chmod(0o755)
    except OSError as exc:
        return None, f"could not stage solc {version} into {target_dir}: {exc}"
    return target_dir, ""


#: The standard ``skippedReason`` when a run is suppressed via ``--skip-tools``.
SKIP_TOOLS_REASON = "skipped (--skip-tools)"


def tool_skip_reason(
    binary: str, *, skip_tools: bool = False, install_hint: str = ""
) -> str:
    """The ``skippedReason`` for a tool that cannot run, or ``""`` if it can.

    Centralises the two standard reasons the ~40 ``run_*`` integrations each
    reproduced by hand — ``--skip-tools`` and "not found on PATH" — so the
    wording is uniform and lives in one place. *install_hint*, when given, is
    appended in parentheses (e.g. ``"tact not found on PATH (npm install …)"``).
    """
    if skip_tools:
        return SKIP_TOOLS_REASON
    if not which(binary):
        return f"{binary} not found on PATH" + (f" ({install_hint})" if install_hint else "")
    return ""


def tool_envelope(
    tool: str, binary: str, *, skip_tools: bool = False, install_hint: str = "",
    sandbox: bool = False,
) -> tuple[dict, bool]:
    """Build the base ``{tool, ran, ok, skippedReason}`` result envelope.

    Returns ``(envelope, should_run)`` where *should_run* is ``True`` only when
    the tool is available and not skipped. Callers run the tool when
    *should_run*, set ``ran``/``ok`` from the process result, and add any
    tool-specific keys. This is the shared home for the copy-pasted skip guard
    (#1655)::

        env, should_run = tool_envelope("slither", "slither", skip_tools=skip_tools)
        if should_run:
            proc = run(cmd, cwd=repo, timeout=timeout)
            env["ran"] = True
            env["ok"] = proc.returncode == 0

    Pass *sandbox* for a tool that executes the untrusted target's own code
    (a build, a test suite, a fuzz campaign): the envelope then carries a
    ``sandbox`` key naming the isolation backend this host can provide, so an
    unsandboxed run of attacker-supplied code is a recorded fact in the artifact
    rather than a silent assumption. Pair it with ``run(..., sandbox=True)``.
    (#2875)
    """
    reason = tool_skip_reason(binary, skip_tools=skip_tools, install_hint=install_hint)
    env = {"tool": tool, "ran": False, "ok": False, "skippedReason": reason}
    if sandbox:
        env["sandbox"] = sandbox_backend() or "none"
    return env, not reason


def log(phase: str, msg: str) -> None:
    """Emit a timestamped log line to stderr."""
    print(f"[{phase}] {msg}", file=sys.stderr)
