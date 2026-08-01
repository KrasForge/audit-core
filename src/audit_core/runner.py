"""Subprocess and shell utilities shared across phases."""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
from collections.abc import Iterable, Sequence
from functools import lru_cache
from pathlib import Path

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
    # TLS trust stores so dependency downloads can verify certificates
    "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
    # toolchain install roots / caches (locations, not secrets)
    "FOUNDRY_DIR", "FOUNDRY_PROFILE", "FOUNDRY_FFI",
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
    return base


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

#: ``off`` (default) / ``auto`` (wrap when a backend is installed) / ``require``
#: (refuse to run a sandbox-requesting tool unsandboxed).
SANDBOX_VAR = "AUDIT_CORE_SANDBOX"
#: Return code for a run refused because ``AUDIT_CORE_SANDBOX=require`` and no
#: backend is available — distinct from 124 (timeout) and 127 (no such binary).
SANDBOX_REFUSED_RC = 126
#: macOS degraded equivalent: the only boundary ``sandbox-exec`` buys us here.
_MACOS_NO_NET_PROFILE = "(version 1)(allow default)(deny network*)"


def sandbox_policy() -> str:
    """The operator's sandbox policy: ``off`` (default), ``auto`` or ``require``."""
    value = os.environ.get(SANDBOX_VAR, "").strip().lower()
    return value if value in ("off", "auto", "require") else "off"


def sandbox_backend() -> str:
    """The isolation backend available on this host, or ``""``.

    ``bwrap`` (bubblewrap) on Linux, ``sandbox-exec`` on macOS. Nothing is
    emulated: when neither is installed the run happens unsandboxed and says so,
    because "unsandboxed ≠ isolated" the same way "empty ≠ clean".
    """
    for binary in ("bwrap", "sandbox-exec"):
        if shutil.which(binary):
            return binary
    return ""


def sandboxed_argv(
    cmd: list[str], cwd: Path, *, network: bool = True
) -> tuple[list[str], str]:
    """Public wrapper of :func:`_sandboxed_argv` for callers that spawn locally.

    A few phase helpers spawn ``subprocess.run`` directly rather than through
    :func:`run` — hardhat coverage does, to replace (not merge) the child
    environment. They still execute the untrusted target's code and so still
    need the isolation boundary; without this they had no way to reach it and
    silently ran bare. Returns ``(argv, backend)`` with *backend* ``"none"``
    when this host cannot isolate. (#3332)
    """
    return _sandboxed_argv(cmd, cwd, sandbox=True, network=network)


def _sandboxed_argv(
    cmd: list[str], cwd: Path, *, sandbox: bool | None, network: bool
) -> tuple[list[str], str]:
    """Wrap *cmd* in the sandbox backend; return ``(argv, status)``. (#2875)

    *status* is the backend that actually applied (``bwrap`` / ``sandbox-exec``),
    ``none`` when the command ran with the auditor's full ambient authority, or
    ``refused`` when policy demands a sandbox that this host cannot provide.
    Requesting one is opt-in per call (or per run via ``AUDIT_CORE_SANDBOX``)
    because a filesystem boundary that is wrong for a tool breaks it silently —
    what each tool needs bound and whether it needs the network is per-tool
    policy that belongs beside its binary name in the caller.
    """
    policy = sandbox_policy()
    want = (policy != "off") if sandbox is None else bool(sandbox)
    if not want or not cmd:
        return list(cmd), "none"
    backend = sandbox_backend()
    if not backend:
        return list(cmd), ("refused" if policy == "require" else "none")
    if backend == "bwrap":
        return _bwrap_argv(cmd, cwd, network=network), "bwrap"
    if not network:  # sandbox-exec only buys network isolation here
        return ["sandbox-exec", "-p", _MACOS_NO_NET_PROFILE, *cmd], "sandbox-exec"
    return list(cmd), "none"


def _bwrap_argv(cmd: list[str], cwd: Path, *, network: bool) -> list[str]:
    """A bubblewrap profile that isolates without breaking ordinary builds.

    The system tree is read-only; the target repo, ``$HOME`` (toolchain caches
    like ``~/.foundry``, ``~/.cargo``, ``~/.svm`` live there) and ``$TMPDIR``
    stay writable. ``--unshare-net`` is applied only for tools that declared
    they have no reason to dial out, so a hostile build cannot exfiltrate.

    Every path is resolved to an absolute one first. bwrap interprets a relative
    bind destination against the *new* root, so a caller passing ``Path(".")``
    for *cwd* — legal everywhere else in this module, since ``subprocess`` takes
    it verbatim — produced ``--bind . .``, which mounted the target repo over
    ``/``. The whole system tree then disappeared and every tool died with
    ``execvp <tool>: No such file or directory``: an isolation profile that
    silently made the sandbox look broken, which is the surest way to get
    operators to turn it off. (#3333)
    """
    root = Path(cwd).resolve()
    argv = [
        "bwrap", "--die-with-parent", "--new-session",
        "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--ro-bind", "/", "/",
        "--dev", "/dev", "--proc", "/proc",
        "--bind", "/tmp", "/tmp",
    ]
    seen: set[str] = {"/tmp"}
    for raw in (os.environ.get("HOME", ""), os.environ.get("TMPDIR", ""), str(root)):
        if not raw:
            continue
        path = str(Path(raw).resolve())
        # A duplicate --bind of the same source is not merely redundant: the
        # second mount stacks on the first, and $TMPDIR is very often /tmp.
        if path in seen or not Path(path).is_dir():
            continue
        seen.add(path)
        argv += ["--bind", path, path]
    if not network:
        argv.append("--unshare-net")
    argv += ["--chdir", str(root)]
    return argv + list(cmd)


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
    Ceilings are opt-in rather than defaulted because ``RLIMIT_AS`` caps
    *virtual* address space — node/V8 and the JVM-based tools reserve far more
    than they ever fault in, so a default ceiling would turn working tools into
    spurious failures — and because ``preexec_fn`` forks Python code, which is
    unsafe to do on every call from the threaded MCP server. Each limit is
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
    network: bool = True,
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
      reported as a reason rather than an opaque signal (#2887);
    * *sandbox* / *network* request isolation of the untrusted target's build,
      and the backend that actually applied is stamped on the result — ``none``
      included, because unsandboxed ≠ isolated (#2875).
    """
    merged_env = child_env(env, passthrough=env_passthrough)
    argv, sandbox_status = _sandboxed_argv(
        cmd, cwd, sandbox=sandbox, network=network
    )
    if sandbox_status == "refused":
        reason = f"refused to run unsandboxed ({SANDBOX_VAR}=require, no backend)"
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

    mem, procs, fsize = _limits(memory_mb, max_procs, max_file_mb)
    spawn: dict = {}
    if os.name == "posix":
        # setsid gives the tool's descendants a process group of their own — the
        # boundary the timeout wrapper kills, and one a hostile tool cannot use
        # to signal the auditor's own group. (#2884)
        spawn["start_new_session"] = True
        if mem or procs or fsize:
            spawn["preexec_fn"] = _resource_guard(mem, procs, fsize)

    try:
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
    (raw_dir / f"{name}.txt").write_text(content, encoding="utf-8", errors="replace")


def which(name: str) -> bool:
    """Check whether a binary is on PATH."""
    return shutil.which(name) is not None


# ── slither / crytic-compile invocation flags (#3302) ───────────────────────

#: Where crytic-compile's framework platforms write and re-read the
#: standard-json build info they parse: hardhat ``artifacts/build-info``,
#: foundry ``<out>/build-info`` (``out`` unless ``foundry.toml`` renames it).
_BUILD_INFO_DIRS = ("artifacts/build-info", "out/build-info")

#: Directories never worth walking when dating a project's Solidity sources.
_MTIME_SKIP_DIRS = frozenset({
    "node_modules", ".git", "out", "artifacts", "cache", "target",
    "audit-output", "forge-out",
})

#: Set to force a full recompile — drops ``--ignore-compile`` even when the
#: build artifacts look current. The escape hatch for a build whose freshness
#: mtimes cannot express (a changed remapping, a bumped solc, a dirty submodule).
SLITHER_FORCE_COMPILE_VAR = "AUDIT_CORE_SLITHER_FORCE_COMPILE"


def _newest_mtime(paths: Iterable[Path]) -> float:
    """Newest mtime among *paths*, or ``0.0`` when there are none/unreadable."""
    newest = 0.0
    for p in paths:
        try:
            newest = max(newest, p.stat().st_mtime)
        except OSError:
            continue
    return newest


def _build_info_is_current(repo: Path | str) -> bool:
    """Whether *repo* holds build artifacts at least as new as its sources."""
    repo = Path(repo)
    build_info = _newest_mtime(
        f
        for d in _BUILD_INFO_DIRS
        for f in (repo / d).glob("*.json")
    )
    if not build_info:
        return False
    sources: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in _MTIME_SKIP_DIRS]
        sources.extend(
            Path(dirpath) / n for n in filenames if n.endswith(".sol")
        )
    # No sources at all is not evidence of a current build.
    return bool(sources) and _newest_mtime(sources) <= build_info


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
    """
    flags = ["--skip-clean"]
    if not _flag(SLITHER_FORCE_COMPILE_VAR) and _build_info_is_current(repo):
        flags.append("--ignore-compile")
    return flags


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
