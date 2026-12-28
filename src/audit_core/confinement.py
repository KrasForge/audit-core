"""What a tool that executes the audit target's own code may touch. (AUDIT-203)

``forge test`` runs cheatcodes the target wrote, slither and halmos shell out to
``forge build``, and hardhat evaluates ``hardhat.config.js`` just to start. All
of that is the target's code, so this module answers three questions for it:

* **which commands** run target code (:func:`executes_target`);
* **whether one may dial out** (:func:`needs_network`), which is "no" unless
  the command itself is a dependency fetch or was given a fork endpoint;
* **what it sees** (:func:`bwrap_argv`, :func:`docker_argv`): the repo, the
  toolchains, and nothing else from the auditor's home.

It also closes the FFI hole that the obvious control leaves open.
``FOUNDRY_FFI=false`` does **not** disable FFI when the target's
``foundry.toml`` says ``ffi = true``: forge 1.7.1 gives the project file
precedence over the environment, verified by running it. Forge does honour
``FOUNDRY_CONFIG``, so the target's config is rewritten with FFI off and forge
is pointed at the copy (:func:`foundry_config_without_ffi`). Halmos, Kontrol,
Medusa and Echidna have a switch of their own, in a file the target can ship.
Some of them take their paths from where that file lies, so there the sandbox
shows the copy in its place (:func:`other_ffi_switches`). Nothing in the target
repo is modified.

This module launches nothing; :mod:`audit_core.runner` does.
"""

from __future__ import annotations

import atexit
import contextlib
import datetime as _dt
import functools
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
import tomllib
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path

#: Tools that evaluate the target's code or build config in order to work.
TARGET_TOOLS = frozenset({
    "forge", "hardhat", "npx", "npm", "yarn", "pnpm", "bun", "node", "truffle",
    "slither", "slither-check-upgradeability", "slither-check-erc",
    "slither-mutate", "slither-read-storage", "slither-prop", "slither-simil",
    "slither-doctor", "slither-flat", "slither-interface", "crytic-compile",
    "halmos", "echidna", "echidna-test", "medusa", "kontrol", "wake", "myth",
    "aderyn", "gambit", "certoraRun", "pyrometer", "olympix",
    "cargo", "stellar", "soroban", "make",
    # ecosystem packs
    "anchor", "solana", "snforge", "scarb", "aptos", "sui", "aiken", "blueprint",
    "forc", "trident", "circom", "snarkjs", "func", "tact",
})

#: Subcommands whose whole purpose is to download something.
_FETCH_VERBS = frozenset({"install", "ci", "add", "update", "fetch", "soldeer",
                          "audit", "vendor"})
#: Tools that are themselves clients of a remote service.
_REMOTE_TOOLS = frozenset({"certoraRun", "olympix"})
_FORK_FLAGS = ("--fork-url", "--rpc-url", "-f", "--rpc", "--fork")

#: Folders with too many files to search for a ``.git``, and no reason to hold one.
_NO_GIT_BELOW = frozenset({".git", "node_modules", "artifacts", "cache", "out"})

#: Operator consent for target code to reach the network.
NETWORK_VAR = "AUDIT_CORE_SANDBOX_NETWORK"

#: What a build needs from ``$HOME``. An allowlist, because the alternative is
#: enumerating every place a credential can live. ``~/.foundry`` is split up
#: since ``~/.foundry/keystores`` holds wallets, and ``~/.cargo`` since
#: ``~/.cargo/credentials.toml`` holds a registry token.
TOOLCHAIN_DIRS: tuple[str, ...] = (
    ".foundry/bin", ".foundry/versions", ".foundry/share",
    ".cargo/bin", ".rustup", ".nvm", ".fnm", ".volta", ".bun/bin", ".kani",
    ".local/bin", ".local/lib", ".local/share/pipx", ".local/share/uv",
    ".local/share/fnm", ".local/share/pnpm", ".local/pipx",
)
#: Compiler and package caches. Writable only for a run that may download:
#: otherwise a build could replace the ``solc`` a later audit executes.
CACHE_DIRS: tuple[str, ...] = (
    ".foundry/cache", ".svm", ".local/share/svm", ".solc-select", ".solcx",
    ".cargo/registry", ".cargo/git", ".npm", ".cache/hardhat-nodejs",
    ".cache/yarn", ".cache/pnpm", ".cache/node", ".vvm",
)
#: Host locations with sockets, sessions or other people's files in them.
#: ``/run`` matters most: it holds ``docker.sock``, which is root on the host.
_MASKED = ("/home", "/tmp", "/var/tmp", "/run", "/root", "/mnt", "/media", "/srv")

DOCKER_IMAGE_VAR = "AUDIT_CORE_SANDBOX_IMAGE"


def tool_name(cmd: Sequence[str]) -> str:
    return Path(cmd[0]).name if cmd else ""


def executes_target(cmd: Sequence[str]) -> bool:
    """Whether running *cmd* runs code or build config the target controls."""
    if tool_name(cmd) not in TARGET_TOOLS:
        return False
    # `forge --version`, `slither --list-detectors-json`: no project involved.
    return not (len(cmd) == 2 and cmd[1] in (
        "--version", "-V", "--help", "--list-detectors-json", "--list-detectors"))


def needs_network(cmd: Sequence[str], passthrough: Iterable[str] = ()) -> bool:
    """Whether *cmd* has a declared reason to dial out.

    A fork endpoint counts only when the variable is really set: declaring
    ``env_passthrough=FORK_ENV`` on a host with no endpoint is not a reason.
    """
    if not executes_target(cmd):
        return True
    if os.environ.get(NETWORK_VAR, "").strip().lower() in ("1", "true", "on", "yes"):
        return True
    if tool_name(cmd) in _REMOTE_TOOLS:
        return True
    if any(os.environ.get(name) for name in passthrough):
        return True
    args = list(cmd[1:])
    if args and args[0] in _FETCH_VERBS:
        return True
    return any(a in _FORK_FLAGS[:2] or a.startswith(("--fork-url=", "--rpc-url="))
               for a in args)


def without_ffi_flag(cmd: Sequence[str]) -> list[str]:
    """*cmd* with any request to enable FFI removed."""
    if not executes_target(cmd):
        return list(cmd)
    return [a for a in cmd if a != "--ffi" and not a.startswith("--ffi=")]


# ── foundry.toml with FFI off ────────────────────────────────────────────────


def _toml(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict):
        body = ", ".join(f"{json.dumps(str(k))} = {_toml(v)}" for k, v in value.items())
        return "{" + body + "}"
    if isinstance(value, list):
        return "[" + ", ".join(_toml(v) for v in value) + "]"
    if isinstance(value, str):
        # JSON escapes are TOML escapes, except that JSON leaves DEL alone.
        return json.dumps(value).replace("\x7f", "\\u007f")
    if isinstance(value, _dt.datetime | _dt.date | _dt.time):
        return value.isoformat()
    return repr(value)


def _ffi_off(node: object) -> object:
    if isinstance(node, dict):
        return {k: False if str(k).lower() == "ffi" else _ffi_off(v)
                for k, v in node.items()}
    if isinstance(node, list):
        return [_ffi_off(v) for v in node]
    return node


def strip_ffi(text: str, *, base: Path, profile: str = "") -> str:
    """*text* (a ``foundry.toml``) with FFI off in every profile.

    Parsed and re-emitted rather than edited as text: ``ffi`` can be written as
    a dotted key, a quoted key or an inline table, and a pattern that misses one
    spelling is no control at all. ``extends`` is made absolute because the copy
    lives elsewhere, and FFI is stated in each profile so an extended base
    cannot supply it.
    """
    data = _ffi_off(tomllib.loads(text))
    assert isinstance(data, dict)
    profiles = data.get("profile")
    profiles = dict(profiles) if isinstance(profiles, dict) else {}
    for name in {"default", *profiles, *([profile] if profile else [])}:
        body = dict(profiles.get(name) or {})
        body["ffi"] = False
        ext = body.get("extends")
        if isinstance(ext, str):
            body["extends"] = str((base / ext).resolve())
        elif isinstance(ext, dict) and isinstance(ext.get("path"), str):
            body["extends"] = {**ext, "path": str((base / ext["path"]).resolve())}
        profiles[name] = body
    data["profile"] = profiles
    return "".join(f"{json.dumps(str(k))} = {_toml(v)}\n" for k, v in data.items())


@functools.lru_cache(maxsize=1)
def _config_dir() -> Path:
    path = Path(tempfile.mkdtemp(prefix="audit-core-foundry-"))
    atexit.register(shutil.rmtree, path, ignore_errors=True)
    return path


def _project_config(cwd: Path) -> Path | None:
    """The ``foundry.toml`` forge would pick up from *cwd*."""
    here = Path(cwd).resolve()
    for folder in (here, *here.parents):
        candidate = folder / "foundry.toml"
        if candidate.is_file():
            return candidate
        if (folder / ".git").exists():
            return None
    return None


def foundry_config_without_ffi(cwd: Path) -> Path | None:
    """A sanitised copy of the target's ``foundry.toml``, or ``None``.

    ``None`` when the project has none, or has one that does not parse. Forge
    rejects the latter too, so there is no FFI setting to neutralise.
    """
    source = _project_config(cwd)
    if source is None:
        return None
    try:
        text = strip_ffi(source.read_text(encoding="utf-8", errors="replace"),
                         base=source.parent,
                         profile=os.environ.get("FOUNDRY_PROFILE", ""))
    except (OSError, ValueError, RecursionError):
        return None
    digest = hashlib.sha256(f"{source}\0{text}".encode()).hexdigest()[:16]
    copy = _config_dir() / f"foundry-{digest}.toml"
    if not copy.is_file():
        # Not an audit artifact, so not the redacting writer: masking a value
        # here would change how the target builds.
        with copy.open("w", encoding="utf-8") as fh:
            fh.write(text)
    return copy


# ── the FFI switch of the other tools ────────────────────────────────────────

#: Tool to the file it reads on its own. Echidna reads only what it is given.
_FFI_CONFIGS = {"halmos": "halmos.toml", "kontrol": "kontrol.toml",
                "medusa": "medusa.json", "echidna": "", "echidna-test": ""}
_FFI_KEYS = frozenset({"ffi", "enableffi", "allowffi"})
#: argparse takes any unambiguous prefix, so ``--ff`` is ``--ffi``.
_FFI_OPTION = re.compile(r"(?<![\w-])--ff")
_HALMOS_TAG = "@custom:halmos"


def _option(cmd: Sequence[str], *names: str) -> str:
    """The last value given for one of *names*, as the tools take it."""
    value = ""
    for i, arg in enumerate(cmd):
        name, eq, given = arg.partition("=")
        if name in names:
            value = given if eq else (cmd[i + 1] if i + 1 < len(cmd) else "")
    return value


def _switched_off(node: object) -> tuple[object, bool]:
    """*node* with every FFI key false, and whether that changed anything.

    Keys are compared without case: Medusa's JSON decoder matches them that way.
    """
    if isinstance(node, dict):
        out: dict = {}
        changed = False
        for key, value in node.items():
            hit = str(key).lower() in _FFI_KEYS
            out[key], below = (False, value is not False) if hit else _switched_off(value)
            changed |= below
        return out, changed
    if isinstance(node, list):
        pairs = [_switched_off(v) for v in node]
        return [v for v, _ in pairs], any(hit for _, hit in pairs)
    return node, False


def _without_switch(path: Path) -> str | None:
    """*path* rewritten with FFI off, or ``None`` when it does not turn it on.

    Raises ``ValueError`` for a file this cannot read: the tool's own parser may
    be more lenient, so "unreadable" is not "off".
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".toml":
        data, changed = _switched_off(tomllib.loads(text))
        assert isinstance(data, dict)
        return "".join(f"{json.dumps(str(k))} = {_toml(v)}\n"
                       for k, v in data.items()) if changed else None
    if path.suffix in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError:
            if "ffi" in text.lower() or "\\" in text:
                raise ValueError("it mentions FFI and PyYAML is not installed") from None
            return None
        try:
            loaded = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError("it is not valid YAML") from exc
    else:
        loaded = json.loads(text)
    data, changed = _switched_off(loaded)
    # Every JSON document is a YAML document.
    return json.dumps(data) if changed else None


def _annotated_ffi(root: Path) -> str:
    """A source under *root* that asks halmos for FFI in a comment."""
    for folder, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "out", "cache")]
        for name in names:
            if not name.endswith(".sol"):
                continue
            path = Path(folder) / name
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _HALMOS_TAG in text and _FFI_OPTION.search(text):
                return str(path.relative_to(root))
    return ""


def other_ffi_switches(cmd: Sequence[str], cwd: Path) -> tuple[dict[Path, Path], str]:
    """``({config: copy with FFI off}, why the run must be refused)``.

    A comment cannot be overlaid without compiling different source than was
    audited, so that one is refused.
    """
    tool = tool_name(cmd)
    if tool not in _FFI_CONFIGS:
        return {}, ""
    root = Path(cwd)
    if tool == "halmos":
        root = root / _option(cmd, "--root")
        if where := _annotated_ffi(root):
            return {}, f"{where} asks halmos for FFI in a comment; remove that option to run it"
    given = _option(cmd, "--config", "--config-file", "-c")
    name = given or _FFI_CONFIGS[tool]
    if not name:
        return {}, ""
    path = ((Path(cwd) if given else root) / name).resolve()
    if not path.is_file():
        return {}, ""
    try:
        text = _without_switch(path)
    except (OSError, ValueError, RecursionError) as exc:
        return {}, f"whether {path.name} turns FFI on cannot be told: {exc}"
    if text is None:
        return {}, ""
    digest = hashlib.sha256(f"{path}\0{text}".encode()).hexdigest()[:16]
    copy = _config_dir() / f"{digest}-{path.name}"
    if not copy.is_file():
        with copy.open("w", encoding="utf-8") as fh:
            fh.write(text)
    return {path: copy}, ""


# ── what the confined process can see ────────────────────────────────────────


def _homes() -> list[Path]:
    """``$HOME`` and the account's real home, which a wrapper can make differ."""
    found = [os.environ.get("HOME", "")]
    try:
        import pwd

        found.append(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError, AttributeError):
        pass
    homes = [Path(h).resolve() for h in found if h]
    return [h for h in dict.fromkeys(homes) if h.is_dir() and h != Path("/")]


def _inside(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def _exposes_home(path: Path) -> bool:
    """Whether binding *path* would bring back what the profile hides."""
    return any(_inside(m, path) for m in (*_homes(), *map(Path, _MASKED)))


def project_root(cwd: Path) -> Path:
    """The directory to expose: the enclosing git repo, else *cwd*.

    A monorepo package compiles against ``../../node_modules`` and
    ``../lib``, so binding only the package would break honest builds.
    """
    here = Path(cwd).resolve()
    for folder in (here, *here.parents):
        if _exposes_home(folder):
            break
        if (folder / ".git").exists():
            return folder
    return here


def git_metadata(cwd: Path) -> list[Path]:
    """Every ``.git`` in the project around *cwd*, submodules included.

    ``.git/config`` can name programs (``core.fsmonitor``, ``diff.external``),
    and audit-core runs git on the target and on its submodules itself, outside
    the sandbox. A build that could write one would have its command run there.
    """
    work = Path(cwd).resolve()
    if _exposes_home(work):
        return []
    found = []
    for here, folders, files in os.walk(project_root(work)):
        if ".git" in folders or ".git" in files:
            found.append(Path(here, ".git"))
        folders[:] = [f for f in folders if f not in _NO_GIT_BELOW]
    return found


def _writes_git(cmd: Sequence[str]) -> bool:
    """git itself, and ``forge install``, which adds submodules.

    Neither runs the target's code.
    """
    return tool_name(cmd) == "git" or tool_name(cmd) == "forge" and len(cmd) > 1 and cmd[1] in _FETCH_VERBS


def protected_git(cmd: Sequence[str], cwd: Path) -> list[Path]:
    """What *cmd* may read but not write below its project."""
    return [] if _writes_git(cmd) else git_metadata(cwd)


@contextlib.contextmanager
def git_guard(cmd: Sequence[str], cwd: Path | None, *, confined: bool) -> Iterator[None]:
    """Set aside each ``.git`` that a confined *cmd* creates.

    A mount protects the ones that exist (:func:`bwrap_argv`), and cannot
    protect one that does not. The new one is renamed, not deleted: it is
    evidence, and it is in the auditor's tree.
    """
    if not confined or cwd is None or _writes_git(cmd):
        yield
        return
    before = set(git_metadata(cwd))
    try:
        yield
    finally:
        for number, path in enumerate(sorted(set(git_metadata(cwd)) - before)):
            path.rename(path.with_name(f".git-created-by-build-{time.time_ns()}-{number}"))


def unsafe_root(cwd: Path) -> str:
    """Why *cwd* cannot be confined, or ``""``."""
    root = Path(cwd).resolve()
    if _exposes_home(root):
        return (f"{root} contains the auditor's home or a system directory, so "
                f"exposing it would expose everything the sandbox hides")
    return ""


def _argument_paths(cmd: Sequence[str]) -> list[tuple[Path, bool]]:
    """Absolute paths audit-core passed on the command line, with writability.

    A tool told ``--json /elsewhere/out.json`` must be able to write there, so
    the parent of a path that does not exist yet is exposed too.
    """
    out: list[tuple[Path, bool]] = []
    for arg in cmd[1:]:
        value = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
        if not value.startswith("/") or "\n" in value:
            continue
        try:
            path = Path(value).resolve()
            if path.is_dir():
                out.append((path, True))
            elif path.exists():
                out.append((path, True))
            elif path.parent.is_dir():
                out.append((path.parent, True))
        except OSError:
            continue
    return [(p, w) for p, w in out if not _exposes_home(p)]


def bwrap_argv(cmd: Sequence[str], cwd: Path, *, network: bool,
               read_only: Sequence[Path] = (),
               overlays: Mapping[Path, Path] | None = None,
               runtime_dir: Path | None = None) -> list[str]:
    """A bubblewrap profile: the repo, the toolchains, and no secrets.

    Every path is absolute. bwrap reads a relative bind destination against the
    new root, so ``Path(".")`` used to mount the repo over ``/``. (#3333)
    """
    work = Path(cwd).resolve()
    argv = [
        "bwrap", "--die-with-parent", "--new-session",
        "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
    ]
    homes = _homes()
    masked = [Path(m) for m in _MASKED if Path(m).is_dir() and not Path(m).is_symlink()]
    masked += [h for h in homes if not any(_inside(h, m) for m in masked)]
    for path in masked:
        argv += ["--tmpfs", str(path)]
    if network and Path("/run/systemd/resolve").is_dir():
        # /etc/resolv.conf is a link into /run on systemd-resolved hosts.
        argv += ["--ro-bind", "/run/systemd/resolve", "/run/systemd/resolve"]

    # Parents before children: a later mount hides whatever is beneath it.
    binds: dict[Path, bool] = {}
    for home in homes:
        for rel in TOOLCHAIN_DIRS:
            binds[home / rel] = False
        for rel in CACHE_DIRS:
            binds[home / rel] = network
    for name in ("RUSTUP_HOME", "NVM_DIR", "FNM_DIR", "VOLTA_HOME", "VIRTUAL_ENV"):
        raw = os.environ.get(name, "")
        if raw and not _exposes_home(Path(raw).resolve()):
            binds.setdefault(Path(raw).resolve(), False)
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if entry.startswith("/") and not _exposes_home(Path(entry).resolve()):
            folder = Path(entry)
            if any(_inside(folder, m) for m in masked):
                binds.setdefault(folder, False)
    for path, writable in _argument_paths(cmd):
        if any(_inside(path, m) for m in masked) or writable:
            binds[path] = writable
    binds[project_root(work)] = True
    if not any(_inside(work, p) and w for p, w in binds.items()):
        binds[work] = True
    for path in sorted(binds, key=lambda p: len(p.parts)):
        if path.exists():
            argv += ["--bind" if binds[path] else "--ro-bind", str(path), str(path)]
    for path in read_only:
        argv += ["--ro-bind", str(path), str(path)]
    for path, copy in (overlays or {}).items():
        argv += ["--ro-bind", str(copy), str(path)]
    if runtime_dir:
        argv += ["--bind", str(runtime_dir), str(runtime_dir)]
    if not network:
        argv.append("--unshare-net")
    argv += ["--chdir", str(work)]
    return argv + list(cmd)


def docker_argv(cmd: Sequence[str], cwd: Path, *, network: bool, image: str,
                env: Iterable[str], read_only: Sequence[Path] = (),
                overlays: Mapping[Path, Path] | None = None,
                memory_mb: int | None = None,
                runtime_dir: Path | None = None) -> list[str]:
    """The same boundary as an unprivileged container.

    The toolchain comes from *image*, so nothing under the auditor's home is
    mounted. Variables are passed by name: a value on the command line would be
    visible to every user on the host through ``ps``.
    """
    work = Path(cwd).resolve()
    argv = [
        "docker", "run", "--rm", "--init", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--pids-limit=4096", "--tmpfs=/tmp:exec",
        f"--network={'bridge' if network else 'none'}",
    ]
    if memory_mb:
        # Equal values: no swap on top.
        argv += [f"--memory={memory_mb}m", f"--memory-swap={memory_mb}m"]
    if hasattr(os, "getuid"):
        argv.append(f"--user={os.getuid()}:{os.getgid()}")
    mounts: dict[Path, bool] = {project_root(work): True}
    for path, writable in _argument_paths(cmd):
        if not any(_inside(path, m) for m in mounts):
            mounts[path] = writable
    for path in read_only:
        mounts[path] = False
    for path in overlays or {}:
        mounts[path] = False
    if runtime_dir:
        mounts[runtime_dir] = True
    for path, writable in mounts.items():
        source = (overlays or {}).get(path, path)
        argv.append(f"--volume={source}:{path}{'' if writable else ':ro'}")
    # The host's own locations mean nothing inside the image.
    for name in sorted(set(env) - {"PATH", "HOME", "SHELL", "PWD", "TMPDIR", "TMP",
                                   "TEMP", "USER", "LOGNAME"}):
        argv += ["--env", name]
    return [*argv, "--env", "HOME=/tmp", f"--workdir={work}", image, *cmd]
