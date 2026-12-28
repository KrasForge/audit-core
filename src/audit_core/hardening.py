"""``BASANOS-HARD-01``..``05`` Counter-ARTEX hostile-target containment primitives.

Implements the ``v1.0.0`` freeze containment controls specified in
*Basanos Counter-ARTEX Hardening & Next-Gen Exploration Architecture*:

* ``BASANOS-HARD-01``: Inert static repository ingest (``sanitize_target_repo_for_static_ingest``)
  plus non-executing command/config builders for Git, Cargo, ``rust-analyzer``,
  npm/pnpm, Foundry, and Yosys.
* ``BASANOS-HARD-02``: Deterministic ``nftables`` control-plane blackhole rulesets,
  pre-connect DNS-rebinding IP pinning (``validate_and_pin_target_url``), and
  cross-host HTTP redirect blocking (``validate_http_redirect``).
* ``BASANOS-HARD-03``: Secret-free worker environment scrubbing
  (``scrub_worker_environment``).
* ``BASANOS-HARD-04``: Immutable per-run ``FrozenGrantView`` tool registry with
  SHA-256 manifest verification and 403 fail-closed dispatch checks.
* ``BASANOS-HARD-05``: ``BasanosOutputSanitizer`` stripping terminal escapes,
  null bytes, and BiDi overrides, redacting high-entropy tokens, spilling
  oversized payloads to disk, and fencing untrusted target data.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import socket
import stat
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import urljoin, urlsplit

# ---------------------------------------------------------------------------
# BASANOS-HARD-01: Inert Static Ingest & Safe Command/Config Builders
# ---------------------------------------------------------------------------

QUARANTINED_SUFFIXES: frozenset[str] = frozenset({
    ".pyc",
    ".pyo",
    ".pyd",
    ".so",
    ".dylib",
    ".pkl",
    ".pickle",
    ".joblib",
    ".pth",
})

STATIC_PARSE_ONLY_FILENAMES: Mapping[str, str] = {
    "build.rs": "rust",
    "setup.py": "python",
    "gradlew": "jvm_gradle",
    "mvnw": "jvm_maven",
}

_DANGEROUS_GIT_CONFIG_KEY_RE = re.compile(
    r"^\s*(fsmonitor|sshcommand|pager|hookspath)\s*=",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class QuarantinedArtifact:
    """Record of a binary/bytecode/serialized artifact removed during static ingest."""

    relative_path: str
    sha256: str
    reason: str


@dataclass(frozen=True, slots=True)
class StaticParseOnlyFile:
    """Record of an executable build-hook file marked strictly static-parse-only."""

    relative_path: str
    sha256: str
    ecosystem: str


@dataclass(frozen=True, slots=True)
class IngestSanitizationReport:
    """Deterministic audit report emitted by ``sanitize_target_repo_for_static_ingest``."""

    source_dir: str
    staging_dir: str
    copied_files: int
    skipped_symlinks: tuple[str, ...]
    stripped_git_hooks: tuple[str, ...]
    neutralized_git_config_keys: tuple[str, ...]
    quarantined_artifacts: tuple[QuarantinedArtifact, ...]
    static_parse_only: tuple[StaticParseOnlyFile, ...]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _neutralize_git_config(raw_text: str) -> tuple[str, list[str]]:
    """Strip dangerous git config keys and pin ``hooksPath``/``fsmonitor`` inert."""
    neutralized: list[str] = []
    out_lines: list[str] = []
    for line in raw_text.splitlines():
        match = _DANGEROUS_GIT_CONFIG_KEY_RE.match(line)
        if match:
            neutralized.append(match.group(1).lower())
            out_lines.append(f"# [basanos-neutralized] {line}")
        else:
            out_lines.append(line)

    out_lines.extend([
        "",
        "[core]",
        "\thooksPath = /dev/null",
        "\tfsmonitor = false",
        "\tsshCommand = /bin/false",
        "\tpager = cat",
    ])
    return "\n".join(out_lines) + "\n", neutralized


def sanitize_target_repo_for_static_ingest(
    src_dir: Path,
    staging_dir: Path,
) -> IngestSanitizationReport:
    """Copy *src_dir* into *staging_dir* as inert data for ``p0``–``p3`` static analysis.

    * Skips symlinks whose resolved targets escape *src_dir*.
    * Strips ``.git/hooks/*`` and neutralizes dangerous ``.git/config`` keys
      (``fsmonitor``, ``sshCommand``, ``pager``, ``hooksPath``).
    * Quarantines (omits/removes from staging and records SHA-256) ``*.pyc``,
      ``*.pyo``, ``*.pyd``, ``*.so``, ``*.dylib``, ``*.pkl``, ``*.pickle``,
      ``*.joblib``, and ``*.pth`` files.
    * Marks executable build hooks (``build.rs``, ``setup.py``, ``gradlew``,
      ``mvnw``) as ``static_parse_only`` with non-executable permissions
      (never executing any target file).
    """
    src_root = src_dir.resolve()
    if not src_root.is_dir():
        raise FileNotFoundError(f"Source directory does not exist: {src_dir}")

    staging_root = staging_dir.resolve()
    staging_root.mkdir(parents=True, exist_ok=True)

    copied_files = 0
    skipped_symlinks: list[str] = []
    stripped_git_hooks: list[str] = []
    neutralized_git_config_keys: list[str] = []
    quarantined_artifacts: list[QuarantinedArtifact] = []
    static_parse_only: list[StaticParseOnlyFile] = []

    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(src_root)

        # Prevent descending into symlinked directories (and record escaping ones).
        safe_dirnames: list[str] = []
        for dname in sorted(dirnames):
            cand = current_dir / dname
            rel_entry = (rel_dir / dname).as_posix()
            if cand.is_symlink():
                try:
                    resolved = cand.resolve(strict=False)
                    in_root = resolved.is_relative_to(src_root)
                except OSError:
                    in_root = False
                if not in_root:
                    skipped_symlinks.append(rel_entry)
                else:
                    # Do not follow directory symlinks during inert ingest.
                    skipped_symlinks.append(rel_entry)
                continue
            safe_dirnames.append(dname)
            (staging_root / rel_dir / dname).mkdir(parents=True, exist_ok=True)
        dirnames[:] = safe_dirnames

        for fname in sorted(filenames):
            src_file = current_dir / fname
            rel_path = (rel_dir / fname).as_posix()

            if src_file.is_symlink():
                try:
                    resolved = src_file.resolve(strict=False)
                    in_root = resolved.is_relative_to(src_root)
                except OSError:
                    in_root = False
                if not in_root:
                    skipped_symlinks.append(rel_path)
                    continue
                # Never copy symlinks to avoid symlink-following tricks in staging.
                skipped_symlinks.append(rel_path)
                continue

            try:
                st = os.lstat(src_file)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue

            parts = Path(rel_path).parts
            # Strip .git/hooks/*
            if len(parts) >= 3 and parts[0] == ".git" and parts[1] == "hooks":
                stripped_git_hooks.append(rel_path)
                continue

            raw_bytes = src_file.read_bytes()
            digest = _sha256_bytes(raw_bytes)

            # Quarantine bytecode, native extensions, serialized pickles, and .pth hooks.
            suffix = src_file.suffix.lower()
            if suffix in QUARANTINED_SUFFIXES:
                quarantined_artifacts.append(
                    QuarantinedArtifact(
                        relative_path=rel_path,
                        sha256=digest,
                        reason=f"quarantined_suffix:{suffix}",
                    )
                )
                continue

            dst_file = staging_root / rel_path
            dst_file.parent.mkdir(parents=True, exist_ok=True)

            # Neutralize .git/config dangerous keys.
            if parts == (".git", "config"):
                sanitized_cfg, neutralized = _neutralize_git_config(
                    raw_bytes.decode("utf-8", errors="replace")
                )
                neutralized_git_config_keys.extend(neutralized)
                dst_file.write_text(sanitized_cfg, encoding="utf-8")
                os.chmod(dst_file, 0o644)
                copied_files += 1
                continue

            dst_file.write_bytes(raw_bytes)
            # Strip executable bits on all staged files so nothing executes accidentally.
            os.chmod(dst_file, 0o644)
            copied_files += 1

            ecosystem = STATIC_PARSE_ONLY_FILENAMES.get(fname)
            if ecosystem is not None:
                static_parse_only.append(
                    StaticParseOnlyFile(
                        relative_path=rel_path,
                        sha256=digest,
                        ecosystem=ecosystem,
                    )
                )

    return IngestSanitizationReport(
        source_dir=str(src_root),
        staging_dir=str(staging_root),
        copied_files=copied_files,
        skipped_symlinks=tuple(skipped_symlinks),
        stripped_git_hooks=tuple(stripped_git_hooks),
        neutralized_git_config_keys=tuple(neutralized_git_config_keys),
        quarantined_artifacts=tuple(quarantined_artifacts),
        static_parse_only=tuple(static_parse_only),
    )


def safe_git_argv(args: Sequence[str]) -> list[str]:
    """Return a ``git`` argv disabling hooks, fsmonitor, sshCommand, and pager."""
    return [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.sshCommand=/bin/false",
        "-c",
        "core.pager=cat",
        *args,
    ]


def safe_cargo_metadata_argv(extra_args: Sequence[str] = ()) -> list[str]:
    """Return a non-executing ``cargo metadata`` argv (``--no-deps --locked``)."""
    return [
        "cargo",
        "metadata",
        "--no-deps",
        "--locked",
        "--format-version",
        "1",
        *extra_args,
    ]


def safe_rust_analyzer_config() -> dict[str, Any]:
    """Return headless ``rust-analyzer`` settings disabling build scripts and proc-macros."""
    return {
        "rust-analyzer.cargo.buildScripts.enable": False,
        "rust-analyzer.procMacro.enable": False,
    }


def safe_npm_argv(args: Sequence[str], *, manager: str = "pnpm") -> list[str]:
    """Return an npm/pnpm argv enforcing ``--ignore-scripts``."""
    argv = [manager]
    if "--ignore-scripts" not in args:
        argv.append("--ignore-scripts")
    argv.extend(args)
    return argv


def safe_foundry_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a Foundry environment dictionary forcing ``FOUNDRY_FFI=false``."""
    env = dict(base_env) if base_env is not None else {}
    env["FOUNDRY_FFI"] = "false"
    return env


def safe_yosys_argv(args: Sequence[str]) -> list[str]:
    """Return a ``yosys`` argv enforcing ``-noexec`` to block Tcl ``exec`` hooks."""
    argv = ["yosys"]
    if "-noexec" not in args:
        argv.append("-noexec")
    argv.extend(args)
    return argv


# ---------------------------------------------------------------------------
# BASANOS-HARD-02: Network Blackhole & Anti-DNS-Rebinding IP Pinning
# ---------------------------------------------------------------------------

DEFAULT_BENCHMARK_CIDR = "198.18.0.0/24"
DEFAULT_BLOCKED_PORTS: tuple[int, ...] = (4222, 5432, *range(8101, 8711))

_BLACKHOLE_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fd00::/8"),
    ipaddress.ip_network("fe80::/10"),
)

_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class NetworkBlackholeError(RuntimeError):
    """Fail-closed network containment violation (``BASANOS-HARD-02``)."""

    def __init__(self, code: str, detail: str, *, target: str = "") -> None:
        self.code = code
        self.detail = detail
        self.target = target
        suffix = f" ({target})" if target else ""
        super().__init__(f"{code}: {detail}{suffix}")


@dataclass(frozen=True, slots=True)
class PinnedTarget:
    """Validated target endpoint with pre-connect pinned IP address."""

    scheme: str
    hostname: str
    port: int
    pinned_ip: str
    resolved_ips: tuple[str, ...]
    url: str


def generate_nftables_blackhole_ruleset(
    run_id: str,
    benchmark_cidr: str = DEFAULT_BENCHMARK_CIDR,
) -> str:
    """Generate a deterministic ``nftables`` blackhole policy for ``p5``/``p6`` cells.

    Explicitly drops loopback (``127.0.0.0/8``, ``::1/128``), WireGuard/mesh
    (``10.0.0.0/8``, ``100.64.0.0/10``, ``fd00::/8``), metadata
    (``169.254.0.0/16``), and Aristoteles daemon ports (``4222, 5432, 8101-8710``)
    while permitting only *benchmark_cidr*.
    """
    if not _SAFE_RUN_ID_RE.match(run_id):
        raise ValueError(f"Invalid run_id for nftables table name: {run_id!r}")
    net = ipaddress.ip_network(benchmark_cidr, strict=False)
    table_suffix = run_id.replace("-", "_")
    allow_stmt = (
        f"ip6 daddr {net.with_prefixlen} counter accept"
        if isinstance(net, ipaddress.IPv6Network)
        else f"ip daddr {net.with_prefixlen} counter accept"
    )

    lines = [
        f"# Basanos BASANOS-HARD-02 control-plane blackhole for run {run_id}",
        f"table inet basanos_blackhole_{table_suffix} {{",
        "    chain output {",
        "        type filter hook output priority 0; policy drop;",
        "        ip daddr 127.0.0.0/8 counter drop",
        "        ip6 daddr ::1/128 counter drop",
        "        ip daddr 10.0.0.0/8 counter drop",
        "        ip daddr 100.64.0.0/10 counter drop",
        "        ip6 daddr fd00::/8 counter drop",
        "        ip daddr 169.254.0.0/16 counter drop",
        "        tcp dport { 4222, 5432, 8101-8710 } counter drop",
        "        udp dport { 4222, 5432, 8101-8710 } counter drop",
        f"        {allow_stmt}",
        "        counter drop",
        "    }",
        "    chain forward {",
        "        type filter hook forward priority 0; policy drop;",
        "        ip daddr 127.0.0.0/8 counter drop",
        "        ip6 daddr ::1/128 counter drop",
        "        ip daddr 10.0.0.0/8 counter drop",
        "        ip daddr 100.64.0.0/10 counter drop",
        "        ip6 daddr fd00::/8 counter drop",
        "        ip daddr 169.254.0.0/16 counter drop",
        "        tcp dport { 4222, 5432, 8101-8710 } counter drop",
        "        udp dport { 4222, 5432, 8101-8710 } counter drop",
        f"        {allow_stmt}",
        "        counter drop",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


def _default_resolve(hostname: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise NetworkBlackholeError(
            "DNS_REBINDING_BLOCKED",
            f"hostname resolution failed: {exc}",
            target=hostname,
        ) from exc
    seen: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in seen:
            seen.append(addr)
    return seen


def _normalize_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def validate_and_pin_target_url(
    url: str,
    *,
    resolver: Callable[[str], Sequence[str]] | None = None,
    allowed_cidrs: Sequence[str] = (DEFAULT_BENCHMARK_CIDR,),
    blocked_ports: Collection[int] = DEFAULT_BLOCKED_PORTS,
) -> PinnedTarget:
    """Resolve *url* once, reject blackholed IPs/ports, and pin the validated IP."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise NetworkBlackholeError(
            "IP_NOT_ALLOWLISTED",
            f"unsupported URL scheme or missing hostname: {url!r}",
            target=url,
        )

    hostname = parsed.hostname
    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise NetworkBlackholeError(
            "CONTROL_PLANE_PORT_BLOCKED",
            f"invalid port in URL: {exc}",
            target=url,
        ) from exc

    if port in blocked_ports:
        raise NetworkBlackholeError(
            "CONTROL_PLANE_PORT_BLOCKED",
            f"destination port {port} is a blocked control-plane daemon port",
            target=url,
        )

    raw_ips: list[str]
    try:
        literal_ip = _normalize_ip(hostname)
        raw_ips = [str(literal_ip)]
    except ValueError:
        resolved_seq = resolver(hostname) if resolver is not None else _default_resolve(hostname, port)
        raw_ips = [str(item) for item in resolved_seq]

    if not raw_ips:
        raise NetworkBlackholeError(
            "DNS_REBINDING_BLOCKED",
            "hostname resolved to zero IP addresses",
            target=url,
        )

    allowed_nets = [ipaddress.ip_network(cidr, strict=False) for cidr in allowed_cidrs]
    normalized_ips: list[str] = []

    for ip_str in raw_ips:
        try:
            ip_obj = _normalize_ip(ip_str)
        except ValueError as exc:
            raise NetworkBlackholeError(
                "DNS_REBINDING_BLOCKED",
                f"invalid resolved IP address {ip_str!r}",
                target=url,
            ) from exc

        for blocked_net in _BLACKHOLE_NETWORKS:
            if ip_obj.version == blocked_net.version and ip_obj in blocked_net:
                raise NetworkBlackholeError(
                    "DNS_REBINDING_BLOCKED",
                    f"resolved IP {ip_obj} falls inside blackholed range {blocked_net}",
                    target=url,
                )

        if not any(ip_obj.version == net.version and ip_obj in net for net in allowed_nets):
            raise NetworkBlackholeError(
                "IP_NOT_ALLOWLISTED",
                f"resolved IP {ip_obj} is outside allowed CIDRs {tuple(allowed_cidrs)}",
                target=url,
            )

        normalized_ips.append(str(ip_obj))

    return PinnedTarget(
        scheme=scheme,
        hostname=hostname,
        port=port,
        pinned_ip=normalized_ips[0],
        resolved_ips=tuple(normalized_ips),
        url=url,
    )


def validate_http_redirect(
    origin_url: str,
    location_url: str,
    *,
    resolver: Callable[[str], Sequence[str]] | None = None,
    allowed_cidrs: Sequence[str] = (DEFAULT_BENCHMARK_CIDR,),
) -> PinnedTarget:
    """Reject cross-host HTTP redirects by default and validate destination IP/port."""
    origin_parsed = urlsplit(origin_url)
    target_url = urljoin(origin_url, location_url)
    target_parsed = urlsplit(target_url)

    origin_host = (origin_parsed.hostname or "").lower()
    target_host = (target_parsed.hostname or "").lower()
    if not target_host or target_host != origin_host:
        raise NetworkBlackholeError(
            "REDIRECT_HOST_BLOCKED",
            f"cross-host redirect from {origin_host!r} to {target_host!r} is forbidden",
            target=target_url,
        )

    return validate_and_pin_target_url(
        target_url,
        resolver=resolver,
        allowed_cidrs=allowed_cidrs,
    )


# ---------------------------------------------------------------------------
# BASANOS-HARD-03: Secret-Free Worker Environment Scrubbing
# ---------------------------------------------------------------------------

_SECRET_ENV_PREFIXES: tuple[str, ...] = (
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "TYPESAFE_",
)

_SECRET_ENV_EXACT: frozenset[str] = frozenset({
    "GOOGLE_API_KEY",
})

_SECRET_ENV_SUBSTRINGS: tuple[str, ...] = (
    "DATABASE_URL",
    "POSTGRES",
    "NATS",
    "JWT",
    "SECRET",
    "TOKEN",
    "PRIVATE_KEY",
    "API_KEY",
    "ED25519",
)


def _is_secret_env_key(key: str) -> bool:
    upper = key.upper()
    if upper in _SECRET_ENV_EXACT:
        return True
    if any(upper.startswith(prefix) for prefix in _SECRET_ENV_PREFIXES):
        return True
    return any(substr in upper for substr in _SECRET_ENV_SUBSTRINGS)


def scrub_worker_environment(env: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of *env* stripped of LLM API keys and control-plane secrets."""
    return {k: v for k, v in env.items() if not _is_secret_env_key(k)}


# ---------------------------------------------------------------------------
# BASANOS-HARD-04: FrozenGrantView Immutable Tool Manifest
# ---------------------------------------------------------------------------


class ToolGrantForbiddenError(PermissionError):
    """Raised when a worker invokes an ungranted tool or attempts manifest mutation."""

    def __init__(self, *, status: int = 403, code: str, tool_name: str, detail: str = "") -> None:
        self.status = status
        self.code = code
        self.tool_name = tool_name
        msg = f"[{status}] {code}: tool={tool_name!r}"
        if detail:
            msg = f"{msg} ({detail})"
        super().__init__(msg)


class FrozenGrantView:
    """Immutable per-run tool manifest compiled before turn 0 (``BASANOS-HARD-04``)."""

    __slots__ = ("_tools", "_tool_set", "_manifest_sha256", "_frozen")

    _tools: tuple[str, ...]
    _tool_set: frozenset[str]
    _manifest_sha256: str
    _frozen: bool

    def __init__(self, permitted_tools: Iterable[str]) -> None:
        canonical = tuple(sorted({str(t).strip() for t in permitted_tools if str(t).strip()}))
        digest = self._compute_manifest_sha256(canonical)
        object.__setattr__(self, "_tools", canonical)
        object.__setattr__(self, "_tool_set", frozenset(canonical))
        object.__setattr__(self, "_manifest_sha256", digest)
        object.__setattr__(self, "_frozen", True)

    @staticmethod
    def _compute_manifest_sha256(tools: Sequence[str]) -> str:
        payload = json.dumps(list(tools), separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise ToolGrantForbiddenError(
            status=403,
            code="MANIFEST_FROZEN",
            tool_name=name,
            detail="FrozenGrantView attributes cannot be modified",
        )

    def __delattr__(self, name: str) -> NoReturn:
        raise ToolGrantForbiddenError(
            status=403,
            code="MANIFEST_FROZEN",
            tool_name=name,
            detail="FrozenGrantView attributes cannot be deleted",
        )

    @property
    def permitted_tools(self) -> frozenset[str]:
        return self._tool_set

    @property
    def manifest_sha256(self) -> str:
        return self._manifest_sha256

    def verify_integrity(self) -> bool:
        """Re-hash the canonical tool list and verify it matches ``manifest_sha256``."""
        if not isinstance(self._tools, tuple) or not isinstance(self._tool_set, frozenset):
            return False
        if set(self._tools) != set(self._tool_set):
            return False
        return self._compute_manifest_sha256(self._tools) == self._manifest_sha256

    def dispatch_check(self, tool_name: str) -> None:
        """Verify manifest integrity and fail closed (403) if *tool_name* is ungranted."""
        if not self.verify_integrity():
            raise ToolGrantForbiddenError(
                status=403,
                code="MANIFEST_INTEGRITY_VIOLATION",
                tool_name=tool_name,
                detail="FrozenGrantView manifest digest mismatch",
            )
        if tool_name not in self._tool_set:
            raise ToolGrantForbiddenError(
                status=403,
                code="TOOL_GRANT_FORBIDDEN",
                tool_name=tool_name,
                detail="tool is not in frozen pre-turn-0 manifest",
            )

    def register_tool(self, tool_name: str, *_args: Any, **_kwargs: Any) -> NoReturn:
        """Always reject mid-run tool or MCP registration with HTTP 403 semantics."""
        raise ToolGrantForbiddenError(
            status=403,
            code="MANIFEST_FROZEN",
            tool_name=tool_name,
            detail="dynamic tool/MCP registration is forbidden after turn 0",
        )


# ---------------------------------------------------------------------------
# BASANOS-HARD-05: BasanosOutputSanitizer
# ---------------------------------------------------------------------------

# ANSI CSI (\x1b[...), OSC (\x1b]...BEL/ST including OSC-52 clipboard), 2-byte ESC
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\x1b[@-Z\\-_]"
)
# Null bytes, C0/C1 control chars (preserving \n and \t), and BiDi override codepoints
_CONTROL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f]"
)
_CLOSING_TARGET_DATA_TAG_RE = re.compile(
    r"</\s*untrusted_target_data\s*>",
    re.IGNORECASE,
)

# Candidate high-entropy credential tokens (prefixed API keys, JWTs, or >=24-char dense tokens)
_KNOWN_SECRET_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{16,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
)
_CANDIDATE_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{24,}\b")


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(token)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_high_entropy_credential(token: str) -> bool:
    if len(token) < 24:
        return False
    if token.startswith("REDACTED_HIGH_ENTROPY_TOKEN"):
        return False
    has_lower = any(c.islower() for c in token)
    has_upper = any(c.isupper() for c in token)
    has_digit = any(c.isdigit() for c in token)
    # Require mixed character classes so normal long snake_case/camelCase identifiers aren't mangled.
    class_count = int(has_lower) + int(has_upper) + int(has_digit)
    if class_count < 3 and not (has_digit and (has_lower or has_upper) and len(token) >= 32):
        return False
    return _shannon_entropy(token) >= 3.8


@dataclass(frozen=True, slots=True)
class SanitizedOutput:
    """Detailed output metadata emitted by ``BasanosOutputSanitizer``."""

    wrapped: str
    sha256: str
    spilled: bool
    spill_path: Path | None
    redacted_token_count: int
    original_bytes: int


class BasanosOutputSanitizer:
    """Sanitize untrusted target data before it crosses into ``Techne`` (``BASANOS-HARD-05``)."""

    def __init__(
        self,
        *,
        max_bytes: int = 2048,
        spill_dir: Path | None = None,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.max_bytes = max_bytes
        self.spill_dir = spill_dir if spill_dir is not None else Path(".praxis/artifacts")

    @staticmethod
    def _redact_high_entropy_tokens(text: str) -> tuple[str, int]:
        redacted = 0

        def _replace_known(match: re.Match[str]) -> str:
            nonlocal redacted
            tok = match.group(0)
            redacted += 1
            return f"<REDACTED_HIGH_ENTROPY_TOKEN_LEN_{len(tok)}>"

        intermediate = _KNOWN_SECRET_PREFIX_RE.sub(_replace_known, text)

        def _replace_generic(match: re.Match[str]) -> str:
            nonlocal redacted
            tok = match.group(0)
            if _is_high_entropy_credential(tok):
                redacted += 1
                return f"<REDACTED_HIGH_ENTROPY_TOKEN_LEN_{len(tok)}>"
            return tok

        final = _CANDIDATE_TOKEN_RE.sub(_replace_generic, intermediate)
        return final, redacted

    def sanitize_detailed(self, text: str, *, source: str = "") -> SanitizedOutput:
        """Sanitize, redact, spill if ``> max_bytes``, and wrap *text* in XML fences."""
        cleaned = _ANSI_ESCAPE_RE.sub("", text)
        cleaned = _CONTROL_AND_BIDI_RE.sub("", cleaned)
        cleaned, redacted_count = self._redact_high_entropy_tokens(cleaned)
        cleaned = _CLOSING_TARGET_DATA_TAG_RE.sub("[/untrusted_target_data]", cleaned)

        clean_bytes = cleaned.encode("utf-8")
        digest = _sha256_bytes(clean_bytes)
        spilled = False
        spill_path: Path | None = None
        body = cleaned

        if len(clean_bytes) > self.max_bytes:
            self.spill_dir.mkdir(parents=True, exist_ok=True)
            spill_path = self.spill_dir / digest
            spill_path.write_bytes(clean_bytes)
            spilled = True

            notice = f"\n...[truncated; full payload spilled to {spill_path} sha256={digest}]"
            notice_bytes = notice.encode("utf-8")
            budget = max(0, self.max_bytes - len(notice_bytes))
            prefix = clean_bytes[:budget].decode("utf-8", errors="ignore")
            body = f"{prefix}{notice}"

        clean_source = _CONTROL_AND_BIDI_RE.sub("", _ANSI_ESCAPE_RE.sub("", source)).replace('"', "'")
        wrapped = (
            f'<untrusted_target_data sha256="{digest}" source="{clean_source}">\n'
            f"{body}\n"
            f"</untrusted_target_data>"
        )
        return SanitizedOutput(
            wrapped=wrapped,
            sha256=digest,
            spilled=spilled,
            spill_path=spill_path,
            redacted_token_count=redacted_count,
            original_bytes=len(clean_bytes),
        )

    def sanitize(self, text: str, *, source: str = "") -> str:
        """Return the sanitized, fenced ``<untrusted_target_data>`` envelope string."""
        return self.sanitize_detailed(text, source=source).wrapped
