"""Fetch a compiler for a target without giving the target the network. (AUDIT-203)

A confined build has no egress, so the first build of a project whose ``solc``
is not cached fails while downloading it. Turning the network on for that build
would hand it to the target's config and scripts too. Instead the compiler is
fetched here, by code the target does not control, and the build is retried
offline.

Only version numbers and ``pragma`` lines are taken from the target. Both are
matched against a strict pattern before use.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import tempfile
import urllib.request
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.runner import run

_SOLC_HOST = "https://binaries.soliditylang.org"
_VERSION_RE = re.compile(r"\d+\.\d+\.\d+\Z")
_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([0-9.^~<>=|\s\-x*]{1,80});")
_OFFLINE_RE = re.compile(
    r"binaries\.soliditylang\.org|Network is unreachable|dns error|EAI_AGAIN|ENOTFOUND"
    r"|Couldn't download compiler|HH50[0-9]|Failed to install solc",
    re.IGNORECASE)
_MAX_COMPILER_BYTES = 200 * 1024 * 1024


def wanted_a_download(output: str) -> bool:
    """Whether a build failed because the confined tool could not dial out."""
    return bool(_OFFLINE_RE.search(output or ""))


def source_pragmas(files: list[Path]) -> list[str]:
    seen: dict[str, None] = {}
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _PRAGMA_RE.finditer(text):
            seen[" ".join(m.group(1).split())] = None
    return list(seen)


def prefetch_foundry(pragmas: list[str], versions: list[str]) -> str:
    """Let forge install the compilers for *pragmas*, in an empty project.

    Forge does the choosing so that it picks what the real build will pick.
    Returns the failure text, or ``""``.
    """
    exact = [f"={v}" for v in versions if _VERSION_RE.match(v)]
    wanted = [p for p in dict.fromkeys([*pragmas, *exact]) if p]
    if not wanted:
        return "no compiler version declared by the target"
    with tempfile.TemporaryDirectory(prefix="audit-core-solc-") as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        write_text(root / "foundry.toml", '[profile.default]\nsrc = "src"\n')
        for i, pragma in enumerate(wanted[:40]):
            write_text(root / "src" / f"P{i}.sol",
                       f"pragma solidity {pragma};\ncontract P{i} {{}}\n")
        r = run(["forge", "build"], cwd=root, timeout=300, network=True)
    return "" if r.returncode == 0 else (r.stderr or r.stdout or "").strip()[-400:]


def _fetch(url: str) -> bytes:
    # The host answers 403 to urllib's default client name.
    request = urllib.request.Request(url, headers={"User-Agent": "curl/8"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=60) as resp:  # noqa: S310 - fixed https host
        data: bytes = resp.read(_MAX_COMPILER_BYTES + 1)
    if len(data) > _MAX_COMPILER_BYTES:
        raise ValueError(f"{url} is larger than {_MAX_COMPILER_BYTES} bytes")
    return data


def prefetch_hardhat(versions: list[str], *, home: Path | None = None) -> str:
    """Place each solc release where hardhat looks for it, checksum verified.

    Hardhat cannot be asked to do this itself: it evaluates the target's
    ``hardhat.config.js`` before it downloads anything. Returns the failure
    text, or ``""``.
    """
    exact = [v for v in dict.fromkeys(versions) if _VERSION_RE.match(v)]
    if not exact:
        return "no exact compiler version in hardhat.config"
    system = {"Linux": "linux-amd64", "Darwin": "macosx-amd64"}.get(platform.system())
    if system is None or (system == "linux-amd64" and platform.machine() != "x86_64"):
        return f"no native solc builds for {platform.system()} {platform.machine()}"
    cache = (home or Path.home()) / ".cache" / "hardhat-nodejs"
    try:
        listing = _fetch(f"{_SOLC_HOST}/{system}/list.json")
        index = json.loads(listing)
        by_version = {b["version"]: b for b in index["builds"] if not b.get("prerelease")}
        for version in exact:
            build = by_version.get(version)
            if build is None:
                return f"solc {version} is not published for {system}"
            name = Path(str(build["path"])).name
            folders = [cache / f"compilers-v{n}" / system for n in (2, 3)]
            if all((f / name).is_file() for f in folders):
                continue
            blob = _fetch(f"{_SOLC_HOST}/{system}/{name}")
            digest = "0x" + hashlib.sha256(blob).hexdigest()
            if digest != build["sha256"]:
                return f"solc {version}: checksum mismatch, not installed"
            for folder in folders:
                folder.mkdir(parents=True, exist_ok=True)
                _install(folder / name, blob, 0o755)
                _install(folder / "list.json", listing, 0o644)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return f"{type(exc).__name__}: {exc}"
    return ""


def _install(path: Path, data: bytes, mode: int) -> None:
    """Rename into place, so a build never executes half a compiler."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
