"""Crate-dependency fingerprinting for Rust projects.

Parses ``Cargo.toml`` dependency tables (and, when present, pinned versions from
``Cargo.lock``) into a flat, deduplicated list of crates. Used by every
Rust-family pack to record its dependency surface and to spot risky or outdated
crates during triage.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

_DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
# Matches a table header like [dependencies] or [target.'cfg(...)'.dependencies].
_SECTION_RE = re.compile(r"^\s*\[(?P<name>[^\]]+)\]\s*$")
# name = "1.2.3"   |   name = { version = "1.2.3", ... }   |   name = { git = ... }
_SIMPLE_RE = re.compile(r'^\s*(?P<name>[A-Za-z0-9_-]+)\s*=\s*"(?P<version>[^"]*)"')
_TABLE_RE = re.compile(r'^\s*(?P<name>[A-Za-z0-9_-]+)\s*=\s*\{(?P<body>.*)\}')


@dataclass(frozen=True)
class Crate:
    name: str
    version: str = ""
    kind: str = "dependencies"  # which table it came from
    source: str = "crates.io"   # crates.io | git | path


def _section_kind(header: str) -> str | None:
    """Return the dependency kind for a section header, or None if not a dep table."""
    tail = header.strip().split(".")[-1].strip()
    return tail if tail in _DEP_SECTIONS else None


def parse_manifest(text: str) -> list[Crate]:
    """Parse one Cargo.toml's dependency tables into crates."""
    crates: list[Crate] = []
    kind: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        sec = _SECTION_RE.match(line)
        if sec:
            kind = _section_kind(sec.group("name"))
            continue
        if kind is None:
            continue
        m = _SIMPLE_RE.match(line)
        if m:
            crates.append(Crate(m.group("name"), m.group("version"), kind))
            continue
        m = _TABLE_RE.match(line)
        if m:
            body = m.group("body")
            vm = re.search(r'version\s*=\s*"([^"]*)"', body)
            source = "crates.io"
            if "git" in body:
                source = "git"
            elif "path" in body:
                source = "path"
            crates.append(
                Crate(m.group("name"), vm.group(1) if vm else "", kind, source)
            )
    return crates


def _lock_versions(root: Path) -> dict[str, str]:
    """Pinned versions from Cargo.lock, if present (name -> version)."""
    lock = root / "Cargo.lock"
    if not lock.is_file():
        return {}
    versions: dict[str, str] = {}
    name = ""
    try:
        lines = lock.read_text(errors="replace").splitlines()
    except OSError:
        return {}
    for line in lines:
        s = line.strip()
        if s == "[[package]]":
            name = ""
        elif s.startswith("name"):
            m = re.search(r'"([^"]+)"', s)
            name = m.group(1) if m else ""
        elif s.startswith("version") and name:
            m = re.search(r'"([^"]+)"', s)
            if m:
                versions[name] = m.group(1)
    return versions


def fingerprint_crates(root: Path) -> list[Crate]:
    """Walk *root* for Cargo.toml files and return a deduplicated crate list.

    Versions are backfilled from Cargo.lock when a manifest left them implicit
    (e.g. a workspace dependency). Results are sorted by name for stability.
    """
    locks = _lock_versions(root)
    by_name: dict[str, Crate] = {}
    for cargo in sorted(root.rglob("Cargo.toml")):
        if "target" in cargo.parts:
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        for crate in parse_manifest(text):
            version = crate.version or locks.get(crate.name, "")
            # Prefer the first non-empty version seen for a crate name.
            prior = by_name.get(crate.name)
            if prior is None or (not prior.version and version):
                by_name[crate.name] = Crate(crate.name, version, crate.kind, crate.source)
    return [by_name[k] for k in sorted(by_name)]


def to_dicts(crates: list[Crate]) -> list[dict]:
    return [asdict(c) for c in crates]
