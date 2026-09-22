"""
Phase 0.7 — SBOM & Lockfile Ingestion

Replaces the hand-typed dependency list with lockfile ingestion: parse the
lockfile(s), resolve remappings to learn what the compiler *actually* pulls in,
record pinned versions, and flag everything unpinned. Emits ``sbom.json``.

Offline-first: parses files already in the repo (package.json, lockfiles,
remappings.txt, foundry.toml, .gitmodules). External tools (npm ls, osv-scanner)
are optional; their absence degrades gracefully to the static parse.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import NamedTuple

from audit_core.models import (
    AdvisoryMatch,
    DependencyPin,
    Remapping,
    Sbom,
    UnpinnedDep,
)
from audit_core.runner import log

PHASE = "0.7"

# A small offline slice of the official solc known-bugs list, keyed by the
# exact compiler version. Cross-referenced when the pragma/foundry pin resolves.
# (Distilled from soljson bugs.json — high-impact entries only.)
#
# NOTE: PUSH0 is deliberately NOT an entry here. It is not a single-version bug
# but a *range* default (solc >= 0.8.20 emits PUSH0), so it is handled with
# target-chain awareness in run_sbom — see _emits_push0_by_default().
_SOLC_KNOWN_BUGS: dict[str, list[str]] = {
    "0.8.13": ["Head-overflow bug in calldata tuple ABI-reencoding "
               "(fixed in 0.8.16)"],
    "0.8.14": ["ABI-reencoding of calldata head-overflow (fixed in 0.8.16)"],
    "0.8.15": ["ABI-reencoding calldata head-overflow; "
               "inline-assembly memory side-effect stripping (fixed 0.8.16)"],
}


# ── PUSH0 / evmVersion range logic ──────────────────────────────────────────
#
# solc >= 0.8.20 changed the default evmVersion to shanghai (later cancun),
# which emits the PUSH0 opcode. PUSH0 reverts on chains that have not shipped
# the Shanghai upgrade, so a >= 0.8.20 build is unsafe unless it pins
# evmVersion=paris (or earlier) or every target chain supports PUSH0.
_PUSH0_MIN_SOLC: tuple[int, int, int] = (0, 8, 20)

# evmVersions at/after "shanghai" emit PUSH0; these earlier ones do not, so an
# explicit pin to any of them mitigates the hazard.
_PRE_PUSH0_EVM_VERSIONS: frozenset[str] = frozenset({
    "homestead", "tangerinewhistle", "spuriousdragon", "byzantium",
    "constantinople", "petersburg", "istanbul", "berlin", "london", "paris",
})


class _Advisory(NamedTuple):
    """One offline dependency advisory; ``ranges`` are half-open [lo, fixed)."""

    id: str
    summary: str
    severity: str
    ranges: tuple[tuple[str, str], ...]


# Real, well-known OpenZeppelin Contracts advisories (they also cover the
# ``*-upgradeable`` package). A pin to e.g. 4.9.3 surfaces GHSA-9vx6.
_OZ_ADVISORIES: list[_Advisory] = [
    _Advisory(
        id="GHSA-9vx6-7xxf-x967",
        summary=("Multicall + ERC2771Context: duplicated subcall execution "
                 "lets a relayed call spoof _msgSender()"),
        severity="high",
        ranges=(("3.4.0", "4.9.4"), ("5.0.0", "5.0.1")),
    ),
    _Advisory(
        id="GHSA-wprv-93r4-jj2p",
        summary=("GovernorVotesQuorumFraction: a quorum-numerator update can "
                 "retroactively flip the outcome of past proposals"),
        severity="medium",
        ranges=(("4.3.0", "4.7.2"),),
    ),
]

# A small offline slice of dependency advisories, matched by semver-range
# containment against *resolved* pins — the same shape osv-scanner / npm-audit
# report. Deliberately tiny and high-signal (mirrors _SOLC_KNOWN_BUGS); wiring
# a live osv-scanner remains optional and degrades gracefully to this slice.
_DEPENDENCY_ADVISORIES: dict[str, list[_Advisory]] = {
    "@openzeppelin/contracts": _OZ_ADVISORIES,
    "@openzeppelin/contracts-upgradeable": _OZ_ADVISORIES,
}

# The advisory slice is keyed on npm package names, but the dominant Foundry
# install path vendors a dependency as a git submodule under ``lib/`` whose pin
# name is the *git repo* name, not the npm name (``openzeppelin-contracts`` vs
# ``@openzeppelin/contracts``). Map the known git-dir names back to the npm key
# so submodule pins aren't a blind spot for the cross-reference.
_ADVISORY_NAME_ALIASES: dict[str, str] = {
    "openzeppelin-contracts": "@openzeppelin/contracts",
    "openzeppelin-contracts-upgradeable": "@openzeppelin/contracts-upgradeable",
}


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── input readers ───────────────────────────────────────────────────────────

def _load_json_file(path: Path) -> tuple[object | None, bool]:
    """Read a JSON manifest → ``(data, parsed_ok)``.

    Read as ``utf-8-sig`` so a BOM-prefixed manifest parses: npm itself accepts
    a BOM and Windows/VS Code-authored package.json files routinely carry one,
    but ``json.loads`` chokes on the decoded U+FEFF. The ``parsed_ok`` flag lets
    callers tell "this repo declares no dependencies" apart from "the manifest
    could not be read" — the failure used to be swallowed, so the SBOM asserted
    a dependency-free repo instead of a parse failure (#2734).
    """
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None, False
    try:
        return json.loads(text), True
    except json.JSONDecodeError:
        return None, False


def _foundry_config(repo: Path) -> tuple[dict, str]:
    """Parse foundry.toml → ``(effective table, raw text)``.

    foundry.toml is TOML, but it used to be scraped with bare regexes, so a
    *commented-out* line won over the live setting: ``# solc = "0.8.13"`` above
    ``solc = "0.8.26"`` produced the wrong compiler pin, a fabricated known-bug
    advisory for a build that never used 0.8.13, a suppressed PUSH0 analysis and
    a stale remapping set (#2576). Parse with ``tomllib`` and overlay
    ``[profile.default]`` on the top level. The raw text is returned so callers
    keep the historical regex scrape as a fallback for a file tomllib rejects —
    a malformed config degrades, it does not vanish.
    """
    ft = repo / "foundry.toml"
    if not ft.is_file():
        return {}, ""
    try:
        text = ft.read_text(errors="replace")
    except OSError:
        return {}, ""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}, text
    merged = dict(data)
    profile = data.get("profile")
    if isinstance(profile, dict) and isinstance(profile.get("default"), dict):
        merged.update(profile["default"])
    return merged, text


# ── lockfile discovery ──────────────────────────────────────────────────────

_LOCKFILES = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "soldeer.lock",
    "bun.lockb",
)


def find_lockfiles(repo: Path) -> list[str]:
    found = [name for name in _LOCKFILES if (repo / name).is_file()]
    if (repo / ".gitmodules").is_file():
        found.append(".gitmodules")
    return found


def _sbom_roots(repo: Path) -> list[Path]:
    """Every project directory the SBOM probes, shallowest first. (#3549)

    The repo root is always included, even when it carries no build config of
    its own: a `.gitmodules` or a bare `remappings.txt` lives there in layouts
    that put the npm projects one level down, and dropping the root would trade
    one blind spot for another.
    """
    from audit_core.phases.p0_scoping.scope_recon import project_roots

    try:
        found = project_roots(repo)
    except OSError:
        return [repo]
    return [repo] + [r for r in found if r != repo]


# ── remapping resolution ────────────────────────────────────────────────────

def parse_remappings(repo: Path) -> list[Remapping]:
    """Read remappings.txt and foundry.toml remappings — prefix → concrete path."""
    entries: dict[str, str] = {}

    rt = repo / "remappings.txt"
    if rt.is_file():
        for line in rt.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            prefix, _, target = line.partition("=")
            entries[prefix.strip()] = target.strip()

    # foundry.toml remappings come from the parsed TOML so a commented-out
    # array can no longer shadow the live one (#2576); the regex scrape stays
    # as the fallback for a config tomllib rejects.
    config, raw_toml = _foundry_config(repo)
    declared: list[str] = []
    value = config.get("remappings")
    if isinstance(value, list):
        declared = [v for v in value if isinstance(v, str)]
    elif raw_toml and not config:
        m = re.search(r"remappings\s*=\s*\[(.*?)\]", raw_toml, re.DOTALL)
        if m:
            declared = re.findall(r'["\']([^"\']+)["\']', m.group(1))
    for item in declared:
        if "=" in item:
            prefix, _, target = item.partition("=")
            entries.setdefault(prefix.strip(), target.strip())

    remaps: list[Remapping] = []
    for prefix, target in sorted(entries.items()):
        remaps.append(Remapping(
            prefix=prefix,
            target=target,
            resolvesToSubmodule=target.startswith("lib/"),
        ))
    return remaps


# ── npm/js dependencies ─────────────────────────────────────────────────────

# A version spec floats (is not a single concrete pin) when it carries any
# range grammar: caret/tilde prefixes, a comparator (>, <), a hyphen or ``||``
# set, or an ``x``/``*`` wildcard *segment*. The wildcard must be a whole
# version segment (start or after ``.``, up to the next ``.`` or end) so that a
# literal ``x`` inside a pre-release tag (``1.0.0-x.7``) is not misread.
_RANGE_RE = re.compile(
    r"^[\^~]"                     # caret / tilde range
    r"|(?:^|\.)[xX*](?=\.|$)"     # x / * wildcard occupying a whole segment
    r"|\s-\s"                     # hyphen range (1.0.0 - 2.0.0)
    r"|\|\|"                      # or-range (1 || 2)
    r"|[<>]"                      # comparator range (>=4.0.0)
)

# npm dist-tags resolve to whatever the registry currently points them at, so
# they float across publishes exactly like a range. ``latest``/``*`` keep the
# historical "wildcard" reason; the rest are labelled "dist-tag".
_NPM_DIST_TAGS: frozenset[str] = frozenset({
    "next", "beta", "alpha", "canary", "rc", "nightly", "experimental",
    "stable", "dev", "edge",
})

# npm also accepts specs that carry no semver at all — a git URL, the
# ``github:`` shorthand, an ``npm:`` alias, a ``file:``/``link:`` path or the
# ``workspace:`` protocol. None of them match the semver-range grammar, so they
# used to fall through as *exact pins* even though a branch-tracking git dep
# resolves to a different commit on every install — the strongest form of
# floating was the one form that went unflagged (#2754).
_PROTOCOL_REASONS: tuple[tuple[str, str], ...] = (
    ("github:", "git-url"),
    ("gitlab:", "git-url"),
    ("bitbucket:", "git-url"),
    ("git+", "git-url"),
    ("git:", "git-url"),
    ("http:", "remote-url"),
    ("https:", "remote-url"),
    ("file:", "local-path"),
    ("link:", "local-path"),
    ("portal:", "local-path"),
    ("workspace:", "workspace-protocol"),
)

# A ``#<40-hex>`` (or ``#commit=<40-hex>``) ref on a git spec IS an immutable
# pin; a branch/tag ref is not.
_GIT_SHA_REF_RE = re.compile(r"#(?:commit=)?[0-9a-fA-F]{40}$")

# npm's bare GitHub shorthand: ``owner/repo`` with an optional ``#ref``.
_GITHUB_SHORTHAND_RE = re.compile(r"^[\w.-]+/[\w.-]+(?:#\S+)?$")


def _unpinned_reason(spec: str) -> str | None:
    """Classify *why* a version spec floats, or ``None`` when it's an exact pin.

    Mirrors npm's range grammar so the ``UnpinnedDep.reason`` label is accurate:
    a caret spec is "caret-range", a comparator such as ``>=4.0.0`` is
    "comparator-range", etc. — previously every non-tilde, non-wildcard spec was
    mislabelled "caret-range". Non-registry specs (git/github/file/workspace/npm
    alias) are classified by protocol rather than silently read as pins (#2754).
    """
    s = spec.strip()
    if not s:
        return "wildcard"  # npm treats an empty spec exactly like "*"
    if s in ("*", "latest"):
        return "wildcard"
    lowered = s.lower()
    if lowered in _NPM_DIST_TAGS:
        return "dist-tag"
    if lowered.startswith("npm:"):
        # An alias re-points the name; the real spec is what follows the LAST
        # "@" (a leading "@" belongs to the scope). No version means "latest".
        alias = s[4:]
        target = alias.rpartition("@")[2] if "@" in alias[1:] else ""
        return _unpinned_reason(target) if target else "wildcard"
    for proto, reason in _PROTOCOL_REASONS:
        if lowered.startswith(proto):
            return None if _GIT_SHA_REF_RE.search(s) else reason
    if _GITHUB_SHORTHAND_RE.match(s):
        return None if _GIT_SHA_REF_RE.search(s) else "git-url"
    # npm treats an incomplete numeric version as a range, not an exact pin:
    # "1" == >=1.0.0 <2.0.0 and "1.2" == >=1.2.0 <1.3.0. These carry none of the
    # explicit range grammar below, so without this check they'd be silently
    # recorded as concrete pins and escape the unpinned flag (inconsistent with
    # "1.2.x", which is flagged). A full major.minor.patch (two dots) is a pin.
    core = s.lstrip("=vV")
    if re.fullmatch(r"\d+(?:\.\d+)?", core):
        return "partial-range"
    if not _RANGE_RE.search(s):
        # No range grammar and no known protocol: only a concrete
        # major.minor.patch is evidence of a pin. Anything else is a spec we
        # cannot confirm resolves to one build — say so rather than imply it
        # does ("empty ≠ clean" applies to pinned-ness too). (#2754)
        return None if _is_exact_pin(core) else "unrecognized-spec"
    if s.startswith("^"):
        return "caret-range"
    if s.startswith("~"):
        return "tilde-range"
    if s.startswith((">", "<")):
        return "comparator-range"
    if "||" in s:
        return "or-range"
    if re.search(r"\s-\s", s):
        return "hyphen-range"
    if re.search(r"(?:^|\.)[xX*](?=\.|$)", s):
        return "x-range"
    return "range"


# Every declared section is a component of the build; peerDependencies and
# optionalDependencies used to be ignored outright (#3022).
_MANIFEST_SECTIONS = (
    "dependencies", "devDependencies", "peerDependencies",
    "optionalDependencies",
)

# Recorded when a manifest exists but cannot be read. "empty ≠ clean": a
# manifest that failed to parse must never render as "this repo has no
# dependencies" (#2734).
_UNPARSEABLE_MANIFEST = "unparseable-manifest"


def parse_package_json(repo: Path) -> tuple[list[DependencyPin], list[UnpinnedDep]]:
    """Direct JS deps from package.json + range detection (unpinned).

    Reads every declared section (peer/optional included) and keys the result by
    package name, so a package listed in both ``dependencies`` and
    ``devDependencies`` is one component rather than two — it used to be
    double-counted in the inventory and resolved twice against the lockfile
    (#3022). A manifest that is present but unreadable comes back as an
    ``unparseable-manifest`` unpinned entry instead of a silent empty list.
    """
    pkg = repo / "package.json"
    if not pkg.is_file():
        return [], []
    data, ok = _load_json_file(pkg)
    if not ok or not isinstance(data, dict):
        # Unreadable, or a non-object top level (null, list, scalar) that is not
        # a valid manifest: degrade to "no direct deps" rather than crashing
        # run_sbom, but record *why* — a parse failure is not evidence of a
        # dependency-free repo (#2734).
        return [], [UnpinnedDep(
            name="package.json", declared="",
            reason=_UNPARSEABLE_MANIFEST, source="npm")]

    direct: dict[str, DependencyPin] = {}
    unpinned: list[UnpinnedDep] = []
    for section in _MANIFEST_SECTIONS:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue  # a non-object dependency section is malformed — skip it
        for name, spec in deps.items():
            if name in direct:
                continue  # already declared in an earlier section (#3022)
            spec = str(spec)
            direct[name] = DependencyPin(
                name=name, version=spec, source="npm")
            reason = _unpinned_reason(spec)
            if reason is not None:
                unpinned.append(UnpinnedDep(
                    name=name, declared=spec, reason=reason, source="npm"))
    return list(direct.values()), unpinned


def _lock_node_version(node: object) -> tuple[str, str]:
    """Extract ``(version, integrity)`` from a lockfile package node.

    Lockfile values are just JSON: a hand-edited or machine-generated
    ``"version": 4.9`` (a number, not a string) used to be copied verbatim into
    ``DependencyPin.version`` and then blew up ``_is_exact_pin`` with
    ``AttributeError: 'float' object has no attribute 'strip'``, aborting the
    whole phase with no sbom.json written instead of degrading (#2724).
    Non-string values are ignored.
    """
    if not isinstance(node, dict):
        return "", ""
    version = node.get("version")
    if not isinstance(version, str) or not version:
        return "", ""
    integrity = node.get("integrity")
    return version, integrity if isinstance(integrity, str) else ""


def _npm_lock_entries(data: dict) -> list[tuple[str, str, str]]:
    """Flatten package-lock.json into ``[(name, version, integrity)]``.

    Walks both the v2/v3 ``packages`` map (keys such as
    ``node_modules/a/node_modules/b``) and the v1 ``dependencies`` tree so the
    *installed* component set — not just the hand-declared one — is recovered
    from the lockfile this module already opened. ``transitiveDependencies``
    was previously never populated by any code path, so a vulnerable package
    pulled in transitively was invisible to the advisory cross-reference
    (#2744). Deduped on ``(name, version)``.
    """
    entries: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(name: str, node: object) -> None:
        version, integrity = _lock_node_version(node)
        if not name or not version or (name, version) in seen:
            return
        seen.add((name, version))
        entries.append((name, version, integrity))

    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, node in packages.items():
            if not isinstance(key, str) or "node_modules/" not in key:
                continue  # "" is the root project, not a dependency
            _add(key.rpartition("node_modules/")[2], node)

    def _walk(tree: object) -> None:
        if not isinstance(tree, dict):
            return
        for name, node in tree.items():
            if not isinstance(name, str):
                continue
            _add(name, node)
            if isinstance(node, dict):
                _walk(node.get("dependencies"))

    _walk(data.get("dependencies"))
    return entries


def _resolve_lock_versions(
    repo: Path, direct: list[DependencyPin],
) -> tuple[list[DependencyPin], list[str]]:
    """Resolve declared ranges from package-lock.json.

    Returns ``(transitive pins, degradation notes)``. A lockfile that is present
    but unreadable yields a note rather than silence, so "no transitive
    components" is never mistaken for a clean, resolved tree (#2734, #2744).
    """
    lock = repo / "package-lock.json"
    if not lock.is_file():
        return [], []
    data, ok = _load_json_file(lock)
    if not ok:
        return [], ["package-lock.json is present but could not be parsed. "
                    "Declared ranges are UNRESOLVED, not pinned."]
    if not isinstance(data, dict):
        # a non-object lockfile is malformed — leave declared pins as-is
        return [], ["package-lock.json is not a JSON object. Declared ranges "
                    "are UNRESOLVED, not pinned."]
    packages = data.get("packages")
    if not isinstance(packages, dict):
        packages = {}
    deps_map = data.get("dependencies")
    if not isinstance(deps_map, dict):
        deps_map = {}
    for pin in direct:
        # The hoisted top-level entry is the one a direct dep resolves to.
        version, integrity = _lock_node_version(
            packages.get(f"node_modules/{pin.name}"))
        if not version:
            version, integrity = _lock_node_version(deps_map.get(pin.name))
        if version:
            pin.version = version
            pin.integrity = integrity
            pin.source = "npm-locked"

    direct_names = {pin.name for pin in direct}
    transitive = [
        DependencyPin(name=name, version=version, source="npm-locked",
                      integrity=integrity)
        for name, version, integrity in _npm_lock_entries(data)
        if name not in direct_names
    ]
    return transitive, []


# ── non-npm lockfiles ───────────────────────────────────────────────────────
#
# find_lockfiles() advertises yarn/pnpm/bun/soldeer locks, but only
# package-lock.json was ever read: a yarn-based target kept its declared range
# as its "pin", so the advisory cross-reference found nothing and the advisory
# outcome flipped on package-manager choice alone (#2740). These resolvers are
# deliberately tolerant line scanners — no new dependency — and any format that
# stays unresolved is recorded as an explicit gap, never as a clean result.

def _parse_yarn_lock(text: str) -> dict[str, list[tuple[str, str]]]:
    """yarn.lock (v1 and berry) → ``name -> [(declared range, version)]``."""
    resolved: dict[str, list[tuple[str, str]]] = {}
    descriptors: list[tuple[str, str]] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            # Entry header: comma-separated ``name@range`` descriptors,
            # optionally quoted, terminated by ":".
            descriptors = []
            for part in line.rstrip().rstrip(":").split(","):
                name, _, spec = part.strip().strip("\"'").rpartition("@")
                if name:
                    # berry writes the protocol inline (``npm:^4.7.0``).
                    descriptors.append((name, spec.partition(":")[2] or spec))
            continue
        m = re.match(r'\s+version:?\s+"?([^"\s]+)"?\s*$', line)
        if m and descriptors:
            for name, spec in descriptors:
                resolved.setdefault(name, []).append((spec, m.group(1)))
            descriptors = []
    return resolved


# pnpm keys a package as ``/name/1.2.3:`` (v5), ``/name@1.2.3:`` (v6) or
# ``'name@1.2.3':`` (v9), optionally with a peer-dep suffix we stop before.
_PNPM_ENTRY_RE = re.compile(
    r"^\s+'?/?(?P<name>@[\w.-]+/[\w.-]+|[\w.-]+)"
    r"[@/](?P<version>\d+\.\d+\.\d+[\w.+-]*)'?\s*:",
    re.MULTILINE,
)


def _parse_pnpm_lock(text: str) -> dict[str, list[tuple[str, str]]]:
    """pnpm-lock.yaml → ``name -> [("", version)]`` (tolerant line scan)."""
    resolved: dict[str, list[tuple[str, str]]] = {}
    for m in _PNPM_ENTRY_RE.finditer(text):
        entries = resolved.setdefault(m.group("name"), [])
        if ("", m.group("version")) not in entries:
            entries.append(("", m.group("version")))
    return resolved


def _parse_soldeer_lock(text: str) -> dict[str, list[tuple[str, str]]]:
    """soldeer.lock → ``name -> [("", version)]`` (``[[dependencies]]`` TOML)."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}
    resolved: dict[str, list[tuple[str, str]]] = {}
    for entry in data.get("dependencies") or []:
        if not isinstance(entry, dict):
            continue
        name, version = entry.get("name"), entry.get("version")
        if isinstance(name, str) and isinstance(version, str) and version:
            resolved.setdefault(name, []).append(("", version))
    return resolved


_ALT_LOCK_PARSERS = {
    "yarn.lock": ("yarn-locked", _parse_yarn_lock),
    "pnpm-lock.yaml": ("pnpm-locked", _parse_pnpm_lock),
    "soldeer.lock": ("soldeer-locked", _parse_soldeer_lock),
}


def _apply_resolved(
    direct: list[DependencyPin],
    resolved: dict[str, list[tuple[str, str]]],
    source: str,
) -> list[DependencyPin]:
    """Rewrite unresolved direct pins from ``resolved``; return the extras.

    A pin is only rewritten when the lockfile is unambiguous about it — the
    entry whose declared descriptor *is* this pin's range, or a single recorded
    version. A guessed "resolved" version would fabricate or hide an advisory,
    which costs an auditor as much as the missed pin does, so ambiguity leaves
    the declared range standing (#2740).
    """
    direct_names = {pin.name for pin in direct}
    for pin in direct:
        if pin.source != "npm":
            continue  # already resolved by an earlier (higher-fidelity) lock
        candidates = resolved.get(pin.name)
        if not candidates:
            continue
        exact = [v for spec, v in candidates if spec == pin.version]
        versions = list(dict.fromkeys(v for _, v in candidates))
        if exact:
            pin.version, pin.source = exact[0], source
        elif len(versions) == 1:
            pin.version, pin.source = versions[0], source
    return [DependencyPin(name=name, version=version, source=source)
            for name, entries in resolved.items() if name not in direct_names
            for version in dict.fromkeys(v for _, v in entries)]


def _resolve_alt_lockfiles(
    repo: Path, lockfiles: list[str], direct: list[DependencyPin],
) -> tuple[list[DependencyPin], list[str]]:
    """Resolve pins against the non-npm lockfiles; return extras + gap notes."""
    transitive: list[DependencyPin] = []
    notes: list[str] = []
    for lockfile in lockfiles:
        if lockfile == "bun.lockb":
            notes.append("bun.lockb is a binary lockfile, so its pins were not "
                         "read. Run `bun install --yarn` for a text lock.")
            continue
        spec = _ALT_LOCK_PARSERS.get(lockfile)
        if spec is None:
            continue  # package-lock.json / .gitmodules handled elsewhere
        source, parser = spec
        try:
            text = (repo / lockfile).read_text(errors="replace")
        except OSError:
            text = ""
        resolved = parser(text) if text else {}
        if not resolved:
            notes.append(f"{lockfile} present but no versions could be read "
                         "from it. Declared ranges are UNRESOLVED.")
            continue
        transitive.extend(_apply_resolved(direct, resolved, source))
    return transitive, notes


def _dedup_pins(pins: list[DependencyPin]) -> list[DependencyPin]:
    """Collapse duplicate ``(name, version)`` component entries."""
    seen: set[tuple[str, str]] = set()
    out: list[DependencyPin] = []
    for pin in pins:
        if (pin.name, pin.version) in seen:
            continue
        seen.add((pin.name, pin.version))
        out.append(pin)
    return out


# ── foundry submodules ──────────────────────────────────────────────────────


def parse_gitmodules(text: str) -> tuple[list[str], dict[str, str]]:
    """``(declared paths, path → tracked branch)`` from a ``.gitmodules`` body.

    Key order inside a ``[submodule]`` section is not constrained by git, and
    hand-edited / tool-written files routinely put url or branch before path.
    The old scan never reset state on a section header, so a branch declared
    ahead of its own path was attributed to the *previous* submodule — one
    false "floating branch" plus one genuinely floating submodule missed
    entirely, both in sbom.unpinned. Collect per section and associate only at
    the section end. (#2730)

    Split out of :func:`parse_submodules` so ``provenance_check`` reads
    declarations through the same parser rather than growing a second one that
    drifts from this. (#3742)
    """
    branches: dict[str, str] = {}
    paths: list[str] = []
    cur_path = ""
    cur_branch = ""

    def _flush_section() -> None:
        nonlocal cur_path, cur_branch
        if cur_path:
            paths.append(cur_path)
            if cur_branch:
                branches[cur_path] = cur_branch
        cur_path = ""
        cur_branch = ""

    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[submodule"):
            _flush_section()
        elif re.match(r"path\s*=", line):
            cur_path = line.partition("=")[2].strip()
        elif re.match(r"branch\s*=", line):
            cur_branch = line.partition("=")[2].strip()
    _flush_section()
    return paths, branches


def parse_submodules(
    repo: Path, *, output_dir: Path | None = None, rel_prefix: str = "",
) -> tuple[list[DependencyPin], list[UnpinnedDep]]:
    """Foundry lib/ pins from .gitmodules + git submodule status.

    When ``output_dir`` is given, the raw ``git submodule status`` output is
    persisted under ``<output_dir>/raw/`` for provenance (it is otherwise only
    consumed to extract the pinned SHAs and then discarded).

    *rel_prefix* anchors the recorded paths back to the repo when *repo* is a
    build root one level down; ``git submodule status`` prints relative to the
    directory it is asked. Every other half of this SBOM already reads every
    project root (#3549) and this one still read the repo root alone, so a
    workspace whose `.gitmodules` lives in a member project reported
    ``submodules: 0``. (#3742)
    """
    gm = repo / ".gitmodules"
    if not gm.is_file():
        return [], []

    # Parse .gitmodules for path + optional branch (branch => unpinned).
    paths, branches = parse_gitmodules(gm.read_text(errors="replace"))

    # git submodule status gives the pinned commit SHA per path.
    shas: dict[str, str] = {}
    from audit_core.runner import run, save_raw, which

    if which("git"):
        r = run(["git", "submodule", "status"], cwd=repo)
        # One raw file per root, or the last root overwrites every earlier one.
        label = "submodule-status"
        if rel_prefix:
            label += "-" + rel_prefix.replace("/", "-")
        save_raw(output_dir, label, r.stdout)
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                parts = line.strip().lstrip("-+U").split()
                if len(parts) >= 2:
                    shas[parts[1]] = parts[0]

    pins: list[DependencyPin] = []
    unpinned: list[UnpinnedDep] = []
    for path in paths:
        sha = shas.get(path, "")
        anchored = f"{rel_prefix}/{path}" if rel_prefix else path
        pins.append(DependencyPin(
            name=Path(path).name, version=sha, source="submodule",
            resolvedPath=anchored))
        if not sha:
            unpinned.append(UnpinnedDep(
                name=Path(path).name, declared=anchored,
                reason="unresolved-submodule-pin", source="submodule"))
        if path in branches:
            unpinned.append(UnpinnedDep(
                name=Path(path).name, declared=branches[path],
                reason="branch-submodule", source="submodule"))
    return pins, unpinned


# ── compiler pin ────────────────────────────────────────────────────────────

def detect_compiler(repo: Path) -> tuple[str, bool]:
    """Resolve the pinned solc version from foundry.toml or pragmas.

    Returns (version, pinned). ``pinned`` is False when only a caret range
    (``^0.8.0``) is found — the build can float across patch releases. A
    range-only source tree returns the observed range text rather than "": the
    caller gates the unpinned-compiler flag on a non-empty version, so the
    commonest unpinned case (every pragma a caret) went unreported (#2749).
    """
    config, raw_toml = _foundry_config(repo)
    v = ""
    for key in ("solc", "solc_version"):
        value = config.get(key)
        if isinstance(value, str) and value.strip():
            v = value.strip()
            break
    if not v and raw_toml and not config:
        # foundry.toml is present but not valid TOML — degrade to the historical
        # regex scrape rather than reporting no compiler pin at all (#2576).
        m = re.search(r'solc(?:_version)?\s*=\s*["\']([^"\']+)["\']', raw_toml)
        if m:
            v = m.group(1)
    if v:
        return v, bool(re.fullmatch(r"=?\s*\d+\.\d+\.\d+", v))

    # Fall back to scanning pragmas across the source.
    exact: set[str] = set()
    ranged: set[str] = set()
    for d in ("src", "contracts", "solidity", "protocol"):
        src = repo / d
        if not src.is_dir():
            continue
        for f in src.rglob("*.sol"):
            try:
                text = f.read_text(errors="replace")
            except OSError:
                continue
            for m in re.finditer(r"pragma\s+solidity\s+([^;]+);", text):
                spec = " ".join(m.group(1).split())
                if re.fullmatch(r"=?\s*\d+\.\d+\.\d+", spec):
                    exact.add(spec.lstrip("=").strip())
                else:
                    ranged.add(spec)
    if len(exact) == 1 and not ranged:
        return next(iter(exact)), True
    if exact or ranged:
        return ", ".join(sorted(exact | ranged)), False
    return "", False


# ── advisory cross-reference ─────────────────────────────────────────────────

def _parse_semver(spec: str) -> tuple[int, int, int] | None:
    """Extract the first ``major.minor.patch`` from a (possibly ranged) spec."""
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", spec)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _emits_push0_by_default(version: str) -> bool:
    """True when a pinned solc version (>= 0.8.20) emits PUSH0 by default."""
    parsed = _parse_semver(version)
    return parsed is not None and parsed >= _PUSH0_MIN_SOLC


def _detect_evm_version(repo: Path) -> str:
    """Return the evm_version pinned in foundry.toml (lowercased), else ''.

    Read from the parsed TOML so a commented-out ``# evm_version = "paris"``
    can no longer masquerade as a live PUSH0 mitigation and suppress the
    advisory for a build that really targets cancun (#2576).
    """
    config, raw_toml = _foundry_config(repo)
    value = config.get("evm_version")
    if isinstance(value, str) and value.strip():
        return value.strip().lower()
    if raw_toml and not config:
        m = re.search(r'evm_version\s*=\s*["\']([^"\']+)["\']', raw_toml)
        if m:
            return m.group(1).strip().lower()
    return ""


def _classify_targets(scope: dict | None) -> tuple[list[str], bool]:
    """Split scope target chains by PUSH0 (Shanghai) support.

    Returns ``(pre_shanghai_names, all_known_support_push0)``. The second value
    is True only when scope names at least one chain and *every* resolvable
    chain already ships the Shanghai PUSH0 opcode — in which case a >= 0.8.20
    build is safe and PUSH0 need not be flagged.
    """
    if not scope:
        return [], False
    from audit_core import chains

    pre: list[str] = []
    resolved_any = False
    all_support = True
    for entry in scope.get("chains", []) or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        key = name or entry.get("chainId") or None
        if not key:
            continue
        # chains.resolve accepts only str | int; a malformed chainId (float,
        # list, bool) would raise inside it — skip such entries gracefully.
        if not isinstance(key, (str, int)) or isinstance(key, bool):
            continue
        profile = chains.resolve(key)
        if profile is None:
            all_support = False  # unknown chain — cannot confirm PUSH0 support
            continue
        resolved_any = True
        if "push0" in profile.eips:
            continue
        all_support = False
        if profile.name not in pre:
            pre.append(profile.name)
    return pre, (resolved_any and all_support)


def _version_in_range(
    version: tuple[int, int, int], introduced: str, fixed: str,
) -> bool:
    """True when ``introduced <= version < fixed`` (half-open range)."""
    lo = _parse_semver(introduced)
    hi = _parse_semver(fixed)
    return lo is not None and hi is not None and lo <= version < hi


# An exact pin is a single concrete ``major.minor.patch`` (optionally with a
# pre-release/build suffix) — no range operators. Advisories match only these
# resolved pins, never a floating range's lower bound.
_EXACT_PIN_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def _is_exact_pin(version: object) -> bool:
    """True when ``version`` is a single concrete semver, not a floating range.

    Accepts ``object`` and rejects non-strings: a lockfile can carry a JSON
    number for ``version``, and calling ``.strip()`` on it aborted the whole
    phase with an AttributeError instead of degrading (#2724).
    """
    if not isinstance(version, str):
        return False
    return bool(_EXACT_PIN_RE.match(version.strip()))


def _read_vendored_manifest(repo: Path, resolved_path: str) -> tuple[str, str]:
    """Recover ``(npm-name, version)`` from a vendored dep's own package.json.

    Foundry submodules pin a commit SHA, not a semver, and use the git-repo
    directory name rather than the npm package name — both of which the offline
    advisory slice needs. The checked-out ``package.json`` carries the real npm
    name/version; read them best-effort (missing/malformed → ``("", "")``).
    """
    manifest = repo / resolved_path / "package.json"
    if not manifest.is_file():
        return "", ""
    data, ok = _load_json_file(manifest)
    if not ok or not isinstance(data, dict):
        return "", ""
    name = data.get("name")
    version = data.get("version")
    return (name if isinstance(name, str) else "",
            version if isinstance(version, str) else "")


def _resolve_advisory_target(
    pin: DependencyPin, repo: Path | None,
) -> tuple[str | None, str]:
    """Map a pin to ``(advisory-key or None, version-for-matching)``.

    npm pins carry the package name + semver directly. Vendored/submodule pins
    carry the git-dir name + a commit SHA, so their advisory key and release
    version are recovered from the checked-out package.json (with a small
    dir-name alias map as a fallback) — closing the Foundry-submodule blind spot.
    """
    name = _ADVISORY_NAME_ALIASES.get(pin.name, pin.name)
    version = pin.version
    if (repo is not None and pin.resolvedPath
            and (name not in _DEPENDENCY_ADVISORIES
                 or not _is_exact_pin(version))):
        v_name, v_version = _read_vendored_manifest(repo, pin.resolvedPath)
        if v_name:
            name = _ADVISORY_NAME_ALIASES.get(v_name, v_name)
        if v_version and not _is_exact_pin(version):
            version = v_version
    key = name if name in _DEPENDENCY_ADVISORIES else None
    return key, version


def _match_dependency_advisories(
    deps: list[DependencyPin], repo: Path | None = None,
) -> list[AdvisoryMatch]:
    """Range-match *resolved* dependency pins against the offline advisory slice.

    Only concrete pins are matched — a floating range's lower bound is never
    treated as the installed version (``^4.7.0`` is not reported as 4.7.0). npm
    dir names and commit-SHA submodule versions are resolved to their real npm
    name/semver via each dep's package.json, so vendored deps aren't a blind
    spot; anything still non-semver (unresolved SHA) is skipped, degrading
    gracefully.
    """
    matches: list[AdvisoryMatch] = []
    seen: set[tuple[str, str, str]] = set()
    for pin in deps:
        key, version_str = _resolve_advisory_target(pin, repo)
        if key is None:
            continue
        if not _is_exact_pin(version_str):
            continue  # advisories match resolved pins, not floating ranges
        version = _parse_semver(version_str)
        if version is None:
            continue
        for adv in _DEPENDENCY_ADVISORIES[key]:
            if not any(_version_in_range(version, lo, hi)
                       for lo, hi in adv.ranges):
                continue
            dedup = (pin.name, version_str, adv.id)
            if dedup in seen:
                continue
            seen.add(dedup)
            matches.append(AdvisoryMatch(
                dependency=pin.name, version=version_str,
                advisory=f"{adv.id}: {adv.summary}",
                severity=adv.severity,
                note="offline dependency-advisory slice"))
    return matches


# ── provenance cross-reference ───────────────────────────────────────────────

def _apply_provenance(sbom: Sbom, provenance: dict | None) -> None:
    """Fold Phase-0.2 provenance.json into the SBOM so the two artifacts agree.

    ``run_sbom`` accepted ``provenance`` and never read it, so the CLI's
    ``--provenance`` flag and the MCP server's upstream read of provenance.json
    were dead wiring — both front-ends paid the read cost and implied a
    cross-artifact link that did not exist (#2918). Phase 0.2 already resolved
    every submodule's pinned commit via git and which vendored deps are locally
    modified: use the former to fill in SHAs (and submodules) this module's
    ``.gitmodules`` walk could not resolve, and the latter to flag a vendored
    dep whose checked-out code no longer matches the version it claims.
    """
    if not provenance:
        return

    by_path = {p.resolvedPath: p for p in sbom.submodules if p.resolvedPath}
    for entry in provenance.get("submodules") or []:
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path") or "").strip()
        pinned = str(entry.get("pinnedTo") or "").strip()
        if not path:
            continue
        pin = by_path.get(path)
        if pin is None:
            # A submodule git knows about but .gitmodules did not name (or a
            # .gitmodules this module could not read) is still a component.
            pin = DependencyPin(name=Path(path).name, version=pinned,
                                source="submodule", resolvedPath=path)
            sbom.submodules.append(pin)
            by_path[path] = pin
        elif pinned and not pin.version:
            pin.version = pinned

    for entry in provenance.get("vendoredDeps") or []:
        if not isinstance(entry, dict) or not entry.get("locallyModified"):
            continue
        path = str(entry.get("path") or "").strip()
        if not path:
            continue
        sbom.unpinned.append(UnpinnedDep(
            name=Path(path).name, declared=path,
            reason="locally-modified-vendored", source="vendored"))


# ── orchestrator ────────────────────────────────────────────────────────────

def run_sbom(
    repo: Path,
    scope: dict | None = None,
    provenance: dict | None = None,
    *,
    output_dir: Path | None = None,
) -> Sbom:
    """Build sbom.json — pinned-version manifest + unpinned/advisory flags."""
    _log("starting SBOM / lockfile ingestion")
    sbom = Sbom()
    notes: list[str] = []

    # Every probe below used to be anchored at the repo root, so a workspace
    # that puts its projects one directory down returned a completely empty
    # SBOM with no skippedReason and no degraded flag — while `scope_recon` on
    # the SAME repo reported 31 npm dependencies from those same package.json
    # files. Two Phase-0 artefacts contradicting each other, and nothing
    # flagging it. Same bug class as #3406, which fixed `detect_framework` and
    # left this behind. (#3549)
    roots = _sbom_roots(repo)
    sbom.projectsScanned = [
        str(r.relative_to(repo)) or "." for r in roots
    ] if roots != [repo] else []

    for root in roots:
        sbom.lockfiles += [
            n for n in find_lockfiles(root) if n not in sbom.lockfiles]
        sbom.remappings += parse_remappings(root)

        direct, npm_unpinned = parse_package_json(root)
        npm_transitive, lock_notes = _resolve_lock_versions(root, direct)
        alt_transitive, alt_notes = _resolve_alt_lockfiles(
            root, find_lockfiles(root), direct)
        sbom.directDependencies += direct
        sbom.transitiveDependencies += [*npm_transitive, *alt_transitive]
        sbom.unpinned.extend(npm_unpinned)
        notes.extend(lock_notes)
        notes.extend(alt_notes)
        if any(u.reason == _UNPARSEABLE_MANIFEST for u in npm_unpinned):
            notes.append(
                f"package.json under {root.name} is present but could not be "
                f"parsed. The direct-dependency list is UNKNOWN, not empty.")

    sbom.directDependencies = _dedup_pins(sbom.directDependencies)
    sbom.transitiveDependencies = _dedup_pins(sbom.transitiveDependencies)

    if not sbom.lockfiles:
        sbom.unpinned.append(UnpinnedDep(
            name="(repository)", declared="",
            reason="no-lockfile", source="repo"))
        notes.append("No lockfile present, so dependencies float and the build "
                     "is non-reproducible.")
    if len(roots) > 1:
        notes.append(
            f"Read {len(roots)} project(s): "
            f"{', '.join(sbom.projectsScanned)}. Dependencies and compilers are "
            f"the union across them.")
    # Every project root, not the repo root alone — a workspace keeps its
    # `.gitmodules` in the member project that declares the dependency. (#3742)
    seen_submodules: set[str] = set()
    for root in roots:
        rel = "" if root == repo else str(root.relative_to(repo)).replace("\\", "/")
        sub_pins, sub_unpinned = parse_submodules(
            root, output_dir=output_dir, rel_prefix=rel)
        for pin in sub_pins:
            if pin.resolvedPath in seen_submodules:
                continue
            seen_submodules.add(pin.resolvedPath)
            sbom.submodules.append(pin)
        sbom.unpinned.extend(sub_unpinned)
    _apply_provenance(sbom, provenance)

    # One compiler per project. `compiler` keeps the shallowest for the callers
    # that read a single string, and the known-bug cross-reference runs over ALL
    # of them: a target pinned to a buggy solc passing silently because a
    # sibling project shadowed it is the exact failure the check exists to
    # stop, and with `compiler == ""` it could not run at all. (#3549)
    per_project: list[tuple[str, str, bool, str]] = []
    for root in roots:
        version, pinned = detect_compiler(root)
        if version:
            per_project.append(
                (str(root.relative_to(repo)) or ".", version, pinned,
                 _detect_evm_version(root)))
    if per_project:
        sbom.compiler, sbom.compilerPinned = per_project[0][1], per_project[0][2]
    if len({(v, p) for _r, v, p, _evm in per_project}) > 1:
        sbom.compilersByProject = [
            f"{rel}: {v}{'' if pinned else ' (unpinned)'}"
            for rel, v, pinned, _evm in per_project
        ]
        # A workspace is only as pinned as its loosest member.
        sbom.compilerPinned = all(p for _r, _v, p, _evm in per_project)
    for rel, version, pinned, _evm in per_project:
        if not pinned:
            sbom.unpinned.append(UnpinnedDep(
                name="solc", declared=version,
                reason="unpinned-compiler", source=f"pragma ({rel})"))
    seen_bug_versions: set[str] = set()
    for rel, version, pinned, _evm in per_project:
        if not pinned or version in seen_bug_versions:
            continue
        seen_bug_versions.add(version)
        # The project is named only when there is more than one, so the note a
        # single-project target has always carried is unchanged.
        note = ("solc known-bugs list" if len(per_project) < 2
                else f"solc known-bugs list ({rel})")
        for bug in _SOLC_KNOWN_BUGS.get(version, ()):
            sbom.compilerKnownBugs.append(bug)
            sbom.advisoriesMatched.append(AdvisoryMatch(
                dependency="solc", version=version,
                advisory=bug, severity="medium", note=note))

    # PUSH0 is a *range* hazard, not a single version: solc >= 0.8.20 emits the
    # PUSH0 opcode by default (evmVersion shanghai/cancun), which reverts on
    # chains lacking the Shanghai upgrade. Flag unless the build pins a
    # pre-Shanghai evmVersion or every scoped target chain supports PUSH0.
    push0_projects = [
        (rel, version, evm)
        for rel, version, pinned, evm in per_project
        if pinned and _emits_push0_by_default(version)
    ]
    if push0_projects:
        pre_shanghai, all_targets_safe = _classify_targets(scope)
        for rel, version, evm in push0_projects:
            # evmVersion belongs to the project that owns this compiler. A root
            # `paris` pin must never suppress a sibling project's `cancun`
            # hazard in a monorepo.
            if evm in _PRE_PUSH0_EVM_VERSIONS or all_targets_safe:
                continue
            if pre_shanghai:
                severity = "medium"
                note = ("scoped target chain(s) without the Shanghai PUSH0 "
                        "opcode: " + ", ".join(pre_shanghai))
            else:
                severity = "low"
                note = ("target chain unconfirmed: verify PUSH0 support or "
                        "pin evmVersion=paris")
            if len(per_project) > 1:
                note += f"; project {rel} uses evmVersion={evm or '(default)'}"
            advisory = (
                f"PUSH0 emitted by default (solc {version} >= 0.8.20). It "
                "breaks chains without the Shanghai opcode (set evmVersion=paris)"
            )
            if advisory not in sbom.compilerKnownBugs:
                sbom.compilerKnownBugs.append(advisory)
            sbom.advisoriesMatched.append(AdvisoryMatch(
                dependency="solc", version=version,
                advisory=advisory, severity=severity, note=note))

    # Cross-reference resolved dependency pins (npm + submodules) against the
    # offline advisory slice — osv-scanner / npm-audit style range matching.
    sbom.advisoriesMatched.extend(_match_dependency_advisories(
        [*sbom.directDependencies, *sbom.transitiveDependencies,
         *sbom.submodules], repo=repo))

    sbom.notes = " ".join(notes)
    _log(
        f"lockfiles={len(sbom.lockfiles)}, remappings={len(sbom.remappings)}, "
        f"direct={len(sbom.directDependencies)}, "
        f"transitive={len(sbom.transitiveDependencies)}, "
        f"submodules={len(sbom.submodules)}, unpinned={len(sbom.unpinned)}, "
        f"compiler={sbom.compiler or 'n/a'}"
    )
    return sbom
