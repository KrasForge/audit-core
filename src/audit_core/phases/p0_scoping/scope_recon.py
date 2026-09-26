"""
Phase 0.1 — Scope Recon

Auto-populates scope.json from a local repository checkout:
 - git metadata (commit, branch, remote URL — credentials redacted)
 - framework detection from config files (foundry/hardhat/truffle/… + Soroban)
 - in-scope source-file listing (Solidity, or Rust for Soroban targets)
 - dependency listing from package manifests (foundry lib/, npm, cargo)
 - previous-audit report and known-issue / acknowledged-finding detection
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from audit_core.models import (
    EngagementSource,
    KnownIssueEntry,
    PreviousAuditEntry,
    ScopeActor,
    ScopeArtefact,
    ScopeDependency,
    TargetRepo,
)
from audit_core.phases.p0_scoping.prior_audits import (
    detect_linked_audits,
    fetch_linked_issues,
)
from audit_core.redact import redact
from audit_core.runner import log, run, save_raw

PHASE = "0.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _has_excluded_dir(rel: str, excluded: set[str]) -> bool:
    """True when any path *component* of ``rel`` is one of ``excluded``.

    Component matching (not substring) so ``target`` does not spuriously match
    ``mytarget/`` and ``test`` does not match a file named ``test.rs`` — mirrors
    the path-parts-set intersection ``detect_solidity_files`` already uses.
    """
    return bool({p.lower() for p in Path(rel).parts} & excluded)


# ── repo metadata via git ──────────────────────────────────────────────────


#: Build-config filenames that identify a smart-contract project root, keyed by
#: the framework each implies. Ordered most-specific-first: the order is the
#: explicit tie-break when two sibling directories at the same depth each carry
#: a config, so the winner is a stated ranking rather than whichever name the
#: filesystem happened to list first (the same failure `_PROTOCOL_ORDER` fixed
#: for protocol detection, #3089).
_FRAMEWORK_CONFIGS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("foundry", ("foundry.toml",)),
    # `.cjs`/`.mjs` are accepted here because `_configured_source_dirs` already
    # reads all four extensions; a repo whose config is `hardhat.config.cjs`
    # had its `sources` honoured while its framework read as "".
    ("hardhat", ("hardhat.config.ts", "hardhat.config.js",
                 "hardhat.config.cjs", "hardhat.config.mjs")),
    ("truffle", ("truffle-config.js",)),
    ("brownie", ("brownie-config.yaml",)),
    ("ape", ("ape-config.yaml",)),
)

#: How far below *repo* the project-root walk descends. Three levels covers the
#: layouts seen in practice — `repo/contracts/` (the contest snapshot),
#: `repo/packages/<name>/` and `repo/apps/<name>/` (monorepos) — without turning
#: a probe into a whole-tree walk.
_PROJECT_ROOT_MAX_DEPTH = 3

#: Directories the project-root walk never descends into. Vendored dependencies
#: ship their own build config, so without this a foundry `lib/` full of them
#: (or an npm `node_modules/`) wins the shallowest-hit race against the real
#: project root.
_PROJECT_SKIP_DIRS = {
    "node_modules", "lib", "libs", "vendor", "dependencies", "third_party",
    "target", "out", "cache", "artifacts", "coverage", "broadcast",
    "typechain", "typechain-types", ".git", ".cargo",
}


def _framework_at(directory: Path) -> str:
    """The framework whose build config sits *directly* in *directory*, or ""."""
    for framework, names in _FRAMEWORK_CONFIGS:
        if any((directory / name).is_file() for name in names):
            return framework
    return ""


def find_project_root(repo: Path) -> tuple[Path, str]:
    """``(project root, framework)`` for *repo* — the build config may be nested.

    Probing the repo root alone returned ``""`` for every layout that puts the
    build project one level down: a monorepo, or the very common contest-snapshot
    shape ``repo/contracts/{hardhat.config.ts,package.json,contracts/*.sol}``.
    That is worse than a wrong string, because `detect_solidity_files` globs
    ``.sol`` recursively — so `inScope` looked complete while `framework` and
    `dependencies` were empty, and the caller had no signal that recon had half
    failed. An empty framework then silently degrades the p1 build, the p3
    solc-version pick, `automated_test_prep` and `provenance_check`, which
    reports "build not verified: no supported build toolchain" against a repo
    that builds fine. (#3406, the same bug class as #2687 for source dirs)

    The root probe and the Soroban probe run first and unchanged, so no layout
    that resolved before resolves differently now; the walk only fills the case
    that used to return "".
    """
    root_framework = _framework_at(repo)
    if root_framework:
        return repo, root_framework
    # Soroban / Stellar smart contracts (Rust + soroban-sdk). Kept ahead of the
    # descent because it is already a whole-repo probe, not a fixed filename at
    # a fixed depth, so it answers for the nested case on its own.
    if _is_soroban_project(repo):
        return repo, "soroban"

    level = [repo]
    for _ in range(_PROJECT_ROOT_MAX_DEPTH):
        children: list[Path] = []
        for parent in level:
            try:
                entries = sorted(p for p in parent.iterdir() if p.is_dir())
            except OSError:
                continue
            children += [
                p for p in entries
                if p.name.lower() not in _PROJECT_SKIP_DIRS
                and not p.name.startswith(".")
            ]
        hits = [(d, fw) for d in children if (fw := _framework_at(d))]
        if hits:
            order = {name: i for i, (name, _) in enumerate(_FRAMEWORK_CONFIGS)}
            return min(hits, key=lambda h: (order[h[1]], str(h[0])))
        level = children
    return repo, ""


def project_roots(repo: Path) -> list[Path]:
    """EVERY directory in *repo* carrying a build config, shallowest first.

    :func:`find_project_root` answers "where is the project", which is the right
    question for a framework string and the wrong one for anything that
    aggregates across a workspace. A 3-project Hardhat monorepo has three
    `package.json` files and three pinned compilers, and a tool that reads only
    the first — or only the repo root — reports an empty SBOM while a sibling
    Phase-0 artefact reports 31 dependencies from those same files. (#3549, the
    monorepo half of #3406)

    The repo root is included when it carries a config of its own, so a
    single-project layout returns exactly what it always did.
    """
    found: list[Path] = []
    if _framework_at(repo):
        found.append(repo)
    level = [repo]
    for _ in range(_PROJECT_ROOT_MAX_DEPTH):
        children: list[Path] = []
        for parent in level:
            try:
                entries = sorted(p for p in parent.iterdir() if p.is_dir())
            except OSError:
                continue
            children += [
                p for p in entries
                if p.name.lower() not in _PROJECT_SKIP_DIRS
                and not p.name.startswith(".")
            ]
        found += [d for d in children if _framework_at(d)]
        level = children
    # Deduped, order-stable: a nested project under an already-found root is
    # still its own project (a workspace member has its own deps and compiler).
    seen: set[Path] = set()
    unique: list[Path] = []
    for d in found:
        if d not in seen:
            seen.add(d)
            unique.append(d)
    return unique


def detect_framework(repo: Path) -> str:
    """Detect the smart-contract framework from config files. (#3406)"""
    return find_project_root(repo)[1]


def project_root_rel(repo: Path) -> str:
    """The discovered project root, relative to *repo* — ``""`` for the root itself.

    Recorded as ``scope.target.projectRoot`` so every later phase resolves the
    build against the directory that actually holds the config, instead of each
    re-deriving it (and re-deriving it wrong).
    """
    root, _ = find_project_root(repo)
    try:
        rel = root.relative_to(repo).as_posix()
    except ValueError:
        return ""
    return "" if rel == "." else rel


#: Directories to skip when walking for Cargo.toml. Shared by both walkers so
#: they cannot disagree about what counts as vendored. (#3011)
_CARGO_SKIP_DIRS = {"target", ".cargo", "node_modules", ".git", "vendor"}


def _is_soroban_project(repo: Path) -> bool:
    """Return True when the repo (or a sub-crate) uses the soroban-sdk."""
    for cargo in repo.rglob("Cargo.toml"):
        # Skip vendored / dependency directories
        rel = str(cargo.relative_to(repo))
        if _has_excluded_dir(rel, _CARGO_SKIP_DIRS):
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        if "soroban-sdk" in text or "stellar-strkey" in text:
            return True
    return False


# Directory components that hold out-of-scope Solidity: vendored dependencies
# (lib/), tests, mocks, and deploy scripts. Per methodology 0.5 §5.1 lib/ is
# out of scope (it's picked up as dependencies, not in-scope source).
_NON_SOURCE_DIRS = {
    "lib", "test", "tests", "mock", "mocks", "script", "scripts",
    "node_modules",
}


#: Build output that is never in-scope source, on top of `_NON_SOURCE_DIRS`.
#: `build` is Truffle's default and the conventional name for any hand-rolled
#: build. Without it, generated Solidity `cp`'d there by a Makefile was treated
#: as first-class source -- and on the target that reported this, the Makefile's
#: own `clean_build_sol` rule `rm`s the very tree the findings were anchored to.
#: (#3498)
_BUILD_OUTPUT_DIRS = {"out", "cache", "artifacts", "typechain", "typechain-types",
                      "coverage", ".git", "broadcast", "build"}

#: The subset of `_NON_SOURCE_DIRS` that is unambiguous whatever the layout.
#: `test`/`tests`/`script`/`scripts` are conventions a project may legitimately
#: ignore: the reported target keeps ALL of its audited source under `test/`,
#: which is where its own contest README links. Excluding those names is right
#: by default and wrong when they are the only place source exists. (#3498)
_ALWAYS_NON_SOURCE = {"lib", "node_modules", "mock", "mocks"}


def _configured_source_dirs(repo: Path) -> list[str]:
    """Source directories declared by foundry.toml / hardhat.config.*.

    Only globbing four hard-coded top-level names meant a monorepo or any custom
    layout produced ``inScope: []`` while the framework probe still succeeded —
    so the caller believed recon had worked, and every downstream ``if in_scope:``
    silently fell back to whole-repo behaviour. (#2687)

    The config is read at the *discovered* project root, and each declared
    directory is returned relative to *repo*, so a nested project's `src`/
    `sources` setting is honoured and the returned paths still resolve from the
    repo the caller passed. (#3406)
    """
    dirs: list[str] = []
    root, _ = find_project_root(repo)
    prefix = project_root_rel(repo)
    toml = root / "foundry.toml"
    if toml.is_file():
        try:
            text = toml.read_text(errors="replace")
        except OSError:
            text = ""
        for m in re.finditer(r'(?m)^\s*src\s*=\s*["\']([^"\']+)["\']', text):
            dirs.append(m.group(1).strip("/"))
    for ext in ("ts", "js", "cjs", "mjs"):
        cfg = root / f"hardhat.config.{ext}"
        if not cfg.is_file():
            continue
        try:
            text = cfg.read_text(errors="replace")
        except OSError:
            continue
        for m in re.finditer(r"""sources\s*:\s*["'`]([^"'`]+)["'`]""", text):
            dirs.append(m.group(1).lstrip("./").rstrip("/"))
    scoped = [f"{prefix}/{d}" if prefix else d for d in dirs]
    return [d for d in dict.fromkeys(scoped) if d]


def _excluded_sol(rel: str, *, relaxed: bool = False) -> bool:
    """Whether *rel* is out of scope. *relaxed* keeps only the unambiguous names.

    The relaxed pass is the second chance a `test/`-rooted project gets: see
    :func:`select_solidity_files`. (#3498)
    """
    parts = {p.lower() for p in Path(rel).parts}
    non_source = _ALWAYS_NON_SOURCE if relaxed else _NON_SOURCE_DIRS
    return bool(parts & non_source or parts & _BUILD_OUTPUT_DIRS)


def _duplicate_of_excluded(
    repo: Path, files: list[str], excluded: list[str],
) -> list[tuple[str, str]]:
    """``(selected, original)`` pairs where the selection is a generated COPY.

    The general guard, and the one that catches this regardless of which
    directory names are on which list. On the reported target every one of the
    14 selected files was byte-identical to an excluded file with the same
    basename, because the Makefile `cp`s `test/` into `build/`. That is a
    generated duplicate, and preferring it anchors every finding to a path the
    target's own `make clean` deletes. (#3498)
    """
    by_name: dict[str, list[str]] = {}
    for rel in excluded:
        by_name.setdefault(Path(rel).name, []).append(rel)
    pairs: list[tuple[str, str]] = []
    for rel in files:
        # Only when the SELECTED copy is the generated one. Byte-equality alone
        # does not say which side is the original, and getting the direction
        # wrong is the same bug pointing the other way: it would exclude the
        # audited file in favour of the build artefact. The build-output segment
        # is what identifies the generated side.
        if not _under_build_output(rel):
            continue
        for other in by_name.get(Path(rel).name, []):
            if _under_build_output(other):
                continue
            try:
                if (repo / rel).read_bytes() == (repo / other).read_bytes():
                    pairs.append((rel, other))
                    break
            except OSError:
                continue
    return pairs


def _under_build_output(rel: str) -> bool:
    return bool({p.lower() for p in Path(rel).parts} & _BUILD_OUTPUT_DIRS)


def select_solidity_files(
    repo: Path, notes: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """``(in-scope .sol, excluded .sol)`` relative to *repo*.

    Excludes vendored deps (``lib/``), test/mock/script directories and build
    output. Both halves are returned so the exclusion decision can be recorded
    in the artifact rather than discarded. (#2964)
    """
    source_dirs = [*_configured_source_dirs(repo),
                   "src", "contracts", "solidity", "protocol"]
    files: list[str] = []
    excluded: list[str] = []
    seen: set[str] = set()
    for d in dict.fromkeys(source_dirs):
        src = repo / d
        if not src.is_dir():
            continue
        for sol in sorted(src.rglob("*.sol")):
            try:
                rel = str(sol.relative_to(repo))
            except ValueError:
                rel = sol.name
            if rel in seen:
                continue
            seen.add(rel)
            (excluded if _excluded_sol(rel) else files).append(rel)

    # Nothing under any configured or conventional directory: fall back to a
    # whole-repo walk so a nested layout is still discovered rather than
    # silently yielding an empty scope. (#2687)
    if not files:
        for sol in sorted(repo.rglob("*.sol")):
            try:
                rel = str(sol.relative_to(repo))
            except ValueError:
                continue
            if rel in seen:
                continue
            seen.add(rel)
            (excluded if _excluded_sol(rel) else files).append(rel)

    # Still nothing: re-walk with only the unambiguous exclusions. A project
    # whose canonical sources live under `test/` is not exotic, and the previous
    # behaviour returned an EMPTY in-scope set for it -- or, worse, a non-empty
    # one made entirely of a generated `build/` copy, which is what let the
    # #2687 empty-scope guard pass while 100% of the audited code sat in
    # `outOfScope`. (#3498)
    relaxed = False
    if not files:
        for sol in sorted(repo.rglob("*.sol")):
            try:
                rel = str(sol.relative_to(repo))
            except ValueError:
                continue
            if not _excluded_sol(rel, relaxed=True):
                files.append(rel)
                relaxed = True
        if relaxed and notes is not None:
            notes.append(
                "no source was found outside the test/script directories, so "
                "the selection was re-run with only the unambiguous exclusions "
                "(lib, node_modules, mock, mocks). This project keeps its "
                "audited source under one of those names")
        if relaxed:
            excluded = [e for e in excluded if e not in set(files)]

    # A selection that is a byte-identical copy of what was rejected is a
    # generated tree, whatever the directory is called. Prefer the original.
    swapped = _duplicate_of_excluded(repo, files, excluded)
    if swapped and len(swapped) * 2 >= len(files):
        generated = {a for a, _ in swapped}
        originals = [b for _, b in swapped]
        files = [f for f in files if f not in generated] + originals
        excluded = [e for e in excluded if e not in set(originals)]
        excluded += sorted(generated)
        if notes is not None:
            notes.append(
                f"{len(swapped)} selected file(s) were byte-identical copies of "
                f"excluded files, so the selection is a GENERATED tree. Swapped "
                f"to the originals (e.g. {swapped[0][0]} -> {swapped[0][1]})")

    return sorted(set(files)), sorted(set(excluded) | _excluded_prefixes(repo))


def _excluded_prefixes(repo: Path) -> set[str]:
    """Out-of-scope directory prefixes that exist in *repo*.

    ``select_solidity_files`` only walks the source directories, so vendored
    code that lives beside them (``lib/``, ``node_modules/``) is never even
    enumerated — but p3's slither ``--filter-paths`` still needs it. Record the
    prefixes that exist so the exclusion is expressed once, cheaply, and holds
    for every file beneath them. (#2964)
    """
    out: set[str] = set()
    for name in sorted(_NON_SOURCE_DIRS | _BUILD_OUTPUT_DIRS):
        if name == ".git":
            continue
        if (repo / name).is_dir() and any((repo / name).rglob("*.sol")):
            out.add(f"{name}/")
    return out


def detect_solidity_files(repo: Path) -> list[str]:
    """List in-scope .sol files under common source directories, relative to repo."""
    return select_solidity_files(repo)[0]


#: Rust source layouts, aligned with p3 ``standard_static_analyzers._RS_SOURCE_DIRS``
#: — the two modules used to disagree about where Rust contracts live, so a
#: Soroban workspace laid out under ``crates/`` got ``inScope: []``. (#2707)
_RS_SOURCE_DIRS = ("src", "contracts", "crates", "programs", "protocol")

#: Widened to match the Solidity exclusions: ``src/mocks/*.rs`` used to be
#: reported in scope for a Soroban target while ``src/mocks/*.sol`` was
#: excluded for a Solidity one. (#2707)
_RS_EXCLUDED_DIRS = {"target", "test", "tests", "mock", "mocks", "benches",
                     "examples", "node_modules"}


def select_rust_source_files(repo: Path) -> tuple[list[str], list[str]]:
    """``(in-scope .rs, excluded .rs)`` relative to *repo*. (#2707, #2964)"""
    files: list[str] = []
    excluded: list[str] = []
    seen: set[str] = set()
    for d in _RS_SOURCE_DIRS:
        src = repo / d
        if not src.is_dir():
            continue
        for rs in sorted(src.rglob("*.rs")):
            rel = str(rs.relative_to(repo))
            if rel in seen:
                continue
            seen.add(rel)
            (excluded if _has_excluded_dir(rel, _RS_EXCLUDED_DIRS)
             else files).append(rel)
    return files, sorted(excluded)


def detect_rust_source_files(repo: Path) -> list[str]:
    """List .rs files under common source directories (excluding tests/target)."""
    return select_rust_source_files(repo)[0]


def detect_dependencies_cargo(repo: Path) -> list[ScopeDependency]:
    """Parse Cargo.toml [dependencies] for crate dependencies.

    Handles both the inline form (``[dependencies]`` with ``crate = "…"`` /
    ``crate = { … }`` entries) and the detailed per-crate sub-table form
    (``[dependencies.<crate>]`` followed by ``version``/``features``/``git`` …
    fields). For a sub-table the header names the crate; the field lines inside
    it are *not* dependencies, so they must not be captured as phantom crates.
    """
    deps: list[ScopeDependency] = []
    seen: set[str] = set()
    for cargo in repo.rglob("Cargo.toml"):
        rel = str(cargo.relative_to(repo))
        # Same exclusion set as `_is_soroban_project`'s identical walk: without
        # `node_modules` a vendored `node_modules/@some/pkg/Cargo.toml` in a
        # hybrid hardhat+Soroban repo contributed phantom first-party
        # dependencies to scope.json, sbom.json and the client report. (#3011)
        if _has_excluded_dir(rel, _CARGO_SKIP_DIRS):
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        in_deps = False              # inside an inline [dependencies]-style table
        subtable_dep: ScopeDependency | None = None  # cur [dependencies.<crate>]
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                subtable_dep = None
                lower = stripped.lower()
                # A (non-dev) dependency table: [dependencies], [build-dependencies],
                # [target.'cfg(…)'.dependencies], [workspace.dependencies], and the
                # per-crate [*.dependencies.<crate>] sub-tables — but not dev-deps.
                if "dependencies" not in lower or "dev" in lower:
                    in_deps = False
                    continue
                # Per-crate sub-table: the crate name is the segment after
                # "…dependencies." — capture it, and do NOT treat the following
                # field lines as dependencies.
                sub = re.search(r"dependencies\.(.+?)\s*\]", stripped)
                if sub:
                    in_deps = False
                    crate = sub.group(1).strip().strip('"').strip("'")
                    if crate and crate not in seen:
                        subtable_dep = ScopeDependency(
                            name=crate, version="", type="cargo",
                        )
                        deps.append(subtable_dep)
                        seen.add(crate)
                    continue
                in_deps = True
                continue
            # Inside [dependencies.<crate>]: pick up the version field only.
            if subtable_dep is not None:
                vm = re.match(r'version\s*=\s*"([^"]+)"', stripped)
                if vm and not subtable_dep.version:
                    subtable_dep.version = vm.group(1)
                continue
            if not in_deps:
                continue
            # Accept Cargo's dotted-key workspace-inheritance form
            # (`soroban-sdk.workspace = true`) — the dominant style in
            # multi-crate Soroban repos, and previously dropped entirely because
            # the regex required `=` immediately after the crate name, so the
            # artifact reported a Soroban target with no soroban-sdk. (#2961)
            m = re.match(r"^([\w-]+)(?:\.[\w-]+)*\s*=", stripped)
            if m:
                name = m.group(1)
                if name not in seen:
                    deps.append(ScopeDependency(
                        name=name, version=_cargo_inline_version(stripped),
                        type="cargo",
                    ))
                    seen.add(name)
    return deps


def _cargo_inline_version(stripped: str) -> str:
    """The version of an inline cargo entry — never a git URL or a local path.

    Taking "the first quoted string on the line" recorded
    ``version='https://github.com/serde-rs/serde'`` for a git dependency and
    ``version='../local'`` for a path one, both rendered verbatim in the
    outward-facing scope.md dependency table (and the path leaks the local
    filesystem layout). The sub-table branch above already only lifts a literal
    ``version = "…"``; these two paths now agree. (#3005)
    """
    vm = re.search(r'version\s*=\s*"([^"]+)"', stripped)
    if vm:
        return vm.group(1)
    scalar = re.match(r'^[\w.-]+\s*=\s*"([^"]+)"\s*$', stripped)
    return scalar.group(1) if scalar else ""


def detect_dependencies_foundry(repo: Path) -> list[ScopeDependency]:
    """Parse foundry remappings or lib/ for dependencies."""
    deps: list[ScopeDependency] = []
    lib_dir = repo / "lib"
    if lib_dir.is_dir():
        for child in sorted(lib_dir.iterdir()):
            if child.is_dir() and not child.name.startswith("."):
                deps.append(ScopeDependency(
                    name=child.name, version="", type="git-submodule",
                ))
    return deps


def detect_dependencies_npm(repo: Path) -> list[ScopeDependency]:
    """Parse package.json for dependencies.

    Degrades to an empty list — never raises — on a malformed manifest: a
    non-UTF-8 file (``errors="replace"`` avoids ``UnicodeDecodeError``), invalid
    JSON, a top-level value that is not an object, or a ``dependencies`` /
    ``devDependencies`` value that is not a mapping (``null`` / string / list).
    """
    deps: list[ScopeDependency] = []
    pkg_path = repo / "package.json"
    if not pkg_path.exists():
        return deps
    try:
        pkg = json.loads(pkg_path.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError, ValueError):
        return deps
    if not isinstance(pkg, dict):
        return deps
    for section in ("dependencies", "devDependencies"):
        block = pkg.get(section)
        if not isinstance(block, dict):
            continue
        for name, ver in block.items():
            if isinstance(name, str) and isinstance(ver, str):
                deps.append(ScopeDependency(name=name, version=ver, type="npm"))
    return deps


def get_git_commit(repo: Path) -> str:
    """Get current HEAD commit hash."""
    result = run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=10)
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


def get_git_branch(repo: Path) -> str:
    """Get current branch name."""
    result = run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo, timeout=10,
    )
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


def get_git_remote_url(repo: Path) -> str:
    """Get the origin remote URL."""
    result = run(
        ["git", "remote", "get-url", "origin"], cwd=repo, timeout=10,
    )
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


# ── previous audit & known issue detection ─────────────────────────────────

_AUDIT_DIR_NAMES = (
    "audits", "audit", "audit-reports", "security-audits",
    "security", "reports",
)

#: Directories whose name alone establishes that their contents are audit
#: reports. Everything else in `_AUDIT_DIR_NAMES` is generic enough to hold
#: ordinary docs or build output, so it needs the filename filter too. (#2702)
_STRICT_AUDIT_DIRS = frozenset({
    "audits", "audit", "audit-reports", "security-audits",
})

_AUDIT_FILE_PATTERNS = re.compile(
    r"audit|security.review|security.assessment|pentest",
    re.IGNORECASE,
)

_AUDIT_EXTENSIONS = frozenset({".pdf", ".md", ".html"})

# Common auditor names in filenames
_AUDITOR_HINTS = {
    "trail-of-bits": "Trail of Bits", "trailofbits": "Trail of Bits",
    "openzeppelin": "OpenZeppelin", "open-zeppelin": "OpenZeppelin",
    "consensys": "Consensys Diligence", "diligence": "Consensys Diligence",
    "spearbit": "Spearbit", "cantina": "Cantina",
    "sherlock": "Sherlock", "code4rena": "Code4rena", "c4": "Code4rena",
    "certora": "Certora", "cyfrin": "Cyfrin",
    "halborn": "Halborn", "quantstamp": "Quantstamp",
    "ackee": "Ackee Blockchain", "zellic": "Zellic",
    "pashov": "Pashov Audit Group", "mixbytes": "MixBytes",
    "sigma-prime": "Sigma Prime", "sigmaprime": "Sigma Prime",
    "chainsecurity": "ChainSecurity", "chain-security": "ChainSecurity",
    "dedaub": "Dedaub", "watchpug": "WatchPug",
    "immunefi": "Immunefi",
    # Also matched against LINK text and hrefs now, not only filenames, so the
    # firm named in a README's prose resolves too. (#3493)
    "coinspect": "Coinspect", "peckshield": "PeckShield",
    "slowmist": "SlowMist", "hacken": "Hacken", "runtime-verification":
        "Runtime Verification", "runtimeverification": "Runtime Verification",
    "nethermind": "Nethermind", "guardian-audits": "Guardian Audits",
    "oak-security": "Oak Security", "oaksecurity": "Oak Security",
    "veridise": "Veridise", "otter-sec": "OtterSec", "ottersec": "OtterSec",
    "beosin": "Beosin", "salus": "Salus", "blocksec": "BlockSec",
}

# Date patterns in filenames: 2024-01, 2024_01, 202401, Jan-2024, etc.
#
# The second alternative used to be `(\w{3,9})[_-](20\d{2})` — any 3-9 word
# characters, not a month — and being leftmost-matching it also SHADOWED the
# correct numeric parse: `audit-2024-01.pdf` came out as "2024-audit",
# `trailofbits-2023-final.pdf` as "2023-ailofbits". `_render_scope` prints the
# value verbatim in the client-facing "Previous Audits" table, so the
# deliverable shipped fabricated dates. (#2681)
_MONTHS = {
    "jan": "01", "feb": "02", "mar": "03", "apr": "04", "may": "05",
    "jun": "06", "jul": "07", "aug": "08", "sep": "09", "oct": "10",
    "nov": "11", "dec": "12",
}
_DATE_IN_FILENAME = re.compile(
    r"(20\d{2})[_-]?(0[1-9]|1[0-2])(?![\d])"
    r"|\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\w*[_-](20\d{2})"
    # Year alone, when no month can be established: honest and still useful,
    # where the old regex would have fabricated "2024-spearbit".
    r"|\b(20\d{2})\b",
    re.IGNORECASE,
)


def _hint_in_filename(stem: str, hint: str) -> bool:
    """True if ``hint`` appears in ``stem`` other than embedded in a longer run.

    Plain substring matching gave false positives for short hints — the ``c4``
    → Code4rena hint fired on ``erc4626`` ("er**c4**626"). Only the *embedded*
    case (an alphanumeric on both sides) is rejected; a hint flanked by a
    separator or a string edge on either side still matches, so ``c4-2024`` /
    ``audit-c4`` / ``spearbit-2024`` are unaffected.
    """
    start = 0
    while True:
        idx = stem.find(hint, start)
        if idx == -1:
            return False
        before = stem[idx - 1] if idx > 0 else ""
        after = stem[idx + len(hint)] if idx + len(hint) < len(stem) else ""
        if not (before.isalnum() and after.isalnum()):
            return True
        start = idx + 1


def previous_audit_candidates(
    repo: Path, *, widen: bool = False,
) -> list[tuple[Path, str, bool]]:
    """``(file, repo-relative path, filename filter accepted it)`` per candidate.

    The filename filter is the heuristic half of 0.3. With *widen* the files
    it rejects under a generic directory (`security/`, `reports/`) are listed
    too, flagged ``False``, so a typed answer can admit a report the filename
    does not name; without it the list is exactly what the filter accepts, in
    the order it always had. (#3732)
    """
    # Look in known audit directories. A file under an UNAMBIGUOUS audit
    # directory is accepted on its name alone; under a generic one
    # (`security/`, `reports/`) it must also look like an audit report — without
    # that filter a design doc (`docs/security/threat-model.md`) and build
    # output (`reports/coverage.html`) were reported as prior audits, with empty
    # auditor/date, straight into the client-facing scope.md. The top-level
    # branch below always applied the filter, so it was clearly intended. (#2702)
    candidates: list[tuple[Path, bool]] = []
    for dirname in _AUDIT_DIR_NAMES:
        strict = dirname in _STRICT_AUDIT_DIRS
        for base in (repo / dirname, repo / "docs" / dirname):
            if not base.is_dir():
                continue
            for f in base.rglob("*"):
                if not (f.is_file() and f.suffix.lower() in _AUDIT_EXTENSIONS):
                    continue
                accepted = bool(strict or _AUDIT_FILE_PATTERNS.search(f.stem))
                if accepted or widen:
                    candidates.append((f, accepted))

    # Also check top-level files matching audit patterns. Guarded like every
    # other detector in this module: `run_scope_recon` used to raise
    # FileNotFoundError here on a non-existent repo path, because the MCP tool —
    # unlike the CLI — never validates it. (#2997)
    if repo.is_dir():
        for f in sorted(repo.iterdir()):
            if f.is_file() and f.suffix.lower() in _AUDIT_EXTENSIONS:
                if _AUDIT_FILE_PATTERNS.search(f.stem):
                    candidates.append((f, True))

    out: dict[str, tuple[Path, str, bool]] = {}
    for f, accepted in candidates:
        try:
            rel = str(f.relative_to(repo))
        except ValueError:
            continue
        prev = out.get(rel)
        if prev is None:
            out[rel] = (f, rel, accepted)
        elif accepted and not prev[2]:
            out[rel] = (prev[0], rel, True)
    return list(out.values())


def audit_entry_for(f: Path, rel: str) -> PreviousAuditEntry:
    """The filename-derived entry for one prior-audit report file."""
    stem_lower = f.stem.lower().replace(" ", "-")

    # Try to extract auditor from filename
    auditor = ""
    for hint, name in _AUDITOR_HINTS.items():
        if _hint_in_filename(stem_lower, hint):
            auditor = name
            break

    # Try to extract date from filename
    date = ""
    dm = _DATE_IN_FILENAME.search(stem_lower)
    if dm:
        if dm.group(1):
            date = f"{dm.group(1)}-{dm.group(2)}"
        elif dm.group(3):
            date = f"{dm.group(4)}-{_MONTHS[dm.group(3).lower()]}"
        elif dm.group(5):
            date = dm.group(5)

    return PreviousAuditEntry(auditor=auditor, date=date, reportPath=rel)


def detect_previous_audits(repo: Path) -> list[PreviousAuditEntry]:
    """Scan the repository for previous audit report files."""
    return [audit_entry_for(f, rel)
            for f, rel, _ in previous_audit_candidates(repo)]


_KNOWN_ISSUE_FILES = (
    "known-issues.md", "known_issues.md", "KNOWN_ISSUES.md",
    "KNOWN-ISSUES.md", "known-issues.txt",
    "known-findings.md", "acknowledged-findings.md",
    "bot-report.md", "bot_report.md",
)

# Conventional finding labels only. `[HMLQI]\w*-\d+` let `[HMLQI]` match the
# leading letter of an ordinary word and `\w*` swallow the rest, so the heading
# `## Modifications-2024 to the vault` and the bullet `- Issue-1234 was already
# reported upstream` became acknowledged findings with fabricated IDs and
# severities — and a genuine medium the auditor later files can then be
# dismissed as pre-known. (#3008)
#
# `C` is in the class because Critical is a severity every competition platform
# labels (`### [C-01] …` is the Code4rena/Sherlock convention) and it was the
# one severity the class omitted — so the single most consequential acknowledged
# finding was the one silently dropped from `scope.knownIssues`, and Phase 4/8
# would re-report a Critical the client had already disclosed. (#2659)
_FINDING_ID = r"(?:[CHMLQI]|GAS|NC|QA)-\d{1,3}"

_KNOWN_ISSUE_HEADING = re.compile(
    rf"^#{{1,3}}\s+\[?({_FINDING_ID})\]?(?![\w-])\s*[-:—]?\s*(.+)",
    re.MULTILINE,
)

_KNOWN_ISSUE_BULLET = re.compile(
    rf"^\s*[-*]\s+\*?\*?\[?({_FINDING_ID})\]?(?![\w-])\*?\*?\s*[-:—]?\s*(.+)",
    re.MULTILINE,
)


#: A contest README's own sponsor-declared sections. Code4rena's template ships
#: `### :closed_book: Known Issues` and `### :fire: Potential Concerns`, and the
#: entries under them are plain prose bullets with no `H-01` id — so the
#: id-anchored patterns above match none of them and the whole section was lost.
#: On Code4rena a finding that duplicates a sponsor-declared known issue is
#: INVALID, so reporting `knownIssues: 0` routes review effort into
#: pre-invalidated territory. (#3550)
_KNOWN_ISSUE_SECTION = re.compile(
    r"^(?P<hashes>#{1,6})[ \t]*(?::[\w+-]+:[ \t]*)*"
    r"(?P<name>known[ _-]?issues|potential[ _-]?concerns|"
    r"known[ _-]?limitations|acknowledged[ _-]?(?:issues|findings))"
    r"[ \t]*(?::[\w+-]+:[ \t]*)*$",
    re.IGNORECASE | re.MULTILINE,
)

#: A bullet inside such a section.
_SECTION_BULLET = re.compile(r"^[ \t]*[-*+][ \t]+(?P<text>\S.*)$", re.MULTILINE)

#: Where a contest README lives.
_README_NAMES = ("README.md", "readme.md", "Readme.md", "README.MD")


#: A bullet shorter than this is a nav item or a bare link, not a declaration.
#: The length half of the 0.6 heuristic. (#3550, #3745)
_MIN_DECLARATION_CHARS = 12


def known_issue_section_candidates(text: str, source: str) -> list[dict]:
    """Every bullet under a sponsor-declared section, with the heuristic verdict.

    Each item is ``{"entry", "heading", "sentence", "previous", "next",
    "heuristic"}``. ``heuristic`` is the heading-plus-length gate
    :func:`known_issues_from_sections` applies; a typed answer (0.6) reads the
    same candidates and may overrule it in either direction. Pure. (#3745)
    """
    out: list[dict] = []
    for m in _KNOWN_ISSUE_SECTION.finditer(text or ""):
        level = len(m.group("hashes"))
        body = text[m.end():]
        # Stop at the next heading of the same or higher level.
        stop = re.search(rf"^#{{1,{level}}}[ \t]", body, re.MULTILINE)
        if stop:
            body = body[:stop.start()]
        label = re.sub(r"[ _-]+", "-", m.group("name").strip().lower())
        heading = m.group(0).strip()
        bullets = [b.group("text").strip().rstrip(".")
                   for b in _SECTION_BULLET.finditer(body)]
        for i, title in enumerate(bullets, start=1):
            out.append({
                "entry": KnownIssueEntry(
                    id=f"{label}-{i}",
                    title=title[:300],
                    # NOT a severity: the sponsor graded nothing. Empty is the
                    # honest value and `_severity_from_id` would invent one.
                    severity="",
                    status="acknowledged",
                    source=source,
                ),
                "heading": heading,
                "sentence": title[:300],
                "previous": bullets[i - 2][:300] if i >= 2 else "",
                "next": bullets[i][:300] if i < len(bullets) else "",
                # A bare link or a one-word bullet is a nav item, not a
                # declaration.
                "heuristic": len(title) >= _MIN_DECLARATION_CHARS,
            })
    return out


def known_issues_from_sections(text: str, source: str) -> list[KnownIssueEntry]:
    """Sponsor-declared issues under an explicit heading. Pure. (#3550)

    Gated on the HEADING, not on the prose, which is what keeps #3008's lesson
    intact: an ordinary sentence mentioning a known issue is not a declaration,
    while a bullet under `### Known Issues` is exactly that. The section ends at
    the next heading of the same or higher level, so a following `## Scope` does
    not leak its bullets in.

    Ids are synthetic and prefixed by the section, because these entries carry
    none — inventing an `M-01` would give an unseverity-rated prose item the
    shape of a graded finding.
    """
    return [c["entry"] for c in known_issue_section_candidates(text, source)
            if c["heuristic"]]


def detect_known_issues(
    repo: Path,
    *,
    sections: Callable[[str, str], list[KnownIssueEntry]] = known_issues_from_sections,
) -> list[KnownIssueEntry]:
    """Scan the repository for known-issues / acknowledged-findings files.

    *sections* reads one document's sponsor-declared sections; the default is
    the heading-plus-length gate, and a keyed run passes the 0.6 typed reader
    over the same candidates. (#3745)
    """
    entries: list[KnownIssueEntry] = []
    seen_ids: set[str] = set()

    # Find known-issue files in repo root, docs/, audits/
    search_roots = [repo, repo / "docs", repo / "audits", repo / "audit"]
    candidate_files: list[Path] = []

    for root in search_roots:
        if not root.is_dir():
            continue
        for name in _KNOWN_ISSUE_FILES:
            f = root / name
            if f.is_file():
                candidate_files.append(f)

    # Also scan for files with "known" in name under audit dirs
    for dirname in _AUDIT_DIR_NAMES:
        d = repo / dirname
        if d.is_dir():
            for f in d.rglob("*"):
                if f.is_file() and "known" in f.name.lower() and f.suffix.lower() in (".md", ".txt"):
                    if f not in candidate_files:
                        candidate_files.append(f)

    for f in candidate_files:
        try:
            text = f.read_text(errors="replace")
            rel = str(f.relative_to(repo))
        except OSError:
            continue

        # Parse headings: ## [H-01] - Title
        for m in _KNOWN_ISSUE_HEADING.finditer(text):
            issue_id = m.group(1).strip()
            title = m.group(2).strip()
            if issue_id not in seen_ids:
                seen_ids.add(issue_id)
                entries.append(KnownIssueEntry(
                    id=issue_id,
                    title=title,
                    severity=_severity_from_id(issue_id),
                    status="acknowledged",
                    source=rel,
                ))

        # Parse bullet items: - **[M-02]** — Title
        for m in _KNOWN_ISSUE_BULLET.finditer(text):
            issue_id = m.group(1).strip()
            title = m.group(2).strip()
            if issue_id not in seen_ids:
                seen_ids.add(issue_id)
                entries.append(KnownIssueEntry(
                    id=issue_id,
                    title=title,
                    severity=_severity_from_id(issue_id),
                    status="acknowledged",
                    source=rel,
                ))

    # …and the contest README's own `Known Issues` / `Potential Concerns`
    # sections, which carry no finding ids and so matched nothing above. The
    # README is scanned in addition to the dedicated files, because a target
    # usually has one or the other and never both. (#3550)
    section_sources = [repo / name for name in _README_NAMES]
    section_sources += [f for f in candidate_files if f not in section_sources]
    for f in section_sources:
        if not f.is_file():
            continue
        try:
            text = f.read_text(errors="replace")
            rel = str(f.relative_to(repo))
        except (OSError, ValueError):
            continue
        for entry in sections(text, rel):
            key = f"{rel}#{entry.id}"
            if key not in seen_ids:
                seen_ids.add(key)
                entries.append(entry)

    return entries


def _severity_from_id(issue_id: str) -> str:
    """Infer severity from standard issue ID prefix (C-01, H-01, M-02, etc.).

    ``C`` — Critical — was missing, so even once the ID parsed it landed in
    ``scope.knownIssues`` with an empty severity: an acknowledged Critical
    ranked below an acknowledged QA note everywhere the list is sorted or
    filtered by severity. (#2659)
    """
    prefix = issue_id[0].upper() if issue_id else ""
    return {
        "C": "critical", "H": "high", "M": "medium", "L": "low",
        "Q": "informational", "I": "informational",
    }.get(prefix, "")


# ── orchestrator ────────────────────────────────────────────────────────────


def _is_git_worktree(repo: Path) -> bool:
    """True when *repo* is a git working tree.

    ``.git`` is a directory in a normal clone but a *file* (a ``gitdir:``
    pointer) in a git worktree or a submodule checkout — accept both, otherwise
    such checkouts are misclassified as non-git and all git verification is
    skipped. (#893)
    """
    dotgit = repo / ".git"
    return dotgit.is_dir() or dotgit.is_file()


def run_scope_recon(
    repo: Path,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ScopeArtefact:
    """Phase 0.1 — Scope Recon → ScopeArtefact.

    Auto-populates scope.json from the local repository:
     - git metadata (commit, branch, remote URL)
     - framework detection
     - in-scope Solidity file listing
     - dependency extraction (foundry lib/ + npm package.json)

    ``skip_tools`` suppresses the external ``git`` subprocess calls (used when
    the automated sweep runs in an environment without git or without a remote);
    the static file-based analysis below still runs.
    """
    _log("starting scope recon")

    scope = ScopeArtefact()
    # The typed-model session (#3712). Off without TYPESAFE_API_KEY, and every
    # consumer below is reached only through `js.enabled`, so a run without the
    # key never builds a state and writes what it always wrote.
    from audit_core.phases.p0_scoping import jev_p0

    js = jev_p0.session(output_dir)

    # ── the project root ────────────────────────────────────────────────
    # Resolved once, here, so the framework probe, the config-declared source
    # dirs and the dependency manifests all read the same directory. Each used
    # to probe `repo` independently, which is why a nested layout produced
    # framework="" *and* 0 dependencies while inScope looked complete. (#3406)
    project_root, project_framework = find_project_root(repo)
    project_rel = project_root_rel(repo)

    # ── git metadata ────────────────────────────────────────────────────
    has_git = _is_git_worktree(repo)
    if has_git and not skip_tools:
        commit = get_git_commit(repo)
        branch = get_git_branch(repo)
        # The remote URL can carry embedded credentials (https://user:token@…);
        # scrub them before they reach scope.json or the raw git-metadata file.
        remote_url = redact(get_git_remote_url(repo))

        scope.target = TargetRepo(
            repository=remote_url,
            commit=commit,
            branch=branch,
            framework=project_framework,
            projectRoot=project_rel,
        )
        _log(f"git: commit={commit[:8]}... branch={branch}")
        save_raw(output_dir, "git-metadata", (
            f"commit: {commit}\nbranch: {branch}\nremote: {remote_url}\n"
        ))
    else:
        scope.target = TargetRepo(
            framework=project_framework, projectRoot=project_rel,
        )
        if has_git:
            _log("skip_tools set, skipping git metadata")
        else:
            _log("no .git directory, limited metadata")

    # ── in-scope files ──────────────────────────────────────────────────
    framework = scope.target.framework
    if framework == "soroban":
        in_files, excluded = select_rust_source_files(repo)
        scope.inScope = in_files
        _log(f"found {len(in_files)} Rust/Soroban files in scope")
    else:
        # The selection provenance is recorded, not discarded: a relaxed pass or
        # a generated-tree swap both change WHICH files the whole audit runs
        # against, and both used to happen silently. (#3498)
        selection_notes: list[str] = []
        in_files, excluded = select_solidity_files(repo, selection_notes)
        scope.inScope = in_files
        _log(f"found {len(in_files)} Solidity files in scope")
        for note in selection_notes:
            _log(note)
            scope.notes = "; ".join(filter(None, [scope.notes, note]))
        # 0.2: a per-file typed answer refines the directory-list selection,
        # which is kept beside it. (#3730)
        if js.enabled:
            in_files, excluded = _jev_in_scope(
                js, repo, scope, in_files, excluded, output_dir)
            scope.inScope = in_files
    # Record the exclusion decision instead of discarding it: p3
    # `standard_static_analyzers._build_filter_paths` reads `outOfScope` to build
    # slither's `--filter-paths`, so an empty list meant triage reported findings
    # inside vendored OpenZeppelin and mock contracts that Phase 0 had already
    # ruled out. (#2964)
    scope.outOfScope = excluded
    if excluded:
        _log(f"{len(excluded)} file(s) recorded out of scope")

    # ── dependencies ────────────────────────────────────────────────────
    # Read at the project root: `lib/` and `package.json` sit beside the build
    # config, not necessarily at the repo root, so a nested layout reported 0
    # dependencies (and an empty SBOM) for a project with 15. (#3406)
    if framework == "soroban":
        deps = detect_dependencies_cargo(repo)
    else:
        deps = (detect_dependencies_foundry(project_root)
                + detect_dependencies_npm(project_root))
    scope.dependencies = deps
    _log(f"found {len(deps)} dependencies")

    # ── the half-failure, said out loud ─────────────────────────────────
    # Source files but no build config anywhere is almost always a layout this
    # probe still cannot see, and it is the combination that used to pass for a
    # clean recon: `inScope` is populated, so nothing downstream looks twice,
    # while framework="" silently degrades the p1 build, the p3 solc pick and
    # `provenance_check`'s build verification. Say it in the artefact, not only
    # in a log line that dies with the process. (#3406)
    if in_files and not framework:
        scope.degraded = True
        # Half the recon resolved: the file set did, the build model did not.
        scope.completeness = 0.5
        # Appended, never assigned: the selection-provenance notes above
        # (a relaxed pass, a generated-tree swap) are what say WHICH files this
        # audit runs against, and overwriting them loses that. (#3498)
        scope.notes = "; ".join(filter(None, [scope.notes, (
            f"{len(in_files)} source file(s) found but no build config "
            f"(foundry.toml / hardhat.config.* / truffle-config.js / "
            f"brownie-config.yaml / ape-config.yaml) within "
            f"{_PROJECT_ROOT_MAX_DEPTH} directory level(s) of the repo root. "
            f"framework and dependencies are empty as a result. Pass the "
            f"directory that holds the build config as the repo, or add one."
        )]))
        _log(scope.notes)

    # ── upgrade model heuristic ─────────────────────────────────────────
    scope.upgradeModel, scope.upgradeSurface = scan_upgrade_patterns(repo)
    # 0.1: nine family Nouls per in-scope file; the regex pair is kept beside
    # them. (#3726)
    if js.enabled and framework != "soroban":
        _jev_upgrade_families(js, repo, scope)
    if scope.upgradeModel:
        _log(f"upgrade model: {scope.upgradeModel}")
    else:
        _log(f"upgrade surface: {scope.upgradeSurface}")

    # ── previous audits ─────────────────────────────────────────────────
    # Vendored reports, then the ones the docs merely LINK to. Discovery only
    # ever looked at files already in the repo, so a target that links its
    # prior report -- the common case -- produced `previousAudits: []` and no
    # known-issue screening at all. (#3493)
    # 0.3 / 0.4: with the key, a typed "is this an audit report?" reads each
    # document's first page and each link's heading window. (#3732, #3736)
    if js.enabled:
        prev_audits = _jev_previous_audits(js, repo, scope)
        linked = _jev_linked_audits(js, repo, scope)
    else:
        prev_audits = detect_previous_audits(repo)
        linked = detect_linked_audits(repo)
    scope.previousAudits = prev_audits + linked
    if scope.previousAudits:
        _log(
            f"previous audits: {len(prev_audits)} vendored, "
            f"{len(linked)} linked"
        )

    # ── known issues ────────────────────────────────────────────────────
    # 0.6: with the key, one typed answer per bullet under a known-issue
    # heading replaces the length gate. (#3745)
    if js.enabled:
        known = detect_known_issues(repo, sections=_jev_known_issue_reader(js))
    else:
        known = detect_known_issues(repo)
    # Retrieval is opt-in and a no-op by default; it returns the reason either
    # way. See `prior_audits`: the URL is read out of the audit target, so
    # following it is an outbound request on attacker-influenceable content.
    # With the key, the rows' blank severity / status are read too (0.5).
    fetched, fetch_limits = fetch_linked_issues(linked, js=js)
    scope.knownIssues = known + fetched
    if scope.knownIssues:
        _log(f"known issues: {len(scope.knownIssues)} acknowledged findings "
             f"({len(fetched)} from a linked report)")
    # A linked report that was not read is a RECORDED gap, never a silent one:
    # the alternative is a downstream report stating that duplicate-of-prior-
    # audit status could not be evaluated, which is a self-inflicted limitation
    # when the document was one HTTP GET away. (#3493)
    if fetch_limits:
        scope.notes = "; ".join(filter(None, [scope.notes, (
            f"prior audit report(s) are LINKED but their findings were not "
            f"screened against this target, so known-issue status is UNKNOWN, "
            f"not clean: {'; '.join(fetch_limits[:3])}"
        )]))
        scope.completeness = min(scope.completeness, 0.9)

    # ── preserve the engagement source ──────────────────────────────────
    # scope_recon rebuilds scope.json from repo metadata, so without this a
    # ``source`` block recorded "at the start" by an earlier engagement_source
    # step (the bounty competition + resolved repo link) would be clobbered.
    _merge_prior_source(scope, output_dir)

    # 0.15: the p1 actor trust answer, when one exists. (#3795)
    _seed_scope_actor_trust(scope, output_dir)

    js.flush()
    _log("done")
    return scope


def _merge_prior_source(scope: ScopeArtefact, output_dir: Path | None) -> None:
    """Carry an ``engagement_source`` block forward from an existing scope.json.

    Reads the scope.json already present in ``output_dir`` (if any) and, when it
    carries a non-empty ``source``, copies it onto the freshly-built scope,
    back-filling ``engagement.platform`` / ``target.repository`` only when those
    were not derived from the repo. A missing / malformed file is a no-op.
    """
    if output_dir is None:
        return
    prior_path = output_dir / "scope.json"
    if not prior_path.is_file():
        return
    # `errors="replace"` + a `ValueError` catch, mirroring
    # `detect_dependencies_npm` (#1748): `UnicodeDecodeError` is a `ValueError`,
    # neither a `json.JSONDecodeError` nor an `OSError`, so a single non-UTF-8
    # byte in a hand-edited scope.json (an accented competition URL, say) escaped
    # the guard and aborted the whole of Phase 0.1 *after* all the recon work,
    # writing no scope.json at all — contradicting this function's own
    # "a malformed file is a no-op" promise. (#2692)
    try:
        prior = json.loads(prior_path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError, ValueError):
        return
    src = prior.get("source") if isinstance(prior, dict) else None
    if not isinstance(src, dict):
        return

    def _s(value: object) -> str:
        return value.strip() if isinstance(value, str) else ""

    competition = _s(src.get("competitionUrl"))
    platform = _s(src.get("platform"))
    repo_url = _s(src.get("repositoryUrl"))
    if not (competition or platform or repo_url):
        return

    scope.source = EngagementSource(
        competitionUrl=competition, platform=platform, repositoryUrl=repo_url,
    )
    if platform and not scope.engagement.platform:
        scope.engagement.platform = platform
    if repo_url and not scope.target.repository:
        scope.target.repository = repo_url
    _fill_severity_rubric(scope)


def _fill_severity_rubric(scope: ScopeArtefact) -> None:
    """Name the rubric the platform already determines. (#3554)

    `severityRubric` was declared on the model and shipped in the template with
    no producer, so every run surfaced `severityRubric: ""` — which reads as an
    unfilled scoping gap on a target where the rubric is fully determined, and
    `docs/artifacts.md` documents it as "Platform rubric in force", a claim the
    artifact never made.

    Nothing behaves differently: p7 keys off `engagement.platform` and always
    did. This states the consequence of that platform in the artifact a reader
    checks for Phase-0 completeness, and names `default` explicitly rather than
    leaving blank, so "no platform rubric applies" is distinguishable from "we
    never filled this in".
    """
    from audit_core import severity_rubrics

    if scope.severityRubric:
        return
    platform = (scope.engagement.platform or "").strip().lower()
    if not platform:
        return
    known = set(severity_rubrics.platforms())
    scope.severityRubric = platform if platform in known else "default"


#: Every way a Solidity codebase puts logic behind an address it can later
#: change, plus the initializer surface that all of them share.
#:
#: The set used to be four proxy families and stopped there, so a clone-factory
#: protocol reported ``upgradeModel: ""`` — indistinguishable from "not
#: upgradeable" — and every consumer that gates on it stood down: the
#: upgradeability review lane, p3 `proxy_scan` gating, `storage_layout_viz`
#: (which skips with "the target is not upgradeable"), and the client report's
#: "Upgrade Model" line. A clone factory has a real and distinct attack surface,
#: and it is exactly the one that lane exists to inspect — the initializer. On
#: the reported target `Basket.initialize` was `public`, unguarded and reachable
#: on every live clone, safe only because an inherited `initializer` modifier
#: happened to sit on the last statement. (#3412)
#:
#: Order is the report order, most specific first. `abi_fingerprint` reaches
#: `minimal-proxy` from deployed **bytecode**, which is `not-applicable` for a
#: source-shipping target — so the one place that knew about EIP-1167 was the
#: one place that could not run on a contest snapshot. `MinimalProxy` here is
#: that same verdict, reached from source.
_UPGRADE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("UUPS", re.compile(r"UUPSUpgradeable|_authorizeUpgrade|proxiableUUID"
                        r"|ERC1822", re.IGNORECASE)),
    ("TransparentProxy", re.compile(
        r"TransparentUpgradeableProxy|ProxyAdmin|ITransparentUpgradeableProxy",
        re.IGNORECASE)),
    ("Beacon", re.compile(r"BeaconProxy|UpgradeableBeacon|IBeacon"
                          r"|beaconAddress", re.IGNORECASE)),
    ("Diamond", re.compile(r"DiamondCut|IDiamondCut|LibDiamond|IDiamondLoupe"
                           r"|facetAddress|ERC2535", re.IGNORECASE)),
    ("MinimalProxy", re.compile(
        r"\bClones\s*\.\s*clone|cloneDeterministic|ERC1167|EIP1167"
        r"|proxy/Clones\.sol|\bLibClone\b|createClone|predictDeterministicAddress",
        re.IGNORECASE)),
    ("MetaProxy", re.compile(r"MetaProxy|ERC3448|EIP3448", re.IGNORECASE)),
    ("ERC1967Storage", re.compile(
        # The raw slot, used directly by a hand-rolled proxy that imports none
        # of the libraries above.
        r"ERC1967|_IMPLEMENTATION_SLOT|_ADMIN_SLOT|_BEACON_SLOT"
        r"|0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
        re.IGNORECASE)),
    ("NamespacedStorage", re.compile(
        # ERC-7201 exists to keep a storage layout upgrade-safe; using it is a
        # statement of intent to upgrade even when no proxy ships in scope.
        r"ERC7201|erc7201:|@custom:storage-location", re.IGNORECASE)),
    ("MutableImplementation", re.compile(
        # The hand-rolled dispatcher: an implementation address the owner can
        # swap, with no library anywhere.
        r"function\s+setImplementation|function\s+upgradeTo\b"
        r"|function\s+upgradeToAndCall|function\s+setLogic"
        r"|function\s+updateImplementation", re.IGNORECASE)),
)

#: Orthogonal to "which proxy family": what tells the upgradeability lane there
#: is storage-init surface worth reading. A Clones target and a UUPS target share
#: it for different reasons, and it is where the real bug lives on both. (#3412)
_INITIALIZER_PATTERN = re.compile(
    r"\bInitializable\b|\binitializer\b|\breinitializer\b|__\w+_init\b"
    r"|_disableInitializers", re.IGNORECASE)

#: What the detector can honestly claim about the upgrade surface.
UPGRADE_SURFACE_DETECTED = "detected"
UPGRADE_SURFACE_NONE_FOUND = "none-found"
UPGRADE_SURFACE_UNKNOWN = "unknown"


def scan_upgrade_patterns(repo: Path) -> tuple[str, str]:
    """``(upgrade models, surface status)`` for *repo*.

    Deterministic and complete. Iterating an unsorted ``rglob`` and returning on
    the first hit made the answer depend on ``os.scandir`` order: a repo with a
    Diamond facet and a UUPS satellite — a very common layout — returned
    "Diamond" or "UUPS" roughly half the time each, so the same checkout
    produced a different scope.json on a different machine and the
    upgradeability review lane, p3 `proxy_scan` gating and the client report's
    "Upgrade Model" line all ran off a coin flip. Every matched model is now
    collected and reported in a fixed order. (#3001)

    The status is the second half of the answer. ``""`` means "no upgrade
    surface **found**", which is all a pattern scan can claim, and consumers read
    it as "not upgradeable" — a stronger statement the detector is not entitled
    to. ``UPGRADE_SURFACE_UNKNOWN`` separates the case where there was nothing to
    scan at all. (#3412)
    """
    # Scan every existing source dir — a mixed Hardhat+Foundry repo keeps
    # contracts under both src/ and contracts/, so stopping after the first
    # would miss upgrade patterns living in the other. (#894)
    # Drive off the same in-scope selection as `scope.inScope`, so a monorepo or
    # a custom `foundry.toml` `src` layout is covered here too — the two used to
    # disagree, leaving `upgradeModel` empty for exactly the repos whose
    # contracts the hard-coded directory list could not find. Selection already
    # excludes vendored deps and test/mock/script dirs, so a proxy pattern in an
    # out-of-scope file still cannot yield a false upgradeModel. (#2687, #3001)
    found, scanned = _upgrade_hits(repo, select_solidity_files(repo)[0])
    if not scanned:
        return "", UPGRADE_SURFACE_UNKNOWN
    # An initializer alone is not an upgrade model — a one-shot constructor
    # replacement is normal in a non-upgradeable contract too. It is reported
    # only alongside a proxy family, where it names the surface to review.
    proxies = [m for m, _ in _UPGRADE_PATTERNS if m in found]
    if not proxies:
        return "", UPGRADE_SURFACE_NONE_FOUND
    # Fixed order, so the value is a property of the code and not of the
    # filesystem; a repo with several proxy families keeps all of them.
    models = [*proxies]
    if "InitializerBased" in found:
        models.append("InitializerBased")
    return ", ".join(models), UPGRADE_SURFACE_DETECTED


def _upgrade_hits(repo: Path, files: list[str]) -> tuple[set[str], int]:
    """``(family names matched, files read)`` over *files*: the regex half of 0.1."""
    found: set[str] = set()
    scanned = 0
    for rel in files:
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            continue
        scanned += 1
        for model_name, pat in _UPGRADE_PATTERNS:
            if pat.search(text):
                found.add(model_name)
        if _INITIALIZER_PATTERN.search(text):
            found.add("InitializerBased")
    return found, scanned


def _detect_upgrade_model(repo: Path) -> str:
    """The upgrade-model string alone. See :func:`scan_upgrade_patterns`."""
    return scan_upgrade_patterns(repo)[0]


# ── typed-model (Jev) consumers of scope.json (#3712) ─────────────────────
#
# Each row keeps its heuristic above untouched, so a run without
# TYPESAFE_API_KEY is the run it always was: every consumer below is reached
# only through an enabled session, and every value it changes keeps the
# heuristic beside it in the row's `jev` map. The pure cores (`apply_*`) take
# the answers as plain inputs; the `_jev_*` shells build states and ask.

_SCOPE = "p0_scoping/scope.json"


def _signoff_pins(output_dir: Path | None) -> set[str]:
    """Files the client and auditor named explicitly in scope-signoff.json.

    Those are the engagement's own in/out-of-scope decisions, and a model
    answer never moves one. (#3730)
    """
    if output_dir is None:
        return set()
    try:
        data = json.loads((output_dir / "scope-signoff.json").read_text(
            encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return set()
    if not isinstance(data, dict):
        return set()
    pins = {s for s in data.get("agreedInScope") or [] if isinstance(s, str)}
    for ack in data.get("outOfScopeAcknowledgements") or []:
        if isinstance(ack, dict) and isinstance(ack.get("item"), str):
            pins.add(ack["item"])
    return {p.strip().lstrip("./") for p in pins if p.strip()}


def apply_in_scope_answers(
    in_files: list[str],
    excluded: list[str],
    answers: dict[str, Any],
    *,
    pinned: set[str] | None = None,
    skipped: dict[str, str] | None = None,
) -> tuple[list[str], list[str], dict, list[str]]:
    """``(inScope, outOfScope, jev annotation, undecided)`` from 0.2 answers. Pure.

    *answers* maps a candidate file to its ``inScope`` Noul. At or above
    ``IN_SCOPE_TAU`` the file is in scope, at or below ``IN_SCOPE_LOW`` it is
    out, and between the two the directory-list bucket stands and the file is
    listed as undecided: "empty ≠ clean", a file is never silently dropped on a
    guess. A pinned file keeps its bucket. The directory list used to be the
    whole answer, and audited source kept under ``test/`` gave an empty scope
    (#2687, #3498). A model that would empty the scope is not believed: the
    heuristic selection stands and the annotation says why. (#3730)
    """
    from audit_core.phases.p0_scoping import jev_p0

    pinned = pinned or set()
    heur_in = set(in_files)
    new_in = set(in_files)
    files: dict[str, dict] = {}
    undecided: list[str] = []
    for rel in sorted(answers):
        ans = answers[rel]
        heur = "in" if rel in heur_in else "out"
        if ans is None:
            continue
        verdict = jev_p0.band(ans.probability, jev_p0.IN_SCOPE_TAU, jev_p0.IN_SCOPE_LOW)
        if rel in pinned:
            files[rel] = jev_p0.stamp(ans, heur, value=heur, pinned=True)
            continue
        if verdict == "unknown":
            undecided.append(rel)
            files[rel] = jev_p0.stamp(ans, heur, value="unknown")
            continue
        bucket = "in" if verdict == "yes" else "out"
        files[rel] = jev_p0.stamp(ans, heur, value=bucket)
        if bucket == "in":
            new_in.add(rel)
        else:
            new_in.discard(rel)
    for rel, reason in sorted((skipped or {}).items()):
        files[rel] = {"skippedReason": reason,
                      "heuristicValue": "in" if rel in heur_in else "out"}
    ann: dict[str, Any] = {
        "heuristicValue": {"inScope": sorted(heur_in), "outOfScope": sorted(excluded)},
        "files": files,
    }
    if undecided:
        ann["undecided"] = undecided
    if heur_in and not new_in:
        ann["notApplied"] = ("the typed answers would leave no file in scope, so the "
                             "directory-list selection stands")
        return sorted(heur_in), sorted(excluded), ann, undecided
    out = (set(excluded) | (heur_in - new_in)) - new_in
    return sorted(new_in), sorted(out), ann, undecided


def _convention_dir_sources(repo: Path) -> list[str]:
    """.sol files under the top-level `test/` / `script/` convention dirs.

    Those names are excluded by convention, not because the code is never
    audited: a project may keep its audited source there (#3498). The selection
    records only the directory prefix, so the files are listed here for the
    0.2 question to see. Foundry's own ``*.t.sol`` / ``*.s.sol`` suffixes are
    unambiguous and not asked about.
    """
    out: list[str] = []
    for name in sorted(_NON_SOURCE_DIRS - _ALWAYS_NON_SOURCE):
        base = repo / name
        if not base.is_dir():
            continue
        for sol in sorted(base.rglob("*.sol")):
            if sol.name.endswith((".t.sol", ".s.sol")):
                continue
            rel = str(sol.relative_to(repo))
            if not _excluded_sol(rel, relaxed=True):
                out.append(rel)
    return out


def _jev_in_scope(js: Any, repo: Path, scope: ScopeArtefact, in_files: list[str],
                  excluded: list[str], output_dir: Path | None
                  ) -> tuple[list[str], list[str]]:
    """0.2 shell: one ``inScope`` Noul per candidate .sol file. (#3730)"""
    from audit_core.jev_questions import in_scope_file_request

    candidates = sorted(set(in_files) | {e for e in excluded if e.endswith(".sol")}
                        | set(_convention_dir_sources(repo)))
    items, rels, skipped = [], [], {}
    for rel in candidates:
        state, qs = in_scope_file_request(repo, rel)
        if "skippedReason" in state:
            skipped[rel] = state["skippedReason"]
            continue
        items.append((state, qs))
        rels.append(rel)
    results = js.ask_many(items, consumers=[f"{_SCOPE}#inScope[{r}]" for r in rels])
    answers: dict[str, Any] = {}
    for rel, res in zip(rels, results, strict=True):
        if res.ok and res.get("inScope") is not None:
            answers[rel] = res.get("inScope")
        else:
            skipped[rel] = res.skippedReason or "Jev returned no answer for this file."
    new_in, new_out, ann, undecided = apply_in_scope_answers(
        in_files, excluded, answers, pinned=_signoff_pins(output_dir), skipped=skipped)
    scope.jev["inScope"] = ann
    if undecided:
        note = (f"{len(undecided)} file(s) could not be placed in or out of scope "
                f"with confidence and stay in their directory-list bucket: "
                f"{', '.join(undecided[:5])}")
        scope.notes = "; ".join(filter(None, [scope.notes, note]))
        _log(note)
    moved = sorted(set(new_in) ^ set(in_files))
    if moved:
        _log(f"Jev moved {len(moved)} file(s) across the scope line: {', '.join(moved[:5])}")
    return new_in, new_out


def apply_upgrade_answers(
    heuristic: tuple[str, str],
    initializer: bool,
    answers: dict[str, dict[str, Any]],
    scanned: list[str],
) -> tuple[str, str, dict]:
    """``(upgradeModel, upgradeSurface, jev annotation)`` from 0.1 answers. Pure.

    *answers* maps each in-scope file to its per-family Nouls. A family's
    probability is its highest over the files. It counts at or above
    ``UPGRADE_FAMILY_TAU``, is ruled out at or below ``UPGRADE_FAMILY_LOW``,
    and in between the regex answer for that family stands, because an
    uncertain model has not refuted it. The claim keeps its three states:
    ``detected`` when a family counts, ``none-found`` only when every family
    was confidently ruled out on every scanned file, and ``unknown`` otherwise,
    never the more probable option. The families are reported in the fixed
    order, so the value is a property of the code and not of the walk
    (#3001), and a clone factory the regex missed is reached from the code
    (#3412). (#3726)
    """
    from audit_core.jev_questions import UPGRADE_FAMILIES
    from audit_core.phases.p0_scoping import jev_p0

    heur_model, heur_surface = heuristic
    heur_fams = {m.strip() for m in heur_model.split(",") if m.strip()}
    order = [m for m, _ in _UPGRADE_PATTERNS if m in UPGRADE_FAMILIES]
    families: dict[str, dict] = {}
    chosen: list[str] = []
    verdicts: list[str] = []
    for fam in order:
        best = None
        for rel in sorted(answers):
            ans = answers[rel].get(fam)
            if ans is not None and (best is None or ans.probability > best.probability):
                best = ans
        if best is None:
            verdicts.append("unknown")
            if fam in heur_fams:
                chosen.append(fam)
            continue
        verdict = jev_p0.band(best.probability, jev_p0.UPGRADE_FAMILY_TAU,
                              jev_p0.UPGRADE_FAMILY_LOW)
        verdicts.append(verdict)
        families[fam] = jev_p0.stamp(best, fam in heur_fams, value=verdict)
        if verdict == "yes" or (verdict == "unknown" and fam in heur_fams):
            chosen.append(fam)
    complete = bool(scanned) and all(rel in answers for rel in scanned)
    if chosen:
        model = ", ".join(chosen + (["InitializerBased"] if initializer else []))
        surface = UPGRADE_SURFACE_DETECTED
    elif complete and all(v == "no" for v in verdicts):
        model, surface = "", UPGRADE_SURFACE_NONE_FOUND
    else:
        model, surface = "", UPGRADE_SURFACE_UNKNOWN
    ann = {
        "upgradeModel": {"heuristicValue": heur_model, "families": families},
        "upgradeSurface": {"heuristicValue": heur_surface, "value": surface,
                           "filesAnswered": len(answers), "filesScanned": len(scanned)},
    }
    return model, surface, ann


def _jev_upgrade_families(js: Any, repo: Path, scope: ScopeArtefact) -> None:
    """0.1 shell: nine family Nouls per in-scope file, one request each. (#3726)"""
    from audit_core.jev_questions import upgrade_family_request

    files = [f for f in scope.inScope if f.endswith(".sol")]
    found, _ = _upgrade_hits(repo, files)
    items, rels, skipped = [], [], {}
    for rel in files:
        state, qs = upgrade_family_request(repo, rel)
        if "skippedReason" in state:
            skipped[rel] = state["skippedReason"]
            continue
        items.append((state, qs))
        rels.append(rel)
    results = js.ask_many(items, consumers=[f"{_SCOPE}#upgradeModel" for _ in rels])
    answers: dict[str, dict[str, Any]] = {}
    for rel, res in zip(rels, results, strict=True):
        if res.ok:
            answers[rel] = dict(res.answers or {})
        else:
            skipped[rel] = res.skippedReason
    heuristic = (scope.upgradeModel, scope.upgradeSurface)
    model, surface, ann = apply_upgrade_answers(
        heuristic, "InitializerBased" in found, answers, files)
    if skipped:
        ann["upgradeSurface"]["skipped"] = skipped
    scope.upgradeModel, scope.upgradeSurface = model, surface
    scope.jev["upgradeModel"] = ann["upgradeModel"]
    scope.jev["upgradeSurface"] = ann["upgradeSurface"]
    if (model, surface) != heuristic:
        _log(f"upgrade model (Jev): {model or surface} (regex: "
             f"{heuristic[0] or heuristic[1]})")


def _first_page(path: Path, limit: int = 3000) -> str:
    """The first page of a report, as text: what 0.3 reads instead of a filename."""
    from audit_core.phases.p0_scoping.prior_audits import extract_report_text

    text = extract_report_text(path)
    return text.split("\f", 1)[0][:limit]


def _firm_labels() -> list[str]:
    return sorted(set(_AUDITOR_HINTS.values())) + ["other", "unknown"]


def firm_question() -> Any:
    from audit_core.jev import Choice

    return Choice("Which firm or contest platform produced this audit report?",
                  _firm_labels())


def apply_audit_report_answers(
    candidates: list[tuple[PreviousAuditEntry, bool]],
    answers: list[tuple[Any, Any] | None],
) -> tuple[list[PreviousAuditEntry], list[dict]]:
    """``(entries kept, entries dropped)`` from 0.3 answers. Pure.

    *candidates* pairs each filename-derived entry with whether the filename
    filter accepted it; *answers* is ``(auditReport Noul, firm Choice)`` per
    candidate, or ``None``. The Noul keeps a report at or above
    ``AUDIT_REPORT_TAU``, drops one at or below ``AUDIT_REPORT_LOW``, and lets
    the filename verdict stand between: a design doc under `security/` was
    counted as an audit (#2702). The firm is read from the first page only
    when the document is a report and the Choice clears ``FIRM_CONFIDENCE``;
    below it the filename's firm stands, and the answer is recorded as
    ``unknown``, never as the most probable firm. (#3732)
    """
    from audit_core.phases.p0_scoping import jev_p0

    kept: list[PreviousAuditEntry] = []
    dropped: list[dict] = []
    for (entry, heur), pair in zip(candidates, answers, strict=True):
        if pair is None:
            if heur:
                kept.append(entry)
            continue
        rep, firm = pair
        verdict = jev_p0.band(rep.probability if rep is not None else None,
                              jev_p0.AUDIT_REPORT_TAU, jev_p0.AUDIT_REPORT_LOW)
        keep = heur if verdict == "unknown" else verdict == "yes"
        if not keep:
            if heur and rep is not None:
                dropped.append({"reportPath": entry.reportPath, "url": entry.url,
                                **jev_p0.stamp(rep, True, value=verdict)})
            continue
        if rep is not None:
            entry.jev["report"] = jev_p0.stamp(rep, heur, value=verdict)
        if firm is not None and verdict == "yes":
            label = firm.label(jev_p0.FIRM_CONFIDENCE)
            applied = label not in ("unknown", "other") and label != entry.auditor
            entry.jev["auditor"] = jev_p0.stamp(firm, entry.auditor, value=label,
                                                applied=applied)
            if applied:
                entry.auditor = label
        kept.append(entry)
    return kept, dropped


def _jev_previous_audits(js: Any, repo: Path, scope: ScopeArtefact
                         ) -> list[PreviousAuditEntry]:
    """0.3 shell: "is this an audit report?" plus the firm, per document."""
    from audit_core.phases.p0_scoping import jev_p0

    cands = previous_audit_candidates(repo, widen=True)
    entries = [(audit_entry_for(f, rel), accepted) for f, rel, accepted in cands]
    items, idx = [], []
    for i, (f, rel, _) in enumerate(cands):
        page = _first_page(f)
        state = {"path": rel.replace("\\", "/"), "filename": f.name, "firstPage": page}
        items.append((state, {"auditReport": jev_p0.AUDIT_REPORT, "firm": firm_question()}))
        idx.append(i)
    results = js.ask_many(items, consumers=[
        {"auditReport": f"{_SCOPE}#previousAudits[{cands[i][1]}]",
         "firm": f"{_SCOPE}#previousAudits[{cands[i][1]}].auditor"} for i in idx])
    answers: list[tuple[Any, Any] | None] = [None] * len(cands)
    for i, res in zip(idx, results, strict=True):
        if res.ok:
            answers[i] = (res.get("auditReport"), res.get("firm"))
    kept, dropped = apply_audit_report_answers(entries, answers)
    if dropped:
        scope.jev.setdefault("previousAudits", {}).setdefault("dropped", []).extend(dropped)
    return kept


def apply_linked_audit_answers(
    candidates: list[dict], answers: dict[str, Any],
) -> tuple[list[PreviousAuditEntry], list[dict], list[str]]:
    """``(entries, dropped, undecided urls)`` from 0.4 answers. Pure.

    One answer per distinct href (the first occurrence the regex accepted,
    else the first occurrence). At or above ``AUDIT_REPORT_TAU`` the link is a
    prior report, at or below ``AUDIT_REPORT_LOW`` it is not, and between the
    two it is left out and listed as undecided, so the scope says it could not
    tell rather than asserting either way. A link with no answer keeps the
    regex verdict. (#3736)
    """
    from audit_core.phases.p0_scoping import jev_p0

    first: dict[str, dict] = {}
    for c in candidates:
        cur = first.get(c["href"])
        if cur is None or (c["heuristic"] and not cur["heuristic"]):
            first[c["href"]] = c
    heur_by = {h: any(c["heuristic"] for c in candidates if c["href"] == h) for h in first}
    out: list[PreviousAuditEntry] = []
    dropped: list[dict] = []
    undecided: list[str] = []
    for href, c in first.items():
        ans = answers.get(href)
        heur = heur_by[href]
        if ans is None:
            if heur:
                out.append(c["entry"])
            continue
        verdict = jev_p0.band(ans.probability, jev_p0.AUDIT_REPORT_TAU, jev_p0.AUDIT_REPORT_LOW)
        if verdict == "yes":
            c["entry"].jev["report"] = jev_p0.stamp(ans, heur, value=verdict)
            out.append(c["entry"])
            continue
        if verdict == "unknown":
            undecided.append(href)
        if heur or verdict == "unknown":
            dropped.append({"url": href, **jev_p0.stamp(ans, heur, value=verdict)})
    return out, dropped, undecided


def _jev_linked_audits(js: Any, repo: Path, scope: ScopeArtefact
                       ) -> list[PreviousAuditEntry]:
    """0.4 shell: the 0.3 question over each link and its heading window."""
    from audit_core.phases.p0_scoping import jev_p0
    from audit_core.phases.p0_scoping.prior_audits import linked_audit_candidates

    cands = linked_audit_candidates(repo)
    first: dict[str, dict] = {}
    for c in cands:
        cur = first.get(c["href"])
        if cur is None or (c["heuristic"] and not cur["heuristic"]):
            first[c["href"]] = c
    hrefs = list(first)
    items = [({"linkText": first[h]["label"], "href": h, "context": first[h]["window"]},
              {"auditReport": jev_p0.AUDIT_REPORT}) for h in hrefs]
    results = js.ask_many(items, consumers=[f"{_SCOPE}#previousAudits[{h}]" for h in hrefs])
    answers = {h: res.get("auditReport") for h, res in zip(hrefs, results, strict=True)
               if res.ok}
    out, dropped, undecided = apply_linked_audit_answers(cands, answers)
    if dropped:
        scope.jev.setdefault("previousAudits", {}).setdefault("dropped", []).extend(dropped)
    if undecided:
        scope.notes = "; ".join(filter(None, [scope.notes, (
            f"{len(undecided)} linked document(s) could not be classified as prior "
            f"audit reports with confidence and are left out of previousAudits: "
            f"{', '.join(undecided[:3])}")]))
    return out


def apply_known_issue_answers(candidates: list[dict], answers: list[Any]
                              ) -> list[KnownIssueEntry]:
    """The sponsor-declared entries a 0.6 answer keeps. Pure.

    One Noul per bullet under a known-issue heading. At or above
    ``KNOWN_ISSUE_TAU`` the bullet is a declaration, at or below
    ``KNOWN_ISSUE_LOW`` it is not, and between the two the heading-plus-length
    gate stands. The entry keeps the section-derived id and an empty
    severity: the sponsor graded nothing, and the model is not asked to invent
    a grade either (#3008). (#3745)
    """
    from audit_core.phases.p0_scoping import jev_p0

    out: list[KnownIssueEntry] = []
    for c, ans in zip(candidates, answers, strict=True):
        heur = bool(c["heuristic"])
        if ans is None:
            if heur:
                out.append(c["entry"])
            continue
        verdict = jev_p0.band(ans.probability, jev_p0.KNOWN_ISSUE_TAU, jev_p0.KNOWN_ISSUE_LOW)
        keep = heur if verdict == "unknown" else verdict == "yes"
        if keep:
            entry = c["entry"]
            entry.jev["declared"] = jev_p0.stamp(ans, heur, value=verdict)
            out.append(entry)
    return out


def _jev_known_issue_reader(js: Any) -> Callable[[str, str], list[KnownIssueEntry]]:
    """0.6 shell: a ``sections`` reader for :func:`detect_known_issues`."""
    from audit_core.phases.p0_scoping import jev_p0

    def read(text: str, source: str) -> list[KnownIssueEntry]:
        cands = known_issue_section_candidates(text, source)
        items = [({"source": source, "heading": c["heading"], "sentence": c["sentence"],
                   "previous": c["previous"], "next": c["next"]},
                  {"declared": jev_p0.KNOWN_ISSUE}) for c in cands]
        results = js.ask_many(items, consumers=[
            f"{_SCOPE}#knownIssues[{source}#{c['entry'].id}]" for c in cands])
        answers = [res.get("declared") if res.ok else None for res in results]
        return apply_known_issue_answers(cands, answers)

    return read


# ── 0.15: the p1 actor trust answer, carried into scope.actors ──────────────

_TRUST_LEVELS = ("trusted", "semi-trusted", "untrusted")


def _p1_trust(actor: dict) -> tuple[str, str, dict]:
    """``(trustLevel, decision id, provenance)`` of one p1 actor, or blanks.

    Only a model-origin level counts: the answer #3835 (row 1.7) stamps with a
    decision id. The id is read from the actor's ``jev.trustLevel`` map, or
    from a flat ``trustLevelJevDecisionId`` / ``jevDecisionId``, whichever
    the p1 producer writes; a level with no id is the agent's or the scope's
    own and is not the answer this row consumes.
    """
    level = actor.get("trustLevel")
    if not isinstance(level, str) or level.strip().lower() not in _TRUST_LEVELS:
        return "", "", {}
    ann = actor.get("jev") if isinstance(actor.get("jev"), dict) else {}
    tl = ann.get("trustLevel") if isinstance(ann.get("trustLevel"), dict) else {}
    did = (tl.get("jevDecisionId") or actor.get("trustLevelJevDecisionId")
           or actor.get("jevDecisionId") or "")
    from audit_core import jev

    if not jev.is_decision_id(did):
        return "", "", {}
    prov = {"jevDecisionId": did}
    for k in ("jevProbability", "jevConfidence"):
        v = tl.get(k, actor.get(k))
        if isinstance(v, (int, float)):
            prov[k] = v
    return level.strip().lower(), did, prov


def _actor_key(name: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def seed_actor_trust(actors: list[ScopeActor], assumptions: list[str],
                     p1_actors: list[dict]) -> list[tuple[int, str]]:
    """Fill blank ``trustLevel`` from the p1 answer and seed assumptions. (#3795)

    Mutates *actors* and *assumptions*; returns ``(actor index, decision id)``
    per level it filled. A level the auditor set is never touched, and an
    assumption is appended for a trusted actor only when no existing
    assumption already names it. Each seeded assumption carries the decision
    id, so ``validate`` can resolve it. Pure apart from the mutation.
    """
    by_name: dict[str, tuple[str, str, dict, list[str]]] = {}
    for a in p1_actors:
        if not isinstance(a, dict):
            continue
        level, did, prov = _p1_trust(a)
        if level:
            powers = [p for p in a.get("powers") or [] if isinstance(p, str)]
            by_name.setdefault(_actor_key(a.get("name")), (level, did, prov, powers))
    filled: list[tuple[int, str]] = []
    for i, actor in enumerate(actors):
        hit = by_name.get(_actor_key(actor.name))
        if hit is None or actor.trustLevel:
            continue
        level, did, prov, p1_powers = hit
        actor.trustLevel = level
        actor.jev["trustLevel"] = {**prov, "heuristicValue": "",
                                   "source": "p1_fingerprinting/actors.json"}
        filled.append((i, did))
        if level != "trusted":
            continue
        if any(actor.name and actor.name.lower() in s.lower() for s in assumptions):
            continue
        powers = actor.powers or p1_powers
        what = ", ".join(powers[:4]) if powers else "exercise its role"
        assumptions.append(f"`{actor.name}` is trusted to {what} ({did})")
    return filled


def _seed_scope_actor_trust(scope: ScopeArtefact, output_dir: Path | None) -> None:
    """0.15 shell: read p1 actors.json and the prior scope.json's actors.

    Recon rebuilds scope.json, and its only actors are the ones an auditor or
    intake wrote into the previous one. They are carried forward here only
    when the p1 answer exists to seed them, so a run with no such answer (every
    run without the key) writes what it always wrote.
    """
    if output_dir is None:
        return
    from audit_core.phases.p0_scoping import jev_p0

    try:
        p1 = json.loads((output_dir.parent / "p1_fingerprinting" / "actors.json").read_text(
            encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return
    p1_actors = [a for a in (p1.get("actors") if isinstance(p1, dict) else None) or []
                 if isinstance(a, dict)]
    if not any(_p1_trust(a)[0] for a in p1_actors):
        return
    if not scope.actors:
        try:
            prior = json.loads((output_dir / "scope.json").read_text(
                encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            prior = {}
        if isinstance(prior, dict):
            from audit_core.artifact_io import from_dict

            scope.actors = [from_dict(ScopeActor, a) for a in prior.get("actors") or []
                            if isinstance(a, dict)]
            if not scope.assumptions:
                scope.assumptions = [s for s in prior.get("assumptions") or []
                                     if isinstance(s, str)]
    filled = seed_actor_trust(scope.actors, scope.assumptions, p1_actors)
    root = jev_p0.root_of(output_dir)
    for i, did in filled:
        jev_p0.add_consumer(root, did, f"{_SCOPE}#actors[{i}].trustLevel")
    if filled:
        _log(f"trust level from the p1 answer for {len(filled)} actor(s)")
