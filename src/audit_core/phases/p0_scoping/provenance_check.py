"""
Phase 0.2 — Code Provenance Check

Auto-populates provenance.json by verifying:
 - Commit hash exists and matches HEAD
 - Git submodules are pinned and verified
 - Vendored dependencies have local modifications
 - Build compiles (forge build / hardhat compile) — note: a clean compile is
   *not* byte-for-byte reproducibility, which we cannot prove here (#1670)
 - Deployed bytecode **compared** against the locally compiled runtime artifact

Phase 0 exists to establish how far the audited source can be trusted, and "is
the source I audited what is actually deployed?" is its ground-truth question.
For a long time it could not be answered: #1670 found the check structurally
incapable of returning a positive match — it could retrieve on-chain bytecode
but had no local reference artifact to diff it against — and shipped the honest
half of its own two options, renaming the signal to what was really verified.

This is the other half. The local reference *is* produced inside the phase:
``check_build_reproducible`` already runs ``forge build`` / ``hardhat compile``,
which writes ``deployedBytecode`` into the build artefacts, and nothing diffed
it. :func:`compare_runtime_bytecode` now does, after the normalisation such a
comparison requires (metadata trailer, immutables). Diffyscan runs alongside it
where installed, as an independent second opinion.

The #1670 honesty contract is unchanged and is the load-bearing part: a
comparison that **cannot be performed** — no addresses, no RPC, no build, no
matching artefact, tool absent — still returns ``(False, reason)``. Only an
actual byte-level comparison may return True. "Retrieved" must never read as
"matched". (#1670, #3395)
"""

from __future__ import annotations

import itertools
import json
import posixpath
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from audit_core.models import Provenance, SubmoduleEntry, VendoredDep
from audit_core.runner import log, run, save_raw, which

PHASE = "0.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _as_dict(value: object) -> dict:
    """Return *value* if it is a ``dict``, else an empty dict.

    ``scope.json`` is read from the (untrusted) target repo; a valid-JSON but
    malformed shape like ``{"target": null}`` yields ``None`` for a present key,
    which would crash ``.get()`` chains. Coercing non-dicts to ``{}`` keeps the
    check degrading gracefully instead of aborting Phase 0. (#1750)
    """
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list:
    """Return *value* if it is a ``list``, else an empty list (see ``_as_dict``)."""
    return value if isinstance(value, list) else []


def _run(cmd: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    """Run a subprocess via ``runner.run``, additionally tolerating non-UTF-8 output.

    ``runner.run`` decodes stdout/stderr in text mode; a vendored dep with
    non-UTF-8 filenames makes git emit bytes the codec cannot decode, which
    surfaces as ``UnicodeDecodeError`` from *inside* ``subprocess.run``
    (``runner.run`` only catches ``OSError``/``TimeoutExpired``). Treat that as
    an unreadable run (rc 126) so the check degrades rather than aborting the
    phase. (#1750)
    """
    try:
        return run(cmd, cwd=cwd, timeout=timeout)
    except UnicodeDecodeError:
        return subprocess.CompletedProcess(
            cmd, returncode=126, stdout="", stderr="tool output was not valid UTF-8",
        )


def _is_git_worktree(repo: Path) -> bool:
    """True when *repo* is a git working tree.

    ``.git`` is a directory in a normal clone but a *file* (a ``gitdir:``
    pointer) in a git worktree or submodule checkout — accept both, otherwise
    commit/submodule/vendored-dep verification is skipped for such repos. (#893)
    """
    dotgit = repo / ".git"
    return dotgit.is_dir() or dotgit.is_file()


# ── commit verification ────────────────────────────────────────────────────


def _head_matches(expected_commit: str, actual: str) -> bool:
    """True when a non-empty pinned commit is a prefix of the resolved HEAD.

    Shared by ``verify_commit`` and the orchestrator's mismatch note so the two
    can never disagree about *why* a commit came back unverified — a hash
    mismatch and a dirty work tree both clear ``verified``. (#2719)

    ``actual`` is stripped by the caller; strip ``expected`` too so a pinned
    commit carrying trailing whitespace/newline in scope.json doesn't break the
    prefix match and raise a false "unverified" against a HEAD that matches.
    """
    expected = expected_commit.strip()
    if not expected:
        return False
    return actual.lower().startswith(expected.lower())


def verify_commit(
    repo: Path,
    expected_commit: str,
    *,
    dirty: list[str] | None = None,
    degraded: list[str] | None = None,
    audited_paths: list[str] | None = None,
) -> tuple[bool, str]:
    """Verify that the repo HEAD matches the expected commit hash.

    Returns ``(verified, actual)``. ``verified`` is only ever ``True`` when a
    non-empty *expected_commit* was supplied and HEAD genuinely matches it. When
    no commit was pinned we report the resolved HEAD but return ``verified=False``
    — collapsing "nothing to check" to ``True`` would over-claim confidence,
    whereas the build/bytecode checks collapse the same unknown to the safe
    ``False``. The three-state distinction (verified / unverified / not-checked)
    is derived from the return by ``_commit_status``. (#1750)

    A matching HEAD says nothing about the *bytes* under review: uncommitted
    edits to tracked source are audited but are not in the pinned commit, so
    ``verified`` additionally requires a clean work tree — the old check
    compared HEAD alone and reported a backdoored working copy as "verified".
    Modified paths are appended to *dirty* (for the caller's note) and a
    ``git status`` that could not run is appended to *degraded*, in which case
    cleanliness is UNKNOWN and ``verified`` stays False. (#2573)
    """
    result = _run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=10)
    if result.returncode != 0:
        return False, ""
    actual = result.stdout.strip()
    matched = _head_matches(expected_commit, actual)

    # Include untracked files, then keep only the ones that can affect the audit
    # surface.  ``-uno`` made an untracked in-scope Solidity file invisible, so
    # a checkout could report commitVerified=True while auditing bytes that do
    # not exist in the pinned commit.  Conversely, treating every untracked file
    # as dirty would make the framework's own audit-output/ invalidate every
    # run.  The caller supplies the authoritative in-scope paths when available;
    # standalone callers conservatively treat Solidity/Rust/build config files
    # as audit-relevant.
    status = _run(
        ["git", "status", "--porcelain", "--untracked-files=all"],
        cwd=repo,
        timeout=15,
    )
    if status.returncode != 0:
        if degraded is not None:
            degraded.append(
                f"`git status` exited {status.returncode}: could not confirm the "
                "work tree is clean at the reviewed commit",
            )
        return False, actual  # cleanliness unknown → never report verified
    def _untracked_is_relevant(path: str) -> bool:
        clean = path.strip().strip('"').replace("\\", "/")
        if audited_paths is not None:
            for item in audited_paths:
                if not isinstance(item, str):
                    continue
                wanted = item.strip().strip("/").replace("\\", "/")
                if clean == wanted or (wanted and clean.startswith(wanted + "/")):
                    return True
            return False
        name = Path(clean).name.lower()
        return (
            clean.lower().endswith((".sol", ".rs"))
            or name in {"foundry.toml", "package.json", "cargo.toml", "cargo.lock"}
            or name.startswith("hardhat.config.")
        )

    # porcelain v1 lines are "XY <path>". Tracked modifications always count;
    # untracked files count only when they are part of (or can define) the audit.
    modified: list[str] = []
    for ln in status.stdout.splitlines():
        if not ln.strip():
            continue
        path = ln[3:].strip()
        if ln.startswith("??") and not _untracked_is_relevant(path):
            continue
        modified.append(path)
    if modified and dirty is not None:
        dirty.extend(modified)
    if not expected_commit.strip():
        return False, actual  # no expectation → nothing was verified
    return matched and not modified, actual


def _commit_status(expected_commit: str, actual: str, verified: bool) -> str:
    """Three-state commit-verification status: verified | unverified | not-checked.

    ``not-checked`` when no client commit was pinned (nothing to check against),
    ``verified`` when a pinned commit matched HEAD, ``unverified`` when a commit
    was expected but could not be confirmed (mismatch, or HEAD unresolved). (#1750)
    """
    if not expected_commit.strip():
        return "not-checked"  # no (or whitespace-only) pin → nothing to check
    if not actual:
        return "unverified"  # expected a commit but git could not resolve HEAD
    return "verified" if verified else "unverified"


# ── where the dependencies live ─────────────────────────────────────────────


def _dependency_roots(repo: Path) -> list[Path]:
    """Every directory whose ``lib/`` and ``.gitmodules`` this check must read.

    The repo root plus every build root under it. Both halves of the git
    provenance triad used to probe ``<repo>/lib`` and ``<repo>/.gitmodules``
    alone, which is right only when the Solidity project *is* the repo root. A
    workspace of sibling Foundry projects (three roots, thirteen dependency
    trees, a ``.gitmodules`` one level down) therefore reported
    ``submodules: 0, vendoredDeps: 0`` with ``completeness: 1.0`` — "checked,
    there are none" for directories the scan never opened, and the unpinnable
    trees are exactly the supply-chain finding this check exists to surface.
    (#3742, the provenance half of #3549/#3741)

    The root is included even when it carries no build config of its own, so a
    single-project layout returns exactly what it always did.

    The rule itself now lives in :func:`audit_core.build_roots.build_roots`,
    shared with the eight Phase-1/Phase-3 producers that had the same root-only
    blind spot (#3744). This wrapper stays because the name says what THIS check
    wants the roots for.
    """
    from audit_core.build_roots import build_roots

    return build_roots(repo)


def _root_rel(repo: Path, root: Path) -> str:
    """*root* relative to *repo* in posix form; ``""`` for the repo itself."""
    try:
        rel = root.relative_to(repo).as_posix()
    except ValueError:
        return ""
    return "" if rel in (".", "") else rel


def _repo_rel_path(prefix: str, path: str) -> str:
    """Join a build root's *prefix* to a path reported relative to that root."""
    joined = f"{prefix}/{path}" if prefix else path
    return posixpath.normpath(joined)


# ── submodule verification ──────────────────────────────────────────────────


# ``git submodule status`` prints "<sha> <path>[ (<describe>)]". A submodule
# path may legally contain spaces, so the path is matched non-greedily up to an
# optional trailing describe suffix instead of being whitespace-split — the old
# ``split(None, 2)`` recorded "lib/my dep (v5)" under the truncated path
# "lib/my", attributing the pin verdict to a path that does not exist. (#3019)
_SUBMODULE_STATUS_RE = re.compile(
    r"^(?P<sha>[0-9a-fA-F]+)\s+(?P<path>.*?)(?:\s+\([^()]*\))?$",
)


def verify_submodules(
    repo: Path, *, degraded: list[str] | None = None,
) -> list[SubmoduleEntry]:
    """List and verify git submodule pins.

    When *degraded* is provided, a reason string is appended to it if the
    ``git submodule status`` command could not complete (binary absent → rc 127,
    timeout on a large tree → rc 124, other git error) — so the caller can tell
    "checked, no submodules" (rc 0, empty output) apart from "could not check",
    which otherwise both produce an empty list. (#1750)

    Every build root is asked, not the repo root alone, and each root's own
    ``.gitmodules`` is read: a declaration git has no pin for (the submodule is
    not registered in *this* work tree, e.g. a contest snapshot copied out of a
    parent repo) is recorded with an empty ``pinnedTo`` and ``verified=False``
    rather than dropped, because "declared but unpinnable" is a supply-chain
    finding and collapsing it to zero entries reads as "there are none".
    (#3742)
    """
    entries: list[SubmoduleEntry] = []
    by_path: dict[str, SubmoduleEntry] = {}

    for root in _dependency_roots(repo):
        prefix = _root_rel(repo, root)
        result = _run(
            ["git", "submodule", "status", "--recursive"], cwd=root, timeout=30,
        )
        if result.returncode != 0:
            if degraded is not None:
                where = prefix or "the repo root"
                degraded.append(
                    f"`git submodule status` exited {result.returncode} in "
                    f"{where}: submodule pin verification could not complete",
                )
            continue
        for line in (result.stdout or "").strip().splitlines():
            line = line.strip()
            if not line:
                continue
            # git submodule status prefixes the SHA with the working state: a
            # clean entry (checked out at the pinned SHA) starts with the hex
            # SHA itself (the leading space was stripped above), while '+'
            # (checked out at a different SHA), '-' (not initialized) and 'U'
            # (merge conflict) all mean the checkout does not match the pin.
            # Only the clean state is verified — the old ``startswith("+")``
            # test marked '-'/'U' entries verified=True.
            unverified = line[:1] in "+-U"
            match = _SUBMODULE_STATUS_RE.match(line.lstrip("+-U "))
            if not (match and match.group("path").strip()):
                continue
            # Paths print relative to the CWD, so they are relative to the build
            # root we asked, not to the repo. Re-anchor before deduping, or the
            # same submodule seen from two roots lands under two paths. (#3742)
            path = _repo_rel_path(prefix, match.group("path").strip())
            if path in by_path:
                continue
            entry = SubmoduleEntry(
                path=path,
                pinnedTo=match.group("sha"),
                verified=not unverified,
            )
            by_path[path] = entry
            entries.append(entry)

    entries += _unpinned_declared_submodules(repo, by_path, degraded=degraded)
    return entries


def _declared_submodule_paths(gitmodules: Path) -> list[str]:
    """The ``path =`` values declared in a ``.gitmodules`` file. (#3742)"""
    from audit_core.phases.p0_scoping.sbom_ingestion import parse_gitmodules

    try:
        text = gitmodules.read_text(errors="replace")
    except OSError:
        return []
    return parse_gitmodules(text)[0]


def _unpinned_declared_submodules(
    repo: Path,
    by_path: dict[str, SubmoduleEntry],
    *,
    degraded: list[str] | None = None,
) -> list[SubmoduleEntry]:
    """Submodules a ``.gitmodules`` declares that git reported no pin for.

    These are the ones with no verifiable provenance at all, so they must be
    distinguishable from "no dependencies": recorded with ``pinnedTo=""`` and
    ``verified=False``, and degrading the check so an absent finding is never
    read as a clean one. (#3742)
    """
    extra: list[SubmoduleEntry] = []
    for root in _dependency_roots(repo):
        gitmodules = root / ".gitmodules"
        if not gitmodules.is_file():
            continue
        prefix = _root_rel(repo, root)
        for declared in _declared_submodule_paths(gitmodules):
            path = _repo_rel_path(prefix, declared)
            if path in by_path:
                continue
            entry = SubmoduleEntry(path=path, pinnedTo="", verified=False)
            by_path[path] = entry
            extra.append(entry)
            if degraded is not None:
                where = f"{prefix}/.gitmodules" if prefix else ".gitmodules"
                degraded.append(
                    f"{path} is declared in {where} but git reports no pin for "
                    f"it: the dependency's upstream commit is UNVERIFIABLE, "
                    f"not clean",
                )
    return extra


# ── vendored dependency diff ────────────────────────────────────────────────


def check_vendored_deps(
    repo: Path, *, degraded: list[str] | None = None,
) -> list[VendoredDep]:
    """Check for local modifications in vendored/lib dependencies.

    When *degraded* is provided, a reason string is appended to it if a git
    command for some dependency could not complete (binary absent, timeout, or
    other error) — otherwise the failed run's empty output collapses to
    ``locallyModified=False``, indistinguishable from "checked, clean". (#1750)
    A dep that is not its own git work tree has no reference to compare against
    at all, so it is likewise recorded as unverifiable rather than clean. (#3016)

    Every build root's ``lib/`` is walked, not ``<repo>/lib`` alone, so a
    workspace of sibling projects reports its dependency trees instead of the
    empty list that a repo root without a ``lib/`` used to produce. (#3742)

    A dependency can also be vendored **by copying its source files in**, with
    no ``lib/`` and no package manager anywhere — the TronBox / flattened /
    Remix-export convention. That layout was structurally invisible: the whole
    walk was scoped to ``lib/``, so a bridge whose build root holds ~50
    hand-copied OpenZeppelin files beside its own contracts reported
    ``vendoredDeps: 0, degraded: false, completeness: 1.0``, and a reader could
    not tell "this repo vendors nothing" from "this repo vendors 50 files in a
    layout I do not inspect". :func:`_source_vendored_deps` reads the upstream
    release header those copies carry, which is the same UNVERIFIABLE-not-clean
    state as a plain ``lib/`` directory. (#3852)
    """
    deps: list[VendoredDep] = []
    for root in _dependency_roots(repo):
        deps += _vendored_deps_under(repo, root, degraded=degraded)
    deps += _source_vendored_deps(repo, degraded=degraded)
    return deps


def _vendored_deps_under(
    repo: Path, root: Path, *, degraded: list[str] | None = None,
) -> list[VendoredDep]:
    """:func:`check_vendored_deps` for one build root. (#3742)"""
    deps: list[VendoredDep] = []
    lib_dir = root / "lib"
    if not lib_dir.is_dir():
        return deps
    prefix = _root_rel(repo, root)

    for child in sorted(lib_dir.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
        label = _repo_rel_path(prefix, f"lib/{child.name}")
        # A vendored dep under lib/ is usually a git submodule (its own work
        # tree). Running `git diff` from the parent on a gitlink only surfaces
        # the pinned-commit pointer, not edits to files *inside* the submodule —
        # exactly the "modified vendored dep" case this check exists to catch.
        # When the child is its own work tree, inspect it from within so tracked
        # edits and untracked additions are both detected. (#896)
        if (child / ".git").exists():
            result = _run(
                ["git", "status", "--porcelain"],
                cwd=child,
                timeout=15,
            )
            # A `.git` that is a dangling `gitdir:` pointer — what a workspace
            # staged out of a parent repo leaves behind — makes this exit 128.
            # The tree looks like a submodule and has no readable pin, so it is
            # the same UNVERIFIABLE state as a plain directory, not clean. (#3742)
            unverifiable = result.returncode != 0
        else:
            # A plain vendored directory has no in-repo reference to diff
            # against: an audit target is a fresh clone, so working tree ==
            # index and the old `git diff --stat` was empty *by construction* —
            # recording a positive "clean" for the very case this check exists
            # to catch. `git status` still proves modification when it reports
            # something, but an empty result here is UNVERIFIABLE, not clean, so
            # it degrades instead of asserting a clean dep. (#3016)
            result = _run(
                ["git", "status", "--porcelain", "--", child.name],
                cwd=lib_dir,
                timeout=15,
            )
            unverifiable = result.returncode == 0 and not (result.stdout or "").strip()
        if result.returncode != 0 and degraded is not None:
            degraded.append(
                f"`git` exited {result.returncode} for {label}: "
                "local-modification check could not complete",
            )
        modified = bool(result.stdout and result.stdout.strip())
        diff_summary = result.stdout.strip() if modified else None
        if unverifiable:
            # The failed-git case already appended its own (accurate) note
            # above; adding "is not a git work tree" on top of it would be both
            # duplicated and wrong about why.
            if degraded is not None and result.returncode == 0:
                degraded.append(
                    f"{label} is not a git work tree: local "
                    "modifications relative to the upstream release could not "
                    "be established",
                )
            diff_summary = (
                "no usable upstream reference to diff against (not a git work "
                "tree, or its gitdir does not resolve). Local modification is "
                "UNVERIFIABLE, not clean"
            )
        deps.append(VendoredDep(
            path=label,
            locallyModified=modified,
            diffSummary=diff_summary,
        ))
    return deps


#: A source file copied out of a released package carries a header comment
#: naming that package, the release it came from, and the file's path *inside*
#: the package — ``// OpenZeppelin Contracts (last updated v4.9.0)
#: (access/AccessControl.sol)``, and the older ``// OpenZeppelin Contracts
#: v4.4.1 (token/ERC20/ERC20.sol)``. The shape, not a list of package names, is
#: what is matched: a comment stating BOTH a version and an upstream path is a
#: file declaring itself a copy of someone else's release. First-party code
#: does not describe itself that way. (#3852)
_UPSTREAM_HEADER_RE = re.compile(
    r"^\s*//+\s*(?P<pkg>[A-Za-z][\w.\- ]{1,39}?)"
    r"\s+(?:\(last updated\s+v(?P<uver>\d[\w.\-]*)\)|v(?P<ver>\d[\w.\-]*))"
    r"\s+\((?P<path>[\w./\-]+\.sol)\)\s*$",
    re.MULTILINE,
)

#: Directories the source-vendoring sweep never descends. ``lib`` is excluded
#: because :func:`_vendored_deps_under` already reports it and a second entry
#: for the same tree would double-count; the rest are package-manager and build
#: output, which are not vendored *source*.
_SOURCE_VENDOR_SKIP_DIRS = frozenset({
    ".git", "node_modules", "lib", "out", "artifacts", "cache", "coverage",
    "build", "typechain", "typechain-types", ".venv", "venv",
})

#: Bytes of each ``.sol`` file read looking for the header. The header is the
#: first or second line by convention; a whole-file read across a large repo
#: would be the expensive way to learn the same thing.
_HEADER_PROBE_BYTES = 2048


def _source_vendored_deps(
    repo: Path, *, degraded: list[str] | None = None,
) -> list[VendoredDep]:
    """Dependencies vendored by copying source files into the tree. (#3852)

    One entry per directory holding such copies, mirroring the one-entry-per-
    dependency-tree shape ``lib/`` produces. ``locallyModified`` is **never**
    guessed: the copies are tracked in the target's own history, so a fresh
    clone is clean by construction and there is no upstream release on disk to
    diff against. That is UNVERIFIABLE — the same answer the plain-directory
    case reaches (#3016) — so each entry also degrades the check rather than
    letting ``locallyModified=False`` read as "compared, unmodified".
    """
    by_dir: dict[str, dict[str, set[str]]] = {}
    counts: dict[str, int] = {}
    unreadable = 0
    for path in sorted(repo.rglob("*.sol")):
        try:
            rel = path.relative_to(repo)
        except ValueError:  # pragma: no cover - rglob yields children only
            continue
        if any(part in _SOURCE_VENDOR_SKIP_DIRS for part in rel.parts[:-1]):
            continue
        try:
            with path.open("r", errors="replace") as fh:
                head = fh.read(_HEADER_PROBE_BYTES)
        except OSError:
            unreadable += 1
            continue
        match = _UPSTREAM_HEADER_RE.search(head)
        if match is None:
            continue
        parent = rel.parent.as_posix()
        parent = "" if parent == "." else parent
        pkg = " ".join(match.group("pkg").split())
        version = match.group("uver") or match.group("ver") or ""
        by_dir.setdefault(parent, {}).setdefault(pkg, set()).add(version)
        counts[parent] = counts.get(parent, 0) + 1

    deps: list[VendoredDep] = []
    for parent, packages in sorted(by_dir.items()):
        label = parent or "."
        described = "; ".join(
            f"{pkg} {', '.join(sorted(v for v in versions if v))}".strip()
            for pkg, versions in sorted(packages.items())
        )
        count = counts.get(parent, 0)
        deps.append(VendoredDep(
            path=label,
            locallyModified=False,
            diffSummary=(
                f"{count} source file(s) here declare an upstream release "
                f"header ({described}): the dependency is vendored by copy, "
                "not by lib/ or a package manager. No upstream release is "
                "available locally to diff against, so local modification is "
                "UNVERIFIABLE, not clean"
            ),
        ))
        if degraded is not None:
            degraded.append(
                f"{label} holds {count} file(s) copied from {described} with no "
                f"upstream release to diff against: whether those vendored "
                f"sources were modified is UNVERIFIABLE, not clean",
            )
    if unreadable and degraded is not None:
        degraded.append(
            f"{unreadable} Solidity file(s) could not be read: whether they are "
            "vendored copies of an upstream release was not established",
        )
    return deps


# ── generated files detection ───────────────────────────────────────────────


def detect_generated_files(repo: Path) -> list[str]:
    """Detect generated files across the same source set Phase 0 audits."""
    generated: list[str] = []
    gen_markers = [
        re.compile(r"DO NOT EDIT", re.IGNORECASE),
        re.compile(r"AUTO.?GENERATED", re.IGNORECASE),
        re.compile(r"GENERATED BY", re.IGNORECASE),
    ]
    from audit_core.phases.p0_scoping.scope_recon import select_solidity_files

    # Reuse the scope enumerator rather than a second root-only src/contracts
    # walk.  That covers nested build roots and custom source directories while
    # still excluding vendored/build-output trees.
    for rel in select_solidity_files(repo)[0]:
        sol = repo / rel
        try:
            # Read only the first 5 lines — generated-file markers live in the
            # file header. ``islice`` stops the iterator early. (#1750)
            with sol.open("r", errors="replace") as fh:
                header = "".join(itertools.islice(fh, 5))
        except OSError:
            continue
        if any(marker.search(header) for marker in gen_markers):
            generated.append(rel)
    return generated


# ── build reproducibility ───────────────────────────────────────────────────


#: What an installed dependency tree looks like, per framework. Absent, a build
#: could not have succeeded whatever the source quality, so attempting one and
#: reporting "build failed to compile" states an integrity problem that is not
#: there. (#3553)
_DEPENDENCY_DIRS: dict[str, tuple[str, ...]] = {
    "hardhat": ("node_modules",),
    "truffle": ("node_modules",),
    "foundry": ("lib", "node_modules"),
}


def dependencies_installed(
    build_root: Path, framework: str, repo: Path | None = None,
) -> tuple[bool, str]:
    """Whether *build_root* has its dependencies on disk. Pure-ish. (#3553)

    Returns ``(installed, reason)``. ``installed`` is True when the framework
    declares no dependency directory we know how to check, so an unknown
    toolchain is never blocked from building — this gate only fires on positive
    evidence that the tree is missing.

    A Foundry project satisfies the check with either `lib/` or `node_modules/`,
    since both install paths are in use, and a project that declares no
    dependencies at all has nothing to be missing.
    """
    names = _DEPENDENCY_DIRS.get(framework, ())
    if not names:
        return True, ""
    if any((build_root / n).is_dir() for n in names):
        return True, ""
    # No manifest means no declared dependencies, so nothing is missing.
    manifests = ("package.json", "foundry.toml", ".gitmodules")
    if not any((build_root / m).is_file() for m in manifests):
        return True, ""
    where = build_root.name if repo is None or build_root != repo else "the repo root"
    return False, (
        f"dependencies are not installed (no {'/'.join(names)} under {where}), "
        f"so the build was NOT ATTEMPTED. This is UNKNOWN about whether the "
        f"pinned source compiles. It is not evidence that it does not. Install "
        f"the dependencies and run this phase again to get a verdict"
    )


def build_status(notes: str) -> str:
    """The four-state build verdict behind the boolean. Pure. (#3553)

    ``buildReproducible`` is False for four different reasons and #1670 fixed it
    so it can never be True on compile-success alone — which means the boolean
    carries no information at all about WHY. A reader, and the report, took
    `false` to mean the pinned source does not build. Derived from the note the
    outcome already produced, so the two can never disagree.
    """
    text = (notes or "").lower()
    if "failed to compile" in text:
        return "failed"
    if "not attempted" in text:
        return "not-attempted"
    if "compiles" in text:
        return "compiles"
    return "not-verified"


def _build_outcome(label: str, rc: int, timeout: int) -> tuple[bool, str]:
    """Map a build process exit code to ``(reproducible, notes)``.

    Only rc 0 says anything about whether the sources compile. rc 124 (the
    runner's timeout), 126 (output that could not be decoded) and 127 (the
    binary could not be executed) mean the build never produced a verdict — the
    old code mapped every non-zero code to "build failed to compile" and so told
    the client their source does not compile when nothing was learned. A cold
    `forge build` that must fetch solc and compile a full dependency tree
    routinely blows the 120s budget. (#2714)
    """
    if rc == 0:
        return False, "build compiles; reproducibility not verified"
    if rc == 124:
        return False, f"build not verified: `{label}` timed out after {timeout}s"
    if rc in (126, 127):
        return False, (
            f"build not verified: `{label}` could not be executed (exited {rc})"
        )
    return False, "build failed to compile"


def check_build_reproducible(
    repo: Path, framework: str, *, skip_tools: bool = False,
) -> tuple[bool, str]:
    """Attempt a clean build and report whether it *compiles*.

    Returns (reproducible, notes). A successful compile only proves the sources
    build — it does **not** prove byte-for-byte reproducibility, which requires
    a pinned toolchain and a reference artifact we do not have here. So
    ``reproducible`` is never reported True on compile-success alone; absent
    that evidence we degrade to False with an explanatory note, mirroring the
    framework's "never claim clean without evidence" pattern. (#1670)

    The exit code (not just "was it zero") decides the note, so a timeout or an
    unrunnable toolchain is reported as an unknown rather than as a compile
    failure. (#2714)
    """
    if skip_tools:
        return False, "build reproducibility check skipped (skip_tools)"

    # The build runs where the config is, which is not always the repo root: a
    # monorepo or contest snapshot puts it one level down, and `forge build` /
    # `npx hardhat compile` in the wrong directory fails on a repo that builds
    # fine. The Soroban branch below already resolved its workspace this way.
    # (#3406)
    from audit_core.phases.p0_scoping.scope_recon import find_project_root

    # `find_project_root` returns the root and the framework as a matched PAIR:
    # the second element is the framework detected AT the first. Taking `[0]`
    # and keeping the caller's `framework` mixed two answers from different
    # sources, and on a monorepo they disagree — the caller's string comes from
    # `scope.target.framework` (one subproject), the root from live detection
    # (whichever config the walk reached first). The observed case ran
    # `npx hardhat compile` at a root holding only `foundry.toml`, with every
    # `hardhat.config.ts` one level down; Hardhat exited HHE3 "No Hardhat config
    # file found" and rc!=0 was written down as `buildStatus: "failed"` — a
    # source-integrity claim about a target that builds fine. The command must
    # match the config in the directory it runs from, so the detected half wins
    # whenever detection found anything; `""` (no config anywhere) still falls
    # back to the caller, which is the only case that reached here before.
    # (#3707)
    build_root, detected = find_project_root(repo)
    if detected:
        framework = detected

    # Attribute the cause BEFORE attempting: a build that could not have
    # succeeded regardless of source quality must not be reported as a compile
    # failure. (#3553)
    installed, missing = dependencies_installed(build_root, framework, repo)
    if not installed:
        return False, f"build not verified: {missing}"

    if framework == "foundry" and which("forge"):
        _log("verifying build compiles with forge build")
        result = _run(["forge", "build"], cwd=build_root, timeout=120)
        return _build_outcome("forge build", result.returncode, 120)
    if framework == "hardhat" and which("npx"):
        _log("verifying build compiles with hardhat compile")
        result = _run(["npx", "hardhat", "compile"], cwd=build_root, timeout=120)
        return _build_outcome("hardhat compile", result.returncode, 120)
    if framework == "soroban":
        ws = _find_soroban_workspace(repo)
        if which("stellar"):
            _log("verifying build compiles with stellar contract build")
            result = _run(["stellar", "contract", "build"], cwd=ws, timeout=300)
            return _build_outcome("stellar contract build", result.returncode, 300)
        if which("cargo"):
            _log("verifying build compiles with cargo build --target wasm32-unknown-unknown")
            result = _run(
                ["cargo", "build", "--target", "wasm32-unknown-unknown", "--release"],
                cwd=ws, timeout=300,
            )
            return _build_outcome("cargo build", result.returncode, 300)
        return False, "build not verified: no soroban build toolchain found"
    return False, "build not verified: no supported build toolchain found"


def _find_soroban_workspace(repo: Path) -> Path:
    """Locate the Cargo workspace root containing soroban-sdk."""
    for cargo in repo.rglob("Cargo.toml"):
        rel = str(cargo.relative_to(repo))
        # Component match (not substring) so a legitimate member dir whose name
        # merely ends in one of these (e.g. ``build-target/``) isn't skipped and
        # the workspace root mis-resolved to ``repo``.
        parts = {p.lower() for p in Path(rel).parts}
        if parts & {"target", ".cargo", "node_modules"}:
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        if "soroban-sdk" in text or "[workspace]" in text:
            return cargo.parent
    return repo


# ── runtime-bytecode comparison (pure core) ─────────────────────────────────


@dataclass(frozen=True, slots=True)
class BytecodeComparison:
    """The outcome of one deployed-vs-compiled runtime comparison.

    A value object: built by :func:`compare_runtime_bytecode` and only read
    afterwards. ``matched`` is True **only** when two normalised runtime objects
    were actually compared and were equal; every other outcome — including every
    "we could not perform the comparison" case — is False with ``reason`` saying
    which. That asymmetry is the whole point (#1670): a silent false match is
    the one error this check must never make.
    """

    matched: bool = False
    reason: str = ""
    #: "byte-level" when a real diff ran, "" when none could be performed.
    method: str = ""
    #: Bytes compared after normalisation, so a reader can tell a real
    #: comparison from one that degenerated to two empty strings.
    comparedBytes: int = 0


def strip_0x(code: str) -> str:
    """Lower-cased hex body of *code*, without any ``0x`` prefix. Pure."""
    raw = (code or "").strip()
    if raw[:2].lower() == "0x":
        raw = raw[2:]
    return raw.lower()


def strip_metadata(runtime_hex: str) -> str:
    """Drop solc's trailing CBOR metadata blob from a runtime object. Pure.

    solc appends ``<cbor><2-byte big-endian length>`` to the runtime object. The
    blob holds the ipfs/bzzr hash of the *source metadata*, so it changes with a
    comment, a file path or a compiler patch release while the executable code
    is identical. Comparing it would report a mismatch for every target whose
    deployer compiled from a different directory, which is a false alarm loud
    enough to make the whole check ignorable.

    An implausible length is left alone rather than trusted: truncating on a
    bogus trailer would silently shorten *both* sides and could make two
    different contracts compare equal.
    """
    body = strip_0x(runtime_hex)
    if len(body) < 4:
        return body
    try:
        length = int(body[-4:], 16)
    except ValueError:
        return body
    total = (length + 2) * 2  # nibbles: blob + the 2-byte length suffix
    if length <= 0 or total >= len(body):
        return body
    return body[:-total]


def mask_immutables(runtime_hex: str, immutable_refs: object) -> str:
    """Blank out immutable value slots in a runtime object. Pure.

    ``immutableReferences`` is ``{astId: [{"start": byteOffset, "length": n}]}``
    in both the Foundry and Hardhat artefact shapes. An immutable is written
    into the runtime *at construction*, so the compiled artefact carries zeros
    where the deployed code carries the real value. Comparing those bytes makes
    every contract with an ``immutable`` field a false mismatch.

    Masking, not deleting, keeps every other byte at its original offset, so a
    genuine one-byte difference elsewhere still shows up.
    """
    body = strip_0x(runtime_hex)
    if not isinstance(immutable_refs, dict) or not body:
        return body
    chars = list(body)
    for spans in immutable_refs.values():
        if not isinstance(spans, list):
            continue
        for span in spans:
            if not isinstance(span, dict):
                continue
            try:
                start = int(span.get("start", -1))
                length = int(span.get("length", 0))
            except (TypeError, ValueError):
                continue
            if start < 0 or length <= 0:
                continue
            for i in range(start * 2, min((start + length) * 2, len(chars))):
                chars[i] = "-"
    return "".join(chars)


def normalise_runtime(runtime_hex: str, immutable_refs: object = None) -> str:
    """Runtime object reduced to the bytes that must match. Pure.

    Constructor arguments are deliberately not handled here: they are appended
    to the *creation* object, never to the runtime one, so comparing runtime
    code is what removes that problem rather than a rule that compensates for
    it. (#3395)
    """
    return mask_immutables(strip_metadata(runtime_hex), immutable_refs)


def _match_detail(fetched: str, compiled: str) -> str:
    """Why two objects that MATCH after normalisation were not byte-identical. Pure.

    A match is reported after the metadata trailer is stripped and immutables
    are masked, so "matched" can mean the raw objects were equal or that they
    differed in exactly the bytes normalisation removes. Those are different
    facts about the deployment and the reason string used to state neither.

    The distinction is the one a provenance reader needs: a metadata-only
    difference (the deployer used a different solc patch release, or compiled
    from a different source path) is expected and harmless, while a difference
    in the code section is the supply-chain finding this check exists for. The
    live case that prompted this: a contract deployed by solc 0.5.17 against a
    checked-in artefact recorded as 0.5.16 — identical code section, different
    trailer. Reporting that as a bare "matched" hides why, and reporting it as
    a mismatch would be a false alarm on exactly the check that exists to
    prevent false confidence. (#3743)
    """
    if fetched == compiled:
        return ""
    if strip_metadata(fetched) == strip_metadata(compiled):
        return (
            ". The two objects differ ONLY in solc's metadata trailer (a "
            "different compiler patch release, or a different source path); "
            "the code section is byte-identical, so this is a metadata-only "
            "difference and not a code change"
        )
    return (
        ". The two objects differ only in masked immutable slots, which are "
        "written at construction time and are zero in any compiled artifact"
    )


def compare_runtime_bytecode(
    on_chain: str, local: str, immutable_refs: object = None,
) -> BytecodeComparison:
    """Compare a fetched runtime object against a compiled one. Pure.

    Either side empty means there was nothing to compare, which is reported as
    a non-comparison and never as a mismatch: "we have no local artefact" and
    "the deployed code is not the audited code" are different findings, and
    conflating them would put a false supply-chain alarm in a client report.
    """
    fetched = strip_0x(on_chain)
    compiled = strip_0x(local)
    if not fetched:
        return BytecodeComparison(reason="no on-chain runtime bytecode to compare")
    if not compiled:
        return BytecodeComparison(
            reason="no locally compiled runtime artifact to compare against",
        )
    a = normalise_runtime(fetched, immutable_refs)
    b = normalise_runtime(compiled, immutable_refs)
    if not a or not b:
        return BytecodeComparison(
            reason=(
                "runtime object was empty after stripping the metadata trailer, "
                "so nothing could be compared"
            ),
        )
    if a == b:
        return BytecodeComparison(
            matched=True,
            reason=(
                "deployed runtime bytecode matches the locally compiled "
                "artifact (metadata trailer stripped, immutables masked)"
                + _match_detail(fetched, compiled)
            ),
            method="byte-level",
            comparedBytes=len(a) // 2,
        )
    return BytecodeComparison(
        reason=(
            "MISMATCH: deployed runtime bytecode differs from the locally "
            "compiled artifact IN THE CODE SECTION (compared after the "
            "metadata trailer was stripped and immutables masked, so this is "
            "not a metadata-only difference). The audited source is not what "
            "is deployed"
        ),
        method="byte-level",
        comparedBytes=max(len(a), len(b)) // 2,
    )


#: Markers a diffyscan run prints for each verdict. The parse is deliberately
#: total-or-nothing: anything that matches neither list is ``undetermined``, and
#: an undetermined diffyscan changes no conclusion. It is a second opinion
#: beside :func:`compare_runtime_bytecode`, never the thing that sets
#: ``matched`` — #3249 already established that diffyscan's free-text output
#: cannot soundly be turned into a claim, and a wrongly-parsed "matched" is the
#: exact failure #1670 protected against. (#3395)
_DIFFYSCAN_MATCH = ("fully matched", "bytecode matched", "sources are identical")
_DIFFYSCAN_MISMATCH = ("not matched", "mismatch", "bytecode differs", "differences found")


def parse_diffyscan(raw: str) -> tuple[str, str]:
    """``(verdict, evidence)`` from diffyscan output. Pure.

    ``verdict`` is ``"match"``, ``"mismatch"`` or ``"undetermined"``. A
    mismatch marker wins over a match marker: diffyscan reports per contract, so
    output containing both means at least one contract did not match, and the
    loud reading is the safe one.
    """
    text = (raw or "").lower()
    if not text.strip():
        return "undetermined", "diffyscan produced no output"
    for marker in _DIFFYSCAN_MISMATCH:
        if marker in text:
            return "mismatch", f"diffyscan output contains {marker!r}"
    for marker in _DIFFYSCAN_MATCH:
        if marker in text:
            return "match", f"diffyscan output contains {marker!r}"
    return "undetermined", (
        "diffyscan ran but its verdict could not be read from the output; see "
        "the saved raw output"
    )


#: diffyscan colours its log lines, so the reason lifted out of its output has
#: to have the SGR escapes removed before it goes into an artefact string an
#: auditor reads.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def diffyscan_failure_reason(raw: str, returncode: int) -> str:
    """One-line reason a diffyscan run produced no comparison. Pure. (#3697)

    Lives here beside :data:`_DIFFYSCAN_MATCH` so both phases that drive the
    binary read its output through one vocabulary. The last ``error``/``usage``
    line is preferred over the last line outright: diffyscan fails through a
    Python traceback, whose final line is sometimes a bare source frame rather
    than the sentence naming what was missing.
    """
    text = _ANSI_RE.sub("", raw or "")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return f"exited {returncode} with no output"
    for line in reversed(lines):
        low = line.lower()
        if "error" in low or low.startswith("usage:"):
            return f"exited {returncode}: {line[:200]}"
    return f"exited {returncode}: {lines[-1][:200]}"


# ── local build-artefact lookup (I/O) ───────────────────────────────────────


#: Where a compiled runtime object lives in each artefact shape. Foundry nests
#: it under ``deployedBytecode.object``; Hardhat writes a bare hex string at
#: ``deployedBytecode``.
def _artifact_runtime(data: dict) -> tuple[str, object]:
    """``(runtime hex, immutableReferences)`` from one build artefact. Pure."""
    deployed = data.get("deployedBytecode")
    if isinstance(deployed, dict):
        obj = deployed.get("object")
        return (obj if isinstance(obj, str) else ""), deployed.get(
            "immutableReferences",
        )
    if isinstance(deployed, str):
        return deployed, data.get("immutableReferences")
    return "", None


@dataclass(frozen=True, slots=True)
class LocalArtifact:
    """Every compiled runtime object in the workspace that carries *contract*'s name.

    ``candidates`` is a list rather than one artefact because a workspace
    resolves one contract name in several places — ``ProxyAdmin.json`` exists in
    each root's OpenZeppelin tree — and picking the first would report a
    MISMATCH against a same-named contract that was never deployed. That is the
    loudest false positive this check can emit, so the deployed object is
    compared against each candidate and a match by any of them is a match.
    """

    #: The first candidate, kept so a caller that wants one artefact has one.
    runtime: str = ""
    immutableRefs: object = None
    path: str = ""
    #: ``(runtime, immutableReferences, repo-relative path)``, search order.
    candidates: tuple[tuple[str, object, str], ...] = ()
    #: Why nothing was found, accurate to which of the three causes it was.
    #: Empty when a candidate WAS found.
    reason: str = ""


#: Enough candidates to cover a name duplicated across a workspace's roots and
#: their dependency trees, bounded so a pathological tree cannot turn one label
#: into thousands of comparisons.
_MAX_ARTIFACT_CANDIDATES = 24


def find_local_runtime(repo: Path, contract: str) -> LocalArtifact:
    """Locate the compiled runtime objects for *contract*. The I/O shell.

    Searches ``out/`` and ``artifacts/`` under **every** build root, not just
    the repo root. A workspace of sibling Foundry projects keeps no Solidity
    project at the root, so the old ``repo/out`` + ``repo/artifacts`` probe
    opened two directories that do not exist and reported "no locally compiled
    runtime artifact" for four contracts whose artefacts were checked in one
    level down. It then advised running the build — blaming the user's input
    for a directory the code never looked in. (#3743, the bytecode half of
    #3549/#3741/#3742)

    ``contract`` is the ``scope.chains[].addresses`` label, which is
    conventionally the contract name; a label that names no artefact finds
    nothing rather than matching some other contract by accident.

    ``reason`` separates the three ways this returns nothing, which the caller
    used to collapse into one unconditional "run the build first": no build
    output anywhere, a build whose output holds no artefact of that name, and
    an artefact of that name that carries no runtime object.
    """
    name = str(contract or "").strip()
    if not name or not repo.is_dir():
        return LocalArtifact(reason="no contract label to look up")
    # Accept a fully-qualified forge name ("src/Vault.sol:Vault") and a bare
    # one; the artefact file is "<Contract>.json", or "<Contract>.<profile>.json"
    # under a multi-compiler build.
    if ":" in name:
        name = name.rsplit(":", 1)[-1]
    name = name.rsplit("/", 1)[-1].removesuffix(".sol")

    roots = _dependency_roots(repo)
    build_dirs = [
        d for root in roots for d in (root / "out", root / "artifacts") if d.is_dir()
    ]
    found: list[tuple[str, object, str]] = []
    name_hits = 0
    for build_dir in build_dirs:
        # "<Contract>.json" is the common case, and "<Contract>.<solc>.json" /
        # "<Contract>.<solc>.via-ir.json" is what forge writes when a project
        # builds the same contract under more than one compiler profile. Only
        # the bare name was globbed, so a target whose foundry.toml declares two
        # solc versions had EVERY artefact under a suffixed name and none under
        # the plain one — "no artifact named 'BitcoinLightClient.json'" beside a
        # directory holding three of them. Every profile becomes a candidate;
        # the deployed object decides which profile was the deployed one.
        # (#3743)
        paths = sorted(
            {*build_dir.rglob(f"{name}.json"), *build_dir.rglob(f"{name}.*.json")},
        )
        for path in paths:
            if ".dbg." in path.name:
                continue
            name_hits += 1
            try:
                data = json.loads(path.read_text(errors="replace"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            runtime, refs = _artifact_runtime(data)
            if strip_0x(runtime):
                try:
                    rel = str(path.relative_to(repo))
                except ValueError:
                    rel = path.name
                found.append((runtime, refs, rel))
                if len(found) >= _MAX_ARTIFACT_CANDIDATES:
                    break
        if len(found) >= _MAX_ARTIFACT_CANDIDATES:
            break

    if found:
        first = found[0]
        return LocalArtifact(
            runtime=first[0],
            immutableRefs=first[1],
            path=first[2],
            candidates=tuple(found),
        )
    return LocalArtifact(
        reason=_missing_artifact_reason(name, len(roots), len(build_dirs), name_hits),
    )


def _missing_artifact_reason(
    name: str, roots: int, build_dirs: int, name_hits: int,
) -> str:
    """Which of the three causes left *name* without a runtime object. Pure.

    The old message asserted the third one unconditionally ("Run the build
    first"), which is the wrong advice — and reads as the user's fault — in the
    two cases where the build HAS run. (#3743)
    """
    where = f"{build_dirs} build-output director{'y' if build_dirs == 1 else 'ies'}"
    roots_txt = f"{roots} build root{'' if roots == 1 else 's'}"
    if not build_dirs:
        return (
            f"no build output (out/ or artifacts/) under any of the {roots_txt}, "
            f"so no build has been run yet: run the build first "
            f"(forge build / hardhat compile)"
        )
    if not name_hits:
        return (
            f"the build has run ({where} searched across {roots_txt}) but holds "
            f"no artifact named '{name}.json' (nor '{name}.<profile>.json'). "
            f"scope.chains[].addresses must key each address by its CONTRACT "
            f"name, so check the label rather than the build"
        )
    return (
        f"an artifact named '{name}.json' exists ({name_hits} found in {where}) "
        f"but none carries a deployedBytecode object, which is what an "
        f"interface, an abstract contract or a build without bytecode output "
        f"produces"
    )


def compare_against_candidates(
    on_chain: str, found: LocalArtifact,
) -> tuple[BytecodeComparison, str]:
    """Best comparison of *on_chain* against every candidate. ``(outcome, path)``.

    A match by ANY same-named artefact is a match: several roots of a workspace
    each compile their own ``ProxyAdmin``, and only one of them is the deployed
    one. A MISMATCH therefore stands only when every candidate was compared and
    every one differed, which keeps the loud verdict loud and stops it firing at
    a namesake. (#3743)
    """
    if not found.candidates:
        return compare_runtime_bytecode(on_chain, "", None), ""
    first: tuple[BytecodeComparison, str] | None = None
    for runtime, refs, path in found.candidates:
        outcome = compare_runtime_bytecode(on_chain, runtime, refs)
        if outcome.matched:
            return outcome, path
        if first is None:
            first = (outcome, path)
    assert first is not None
    outcome, path = first
    if outcome.method == "byte-level" and len(found.candidates) > 1:
        outcome = BytecodeComparison(
            matched=False,
            reason=(
                f"{outcome.reason} (all {len(found.candidates)} artifacts named "
                f"after this label were compared; none matched)"
            ),
            method=outcome.method,
            comparedBytes=outcome.comparedBytes,
        )
    return outcome, path


def _run_diffyscan_p0(
    repo: Path, address: str, rpc_url: str, output_dir: Path | None,
) -> tuple[str, str]:
    """Run diffyscan for the p0 provenance question. ``(verdict, evidence)``.

    A thin p0-side driver rather than a reuse of p1's ``_run_diffyscan``: that
    one returns raw text for a *similarity* note and p0 needs a verdict. The
    binary is the same and it is now registered for both phases, so the
    pre-flight installs it for the phase whose question it answers. (#3395)
    """
    if not which("diffyscan"):
        return "undetermined", "diffyscan not installed"
    import tempfile

    # System temp, never the audited repo: a read-only checkout raises, and a
    # writable one is left with a stray config visible to every detector
    # walking the tree. Same reasoning as p1's copy. (#3139)
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False,
        ) as fh:
            json.dump({"contracts": {address: ""}, "rpc_url": rpc_url}, fh)
            config_path = fh.name
    except OSError as exc:
        return "undetermined", f"diffyscan config could not be written ({exc})"
    try:
        # The config is a POSITIONAL path ("Path to config or directory with
        # configs"), never a ``--config`` flag: no released diffyscan has that
        # option, so every invocation exited on ``unrecognized arguments:
        # --config`` and answered p0's ground-truth question with nothing.
        # ``--yes`` keeps it from blocking on "Press Enter to proceed" when the
        # phase is driven from a terminal, where stdin IS interactive. (#3697)
        result = _run(
            ["diffyscan", "--yes", config_path], cwd=repo, timeout=120,
        )
        raw = (result.stdout or "") + (result.stderr or "")
        save_raw(output_dir, f"diffyscan-p0-{_slug_addr(address)}", raw)
        verdict, evidence = parse_diffyscan(raw)
        # A non-zero exit is NOT read as "did not run": diffyscan exits non-zero
        # on a real mismatch too (``fail_on_bytecode_comparison_error``), and
        # suppressing that would drop the loud verdict this phase exists for.
        # Only an undetermined parse is re-explained, and then the exit status
        # is what tells "no verdict in the output" from "never got that far".
        if verdict == "undetermined" and result.returncode != 0:
            evidence = (
                "diffyscan did not run to completion, so it compared nothing: "
                + diffyscan_failure_reason(raw, result.returncode)
            )
        return verdict, evidence
    finally:
        Path(config_path).unlink(missing_ok=True)


def _slug_addr(address: str) -> str:
    """Filename-safe stem for an address out of the untrusted scope.json."""
    return re.sub(r"[^0-9a-zA-Z]+", "-", str(address or ""))[:24].strip("-") or "unnamed"


# ── deployed bytecode verification ──────────────────────────────────────────


def _has_deployment_addresses(scope: dict) -> bool:
    """Return True if scope.json contains at least one on-chain address."""
    for chain in _as_list(_as_dict(scope).get("chains")):
        addrs = _as_dict(chain).get("addresses")
        if isinstance(addrs, dict) and addrs:
            return True
    return False


def verify_deployed_bytecode(
    repo: Path,
    scope: dict,
    framework: str,
    *,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> tuple[bool, str]:
    """Fetch on-chain bytecode and report whether it matches build artifacts.

    Returns ``(matched, notes)``. ``matched`` is True only when a real
    byte-level comparison ran and every compared address agreed: the fetched
    runtime object is diffed against the runtime object the phase's own build
    step compiled, after stripping solc's metadata trailer and masking
    immutables (see :func:`compare_runtime_bytecode`).

    Every non-comparable case still returns ``(False, reason)`` — no addresses,
    no RPC, no ``cast``, no build artefact for that label, an address with no
    code. "Retrieved" must never read as "matched", which is the #1670 contract
    this extends rather than replaces. A source-only audit keeps its explicit
    "deferred to post-deployment" note. (#1670, #3395)

    Diffyscan runs beside the local diff where installed and is reported as a
    second opinion. It can contradict a local match — a contradiction is worth
    reading and costs only an unconfirmed verdict — but it can never *produce*
    one: its output is free text, and a wrongly-parsed "matched" is exactly the
    silent failure this check exists to prevent.

    Every chain with addresses is processed (not just the first), and the
    per-chain notes are aggregated into the returned string. (#1750)
    """
    if skip_tools:
        return False, "bytecode verification skipped (skip_tools)"

    if not _has_deployment_addresses(scope):
        return False, (
            "Source-only audit: no on-chain addresses in scope.json. "
            "Bytecode verification will be deferred to post-deployment."
        )

    notes: list[str] = []
    # A run-wide tally, because "matched" is a claim about the whole target: one
    # address that could not be compared makes the target's answer unconfirmed,
    # and one that mismatched makes it a finding. Only "at least one real
    # comparison ran AND none failed to be comparable AND none mismatched"
    # earns True.
    compared = 0
    failures = 0
    for raw_chain in _as_list(_as_dict(scope).get("chains")):
        chain = _as_dict(raw_chain)
        addrs = _as_dict(chain.get("addresses"))
        rpc = chain.get("rpcUrl", "")
        if not isinstance(rpc, str):
            rpc = ""
        name = chain.get("name", "")
        if not addrs:
            continue

        if framework == "soroban":
            # Stellar: use `stellar contract info` if available. The Soroban
            # side stays retrieval-only — `stellar contract info` prints an
            # interface summary, not the deployed WASM, so there is no object to
            # diff. Saying so is the honest answer; inventing one is not.
            if not which("stellar"):
                return False, "stellar-cli not found: cannot verify on-chain WASM"
            fetched = True
            for label, addr in addrs.items():
                # The address comes from untrusted scope.json; pass it as an
                # attached ``--id=<value>`` so a token like ``--help`` can't be
                # parsed as a separate flag — mirrors the EVM ``cast code`` path.
                result = _run(
                    ["stellar", "contract", "info", f"--id={addr}"],
                    cwd=repo, timeout=30,
                )
                if result.returncode != 0 or not result.stdout.strip():
                    notes.append(f"Could not fetch contract info for {label} ({addr})")
                    fetched = False
            failures += 1  # no WASM diff is available on this path
            if fetched:
                notes.append(
                    "on-chain contract info retrieved for "
                    f"'{name}'; no deployed WASM object to diff (match not verified)",
                )
            continue

        # EVM: use `cast code` if available
        if not which("cast"):
            return False, "cast not found: cannot fetch on-chain bytecode"
        if not rpc:
            notes.append(
                f"No rpcUrl for chain '{name}'. "
                "Add rpcUrl to scope.json chains[] for bytecode verification",
            )
            failures += 1
            continue
        for label, addr in addrs.items():
            # The address comes from the (untrusted) scope.json; pass it after a
            # `--` separator so an address like ``--rpc-url``/``-h`` is treated as
            # the positional WHO, never parsed as an option. (#1750)
            result = _run(
                ["cast", "code", "--rpc-url", rpc, "--", str(addr)],
                cwd=repo, timeout=30,
            )
            # Split "could not ask the chain" from "the chain says nothing is
            # there", as the soroban branch above does: an unreachable RPC, a
            # timeout (rc 124) or a vanished binary (rc 127) also produces empty
            # stdout, and the old code reported all of them as the factual claim
            # "No deployed bytecode at <addr>". That is an unknown, not a
            # negative. (#2574)
            if result.returncode != 0:
                notes.append(
                    f"Could not fetch bytecode for {label} ({addr}) on '{name}': "
                    f"cast exited {result.returncode}",
                )
                failures += 1
                continue
            on_chain = (result.stdout or "").strip()
            if not on_chain or on_chain == "0x":
                notes.append(f"No deployed bytecode at {addr} on {name}")
                failures += 1
                continue

            # The local reference the #1670 docstring said did not exist: the
            # phase's own `check_build_reproducible` compiled it moments ago.
            found = find_local_runtime(repo, label)
            outcome, artifact = compare_against_candidates(on_chain, found)
            if outcome.method != "byte-level":
                # The reason names WHICH of the non-comparable cases this was.
                # It used to end in "Run the build first ... and make sure
                # scope.chains[].addresses names the contract" unconditionally,
                # which is advice about the user's input for what was usually a
                # directory the lookup never opened. (#3743)
                notes.append(
                    f"{label} ({addr}) on '{name}': bytecode retrieved but NOT "
                    f"compared. {found.reason or outcome.reason}",
                )
                failures += 1
                continue
            compared += 1
            if not outcome.matched:
                failures += 1
            notes.append(
                f"{label} ({addr}) on '{name}' vs {artifact}: {outcome.reason} "
                f"({outcome.comparedBytes} bytes compared)",
            )

            # Second opinion. It cannot make a match, only unmake one.
            verdict, evidence = _run_diffyscan_p0(repo, str(addr), rpc, output_dir)
            if verdict == "mismatch" and outcome.matched:
                failures += 1
                notes.append(
                    f"diffyscan DISAGREES for {label}: {evidence}. The local "
                    f"diff matched, so the match is reported as unconfirmed "
                    f"until the disagreement is resolved",
                )
            elif verdict != "undetermined":
                notes.append(f"diffyscan {verdict} for {label}: {evidence}")

    if not notes:
        return False, "No chains with addresses found"
    matched = compared > 0 and failures == 0
    if not matched and compared:
        notes.append(
            "overall: NOT confirmed. At least one address was not compared or "
            "did not match, so the target's deployed code is not established "
            "as the audited source",
        )
    return matched, " | ".join(notes)


def _bytecode_status(scope: dict, matched: bool, notes: str) -> str:
    """Four-state provenance of the bytecode check. Pure.

    The boolean alone made three different situations look identical in the
    rendered report: a real mismatch (the finding this check exists to catch), a
    comparison that could not be performed, and a source-only audit where there
    is nothing to compare yet. ``deployedBytecodeMatch: false`` was the answer
    to all three. Mirrors ``commitVerificationStatus``. (#1670, #3395)

    * ``matched``      — a byte-level diff ran and agreed.
    * ``mismatch``     — a byte-level diff ran and disagreed.
    * ``not-compared`` — addresses exist but no comparison could be performed.
    * ``not-deployed`` — no on-chain address, so the question is not yet live.
    """
    if matched:
        return "matched"
    if not _has_deployment_addresses(scope):
        return "not-deployed"
    return "mismatch" if "MISMATCH:" in (notes or "") else "not-compared"


# ── orchestrator ────────────────────────────────────────────────────────────


def run_provenance_check(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Provenance:
    """Phase 0.2 — Code Provenance Check → Provenance.

    Verifies commit, submodules, vendored deps, generated files,
    and build reproducibility.
    """
    _log("starting code provenance check")

    prov = Provenance()
    scope = _as_dict(scope)  # tolerate a non-dict top-level from untrusted scope.json
    has_git = _is_git_worktree(repo)
    git_binary = which("git")

    # Degradation accounting for the git-based provenance triad (commit /
    # submodules / vendored deps): "empty ≠ clean". Without a git worktree *and*
    # the git binary, or when a git command cannot complete, those results are
    # UNKNOWN rather than verified-clean — record that so an empty artefact is
    # never read as "checked, nothing wrong". Mirrors the sibling RunProvenance
    # degraded/completeness idiom. (#1750)
    degrade_notes: list[str] = []
    git_checks_ok = 0
    git_checks_total = 3  # commit, submodules, vendored deps
    if not has_git:
        degrade_notes.append("not a git worktree (.git absent)")
    elif not git_binary:
        degrade_notes.append("git binary not found on PATH")

    # ── commit verification ─────────────────────────────────────────────
    target = _as_dict(scope.get("target"))
    expected_commit = target.get("commit", "")
    if not isinstance(expected_commit, str):
        expected_commit = ""
    if has_git:
        dirty_paths: list[str] = []
        commit_failed: list[str] = []
        audited_paths = [
            p for p in _as_list(scope.get("inScope")) if isinstance(p, str)
        ]
        verified, actual = verify_commit(
            repo, expected_commit, dirty=dirty_paths, degraded=commit_failed,
            audited_paths=audited_paths,
        )
        prov.commit = actual
        prov.commitVerified = verified
        prov.commitVerificationStatus = _commit_status(expected_commit, actual, verified)
        _log(f"commit: {actual[:8]}... status={prov.commitVerificationStatus}")
        save_raw(output_dir, "commit-verify", (
            f"expected: {expected_commit}\nactual: {actual}\n"
            f"verified: {verified}\nstatus: {prov.commitVerificationStatus}\n"
            f"dirtyPaths: {len(dirty_paths)}\n"
        ))
        # A dirty work tree and a pin mismatch are *findings*, not degradations,
        # and both used to live only in the log and the boolean: the renderer
        # collapses commitVerificationStatus to "Verified: Yes/No", so a report
        # on a tree that is not the client's pinned commit came out
        # byte-identical to one where nothing was pinned. Write both into notes
        # so the distinction survives into the report. (#2573, #2719)
        if dirty_paths:
            shown = ", ".join(dirty_paths[:5])
            more = f" (+{len(dirty_paths) - 5} more)" if len(dirty_paths) > 5 else ""
            prov.notes = (prov.notes + "\n" + (
                f"WORKING TREE DIRTY. {len(dirty_paths)} tracked file(s) modified "
                f"since HEAD: {shown}{more}. The reviewed bytes are not commit "
                f"{actual or 'HEAD'}."
            )).strip()
        if expected_commit.strip() and actual and not _head_matches(
            expected_commit, actual,
        ):
            prov.notes = (prov.notes + "\n" + (
                f"COMMIT MISMATCH: scope.json pins {expected_commit.strip()} but "
                f"HEAD is {actual}; the reviewed tree is not the pinned commit."
            )).strip()
        if git_binary:
            if not actual:
                degrade_notes.append("git could not resolve HEAD (rev-parse failed)")
            elif commit_failed:
                degrade_notes.extend(commit_failed)
            else:
                git_checks_ok += 1
    else:
        _log("no git worktree, skipping commit verification")

    # ── submodules ──────────────────────────────────────────────────────
    if has_git:
        submodule_failed: list[str] = []
        prov.submodules = verify_submodules(repo, degraded=submodule_failed)
        _log(f"submodules: {len(prov.submodules)} found")
        if prov.submodules:
            unverified = [s for s in prov.submodules if not s.verified]
            if unverified:
                _log(
                    f"WARNING: {len(unverified)} submodule(s) with local changes"
                )
        if git_binary:
            if submodule_failed:
                degrade_notes.extend(submodule_failed)
            else:
                git_checks_ok += 1

    # ── vendored deps ───────────────────────────────────────────────────
    if has_git:
        vendored_failed: list[str] = []
        prov.vendoredDeps = check_vendored_deps(repo, degraded=vendored_failed)
        modified = [v for v in prov.vendoredDeps if v.locallyModified]
        if modified:
            _log(f"WARNING: {len(modified)} vendored dep(s) locally modified")
        elif vendored_failed:
            # "none modified" would over-claim when a dep could not be checked
            # against any reference at all (plain dir / failed git run). (#3016)
            _log(f"vendored deps: {len(prov.vendoredDeps)} (integrity unverified)")
        else:
            _log(f"vendored deps: {len(prov.vendoredDeps)} (none modified)")
        if git_binary:
            if vendored_failed:
                degrade_notes.extend(vendored_failed)
            else:
                git_checks_ok += 1

    # ── degradation signal (git provenance triad) ───────────────────────
    prov.completeness = round(git_checks_ok / git_checks_total, 4)
    prov.degraded = bool(degrade_notes)
    if degrade_notes:
        seen: list[str] = []
        for reason in degrade_notes:
            if reason not in seen:
                seen.append(reason)
        prov.notes = (prov.notes + "\n" + (
            "provenance degraded: " + "; ".join(seen) + ". "
            "Absence of commit/submodule/vendored-dep issues here is UNKNOWN "
            "(unverified), not a clean result."
        )).strip()
        _log(f"degraded: {'; '.join(seen)}")

    # ── generated files ─────────────────────────────────────────────────
    prov.generatedFiles = detect_generated_files(repo)
    if prov.generatedFiles:
        _log(f"generated files: {len(prov.generatedFiles)}")

    # ── build reproducibility ───────────────────────────────────────────
    framework = target.get("framework", "")
    if not isinstance(framework, str):
        framework = ""
    if not framework:
        # Try to detect
        from audit_core.phases.p0_scoping.scope_recon import detect_framework
        framework = detect_framework(repo)

    reproducible, build_notes = check_build_reproducible(
        repo, framework, skip_tools=skip_tools,
    )
    prov.buildReproducible = reproducible
    prov.buildStatus = build_status(build_notes)
    if build_notes:
        prov.notes = (prov.notes + "\n" + build_notes).strip()
    _log(f"build reproducible: {reproducible} / {prov.buildStatus} "
         f"({build_notes})")

    # ── deployed bytecode verification ──────────────────────────────────
    #
    # Runs after the build on purpose: `check_build_reproducible` above is what
    # writes the local runtime artefact this diffs against, so ordering is the
    # difference between a real comparison and "no local artifact". (#3395)
    matched, bytecode_notes = verify_deployed_bytecode(
        repo, scope, framework, skip_tools=skip_tools, output_dir=output_dir,
    )
    prov.deployedBytecodeMatch = matched
    prov.deployedBytecodeStatus = _bytecode_status(
        scope, matched, bytecode_notes,
    )
    if bytecode_notes:
        prov.notes = (prov.notes + "\n" + bytecode_notes).strip()
    _log(
        f"deployed bytecode match: {matched} "
        f"(status={prov.deployedBytecodeStatus})"
    )

    _log("done")
    return prov
