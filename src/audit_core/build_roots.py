"""Where a target's compiled artefacts live — asked once, for every reader.

Every producer that reads a build output used to spell the question itself, as
``repo / "out"`` and ``repo / "artifacts"``. That is right for exactly one
layout: the Solidity project sitting AT the repo root. A workspace of sibling
Foundry projects — three roots, no project at the top — answers that probe with
two directories that do not exist, and the producer returns an empty list.

Empty is the failure mode that matters, because none of these producers treat
it as an error. A Phase-1 fingerprint over a target with 40 in-scope contracts
reported zero selectors, zero ABI entries, zero structural facts and zero
metadata, and every downstream phase read that as "small, simple target"
instead of "nothing was opened". (#3744, the fingerprint half of
#3549/#3741/#3742/#3743)

This module is where that question is answered now. It exists because the
answer had already been derived three times independently —
:func:`scope_recon.project_roots`, ``provenance_check._dependency_roots``,
``environment_setup._build_roots`` — and eight more private copies would have
been worse than the bug they fixed: a root-discovery rule that improves in one
file and not the other seven is a defect that reappears one producer at a time.

The discovery itself still belongs to :func:`scope_recon.project_roots`, which
predates all of this and knows every framework's config marker. Nothing here
re-derives it; this module only turns that list of roots into the directories a
given consumer wants.
"""

from __future__ import annotations

import re
from pathlib import Path

__all__ = [
    "ARTIFACT_DIR_NAMES",
    "FIRST_PARTY_SOURCE_DIRS",
    "anchor_source_path",
    "artifact_contract_name",
    "artifact_name_globs",
    "build_output_dirs",
    "build_roots",
    "foundry_out_dirs",
    "hardhat_artifact_dirs",
    "hardhat_build_info_dirs",
    "roots_searched_note",
    "source_dirs",
]

#: The two build-output directory names an EVM target can carry: Foundry's
#: ``out/`` and Hardhat's ``artifacts/``.
ARTIFACT_DIR_NAMES = ("out", "artifacts")

#: Directory names that hold a project's OWN Solidity, as opposed to ``lib/``
#: and ``node_modules/``. Deliberately not a walk of the whole root.
FIRST_PARTY_SOURCE_DIRS = ("src", "contracts")


def build_roots(repo: Path) -> list[Path]:
    """*repo* plus every build root below it, shallowest first, deduped.

    The repo root is included even when it carries no build config of its own,
    so a single-project layout returns ``[repo]`` and every caller that worked
    before keeps working unchanged. A root that IS a project appears once.

    An unreadable tree degrades to ``[repo]`` rather than raising: a discovery
    helper that throws would take down a producer that would otherwise have
    found nothing anyway, and lose the reason with it.
    """
    from audit_core.phases.p0_scoping.scope_recon import project_roots

    repo = Path(repo)
    try:
        found = project_roots(repo)
    except OSError:
        return [repo]
    return [repo] + [r for r in found if r != repo]


def foundry_out_dirs(repo: Path) -> list[Path]:
    """Every existing ``<root>/out`` across :func:`build_roots`."""
    return [d for r in build_roots(repo) if (d := r / "out").is_dir()]


def hardhat_artifact_dirs(repo: Path) -> list[Path]:
    """Every root's Hardhat artefact directory, one per root.

    ``artifacts/contracts`` is preferred where it exists (it holds the
    first-party contracts and excludes ``artifacts/@openzeppelin`` and friends),
    falling back to ``artifacts`` — the same two-step every caller open-coded.
    """
    dirs: list[Path] = []
    for root in build_roots(repo):
        contracts = root / "artifacts" / "contracts"
        if contracts.is_dir():
            dirs.append(contracts)
        elif (arts := root / "artifacts").is_dir():
            dirs.append(arts)
    return dirs


def hardhat_build_info_dirs(repo: Path) -> list[Path]:
    """Every existing ``<root>/artifacts/build-info`` across :func:`build_roots`."""
    return [
        d for r in build_roots(repo)
        if (d := r / "artifacts" / "build-info").is_dir()
    ]


def build_output_dirs(repo: Path) -> list[Path]:
    """Every existing ``out/`` and ``artifacts/`` across :func:`build_roots`.

    For consumers that do not care which framework wrote the artefact.
    """
    return [
        d for r in build_roots(repo)
        for name in ARTIFACT_DIR_NAMES
        if (d := r / name).is_dir()
    ]


def source_dirs(
    repo: Path, *, names: tuple[str, ...] = FIRST_PARTY_SOURCE_DIRS,
) -> list[Path]:
    """Every existing ``<root>/<name>`` first-party source directory."""
    return [d for r in build_roots(repo) for name in names if (d := r / name).is_dir()]


def anchor_source_path(path: str, repo: Path, root: Path) -> str:
    """Re-express a *root*-relative source *path* as *repo*-relative. (#3778)

    A build root one level down reports its own sources against ITSELF: a
    Foundry artefact under ``system-contracts/out/`` carries
    ``compilationTarget: {"src/Bridge.sol": "Bridge"}``, and a workspace with
    three roots has three different ``src/Bridge.sol``. Every consumer resolves
    a finding's ``file`` against the REPO — the scope filter matching
    ``token-bridge/lib/`` in ``outOfScope``, the dedup key, the reviewer opening
    the file — so a bare ``src/Bridge.sol`` is not merely ugly, it is
    unresolvable, and two roots' findings about different files merge as one.

    Existence decides rather than a prefix test, which is what makes this
    **idempotent**: an already-anchored ``system-contracts/src/Bridge.sol``
    does not exist under ``system-contracts/`` but does exist under the repo,
    so it is returned unchanged. Re-anchoring an anchored path would be the
    same defect wearing the other mask.

    This is the rule ``standard_static_analyzers._anchor_run_paths`` has run on
    the per-root slither sweep since #3729, lifted out so the OTHER per-root
    fan-out — the build-artefact collection every bytecode-tier producer reads
    — cannot drift from it.
    """
    path = (path or "").strip()
    if not path:
        return path
    repo, root = Path(repo), Path(root)
    if root == repo:
        return path
    try:
        prefix = root.resolve().relative_to(repo.resolve())
    except (ValueError, OSError):
        return path
    if path.startswith("/"):
        try:
            return Path(path).resolve().relative_to(repo.resolve()).as_posix()
        except (ValueError, OSError):
            return path
    if (root / path).exists():
        return (prefix / path).as_posix()
    if not (repo / path).exists():
        return (prefix / path).as_posix()
    return path


def artifact_name_globs(name: str) -> list[str]:
    """Glob patterns matching *name*'s artefact under EVERY compiler profile.

    ``forge`` writes ``out/<Source.sol>/<Contract>.json`` for a single-profile
    build and ``<Contract>.<solc>.json`` / ``<Contract>.<solc>.via-ir.json`` the
    moment the project declares ``additional_compiler_profiles`` or a
    ``compilation_restrictions`` entry. On such a project there is NO bare
    ``<Contract>.json`` at all, so a lookup globbing only the plain name reports
    "no artefact named X" while standing in a directory holding three of them.
    (#3743, and the reason this is shared rather than re-spelled.)

    Callers that already glob ``*.json`` and filter afterwards do not need this;
    it is for the ones that look a specific contract up by name.
    """
    return [f"{name}.json", f"{name}.*.json"]


def roots_searched_note(repo: Path) -> str:
    """What the search covered, phrased for a ``skippedReason`` / coverage stamp.

    An empty result has to be able to say which directories were opened, or the
    reader cannot tell "built, and there is nothing of this kind in it" from
    "the build output was never located". Those are the two states every
    degrade string in this family exists to separate.
    """
    repo = Path(repo)
    roots = build_roots(repo)
    dirs = build_output_dirs(repo)

    def label(path: Path) -> str:
        try:
            rel = path.relative_to(repo).as_posix()
        except ValueError:
            return path.name
        return rel or "."

    root_list = ", ".join(label(r) for r in roots) or "."
    roots_phrase = f"{len(roots)} project root{'' if len(roots) == 1 else 's'}"
    if not dirs:
        return (
            f"no build output found: {roots_phrase} searched ({root_list}), "
            f"none of which carries an out/ or artifacts/ directory. "
            f"Run the build first"
        )
    dirs_phrase = f"{len(dirs)} build output director{'y' if len(dirs) == 1 else 'ies'}"
    return (
        f"{dirs_phrase} searched across {roots_phrase} ({root_list}): "
        + ", ".join(label(d) for d in dirs)
    )


#: The compiler-profile suffix ``forge`` appends when a project builds the same
#: contract more than once: ``.<major>.<minor>.<patch>`` optionally followed by
#: profile tags (``.via-ir``). Anchored to the end and requiring a full three-part
#: version, so a contract legitimately named ``WCBTC9`` or ``ERC20V2`` is untouched
#: — Solidity identifiers cannot contain a dot, so nothing else can match.
_PROFILE_SUFFIX_RE = re.compile(r"\.\d+\.\d+\.\d+(?:\.[A-Za-z0-9_+-]+)*$")


def artifact_contract_name(path: Path) -> str:
    """The contract name an artefact FILENAME carries. (#3744)

    Both toolchains name a per-contract artefact after the contract
    (``out/Token.sol/Token.json``), so consumers took ``path.stem`` as the
    contract identity. Under a multi-compiler build that stem is
    ``BitcoinLightClient.0.8.30`` — and the two profiles of ONE contract then
    look like two different contracts, which is not merely a cosmetic label: the
    similarity producer's self-exclusion is keyed on contract identity, so the
    same contract compiled twice was about to be reported as a clone of itself
    at selector-overlap 1.0.

    The filename is the only input. An artefact whose JSON declares a
    ``contractName`` should be read for it instead; this is for the callers that
    have a path and no parse.
    """
    return _PROFILE_SUFFIX_RE.sub("", Path(path).stem)


def compiler_allowed_paths(root: Path, remappings: list[str]) -> list[Path]:
    """Resolved import directories, including pnpm and workspace symlink targets.

    Give solc the actual destinations the build configuration declares, not
    just the working directory. Context-qualified remappings split at `=` in
    exactly the same way; the context is part of the prefix, not the path.
    """
    allowed = {root.resolve()}
    for remapping in remappings:
        if not isinstance(remapping, str) or "=" not in remapping:
            continue
        target = remapping.split("=", 1)[1].strip()
        if not target:
            continue
        path = (root / target).resolve()
        allowed.add(path.parent if path.is_file() else path)
    return sorted(allowed)


def foundry_root_for_paths(repo: Path, paths: list[str]) -> tuple[Path | None, str]:
    """Resolve a harness's build root without electing an unrelated sibling."""
    repo = repo.resolve()
    roots = [root for root in build_roots(repo) if (root / "foundry.toml").is_file()]
    if len(roots) == 1:
        return roots[0], ""
    selected = set()
    for raw in paths:
        if not raw:
            continue
        path = (repo / raw).resolve()
        owners = [root for root in roots if path.is_relative_to(root)]
        if owners:
            selected.add(max(owners, key=lambda root: len(root.parts)))
    if len(selected) == 1:
        return next(iter(selected)), ""
    if roots:
        return None, "harness paths do not identify one Foundry build root: " + ", ".join(
            str(root.relative_to(repo)) for root in roots)
    return None, "no Foundry project build root was discovered"
