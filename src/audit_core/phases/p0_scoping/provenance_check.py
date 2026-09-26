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

    # ``-uno`` skips untracked files on purpose: the default ``audit-output/``
    # directory is untracked and would otherwise mark every run dirty. Tracked
    # modifications are what breaks the "the audited bytes are the pinned
    # commit" claim. (#2573)
    status = _run(["git", "status", "--porcelain", "-uno"], cwd=repo, timeout=15)
    if status.returncode != 0:
        if degraded is not None:
            degraded.append(
                f"`git status` exited {status.returncode}: could not confirm the "
                "work tree is clean at the reviewed commit",
            )
        return False, actual  # cleanliness unknown → never report verified
    # porcelain v1 lines are "XY <path>"; keep the path for the caller's note.
    modified = [ln[3:].strip() for ln in status.stdout.splitlines() if ln.strip()]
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
    """
    result = _run(
        ["git", "submodule", "status", "--recursive"], cwd=repo, timeout=30,
    )
    if result.returncode != 0:
        if degraded is not None:
            degraded.append(
                f"`git submodule status` exited {result.returncode}: "
                "submodule pin verification could not complete",
            )
        return []
    if not result.stdout:
        return []  # rc 0 with no output → genuinely no submodules (clean)

    entries: list[SubmoduleEntry] = []
    for line in result.stdout.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        # git submodule status prefixes the SHA with the working state: a clean
        # entry (checked out at the pinned SHA) starts with the hex SHA itself
        # (the leading space was stripped above), while '+' (checked out at a
        # different SHA), '-' (not initialized) and 'U' (merge conflict) all mean
        # the checkout does not match the pin. Only the clean state is verified —
        # the old ``startswith("+")`` test marked '-'/'U' entries verified=True.
        unverified = line[:1] in "+-U"
        match = _SUBMODULE_STATUS_RE.match(line.lstrip("+-U "))
        if match and match.group("path").strip():
            entries.append(SubmoduleEntry(
                path=match.group("path").strip(),
                pinnedTo=match.group("sha"),
                verified=not unverified,
            ))
    return entries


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
    """
    deps: list[VendoredDep] = []
    lib_dir = repo / "lib"
    if not lib_dir.is_dir():
        return deps

    for child in sorted(lib_dir.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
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
            unverifiable = False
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
                f"`git` exited {result.returncode} for lib/{child.name}: "
                "local-modification check could not complete",
            )
        modified = bool(result.stdout and result.stdout.strip())
        diff_summary = result.stdout.strip() if modified else None
        if unverifiable:
            if degraded is not None:
                degraded.append(
                    f"lib/{child.name} is not a git work tree: local "
                    "modifications relative to the upstream release could not "
                    "be established",
                )
            diff_summary = (
                "not a git work tree, so there is no upstream reference to diff "
                "against. Local modification is UNVERIFIABLE, not clean"
            )
        deps.append(VendoredDep(
            path=f"lib/{child.name}",
            locallyModified=modified,
            diffSummary=diff_summary,
        ))
    return deps


# ── typed-model (Jev) consumer, row 0.10 (#3712) ────────────────────────────

#: Characters of diff per dependency in the 0.10 state. A larger diff is not
#: asked about: a truncated diff would get a confident answer about a change
#: the model never saw.
_VENDORED_DIFF_CHARS = 40_000


def _vendored_diff(repo: Path, dep_path: str) -> tuple[str, str]:
    """``(diff text, skippedReason)`` for one modified vendored dependency."""
    child = repo / dep_path
    if (child / ".git").exists():
        result = _run(["git", "diff", "--no-color", "-U3"], cwd=child, timeout=15)
    else:
        result = _run(["git", "diff", "--no-color", "-U3", "--", dep_path],
                      cwd=repo, timeout=15)
    if result.returncode != 0:
        return "", (f"Jev did not run for {dep_path}. `git diff` exited "
                    f"{result.returncode}, so there is no diff to read.")
    text = (result.stdout or "").strip()
    if not text:
        return "", (f"Jev did not run for {dep_path}. The modification is untracked "
                    f"files only, and there is no diff to read.")
    if len(text) > _VENDORED_DIFF_CHARS:
        return "", (f"Jev did not run for {dep_path}. The diff is {len(text)} characters "
                    f"and the cap is {_VENDORED_DIFF_CHARS}. It was not truncated.")
    return text, ""


def _importers_of(repo: Path, scope: dict, dep_path: str) -> list[str]:
    """In-scope files whose imports name the vendored dependency."""
    name = Path(dep_path).name.lower()
    in_scope = scope.get("inScope") if isinstance(scope.get("inScope"), list) else []
    out = []
    for rel in in_scope:
        if not isinstance(rel, str):
            continue
        try:
            text = (repo / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in re.finditer(r"^\s*import\b[^;]*;", text, re.MULTILINE):
            if name in m.group(0).lower():
                out.append(rel)
                break
    return out


def apply_vendored_security_answer(dep: VendoredDep, answer) -> None:
    """Stamp the advisory 0.10 answer on *dep*. Never touches measured fields.

    ``yes`` at or above ``VENDORED_SECURITY_TAU``, ``no`` at or below
    ``VENDORED_SECURITY_LOW``, ``unknown`` between. It lands only in
    ``jev.securityRelevant``: ``locallyModified`` and ``diffSummary`` are the
    git-status measurement and stay byte-identical with and without the key.
    """
    from audit_core.phases.p0_scoping import jev_p0

    verdict = jev_p0.band(answer.probability, jev_p0.VENDORED_SECURITY_TAU,
                          jev_p0.VENDORED_SECURITY_LOW)
    dep.jev["securityRelevant"] = jev_p0.stamp(answer, value=verdict, advisory=True)


def _jev_vendored_security(js, repo: Path, scope: dict, modified: list[VendoredDep]) -> None:
    """0.10 shell: one Noul per modified vendored dependency over its diff."""
    from audit_core.phases.p0_scoping import jev_p0

    items, deps = [], []
    for dep in modified:
        diff, skip = _vendored_diff(repo, dep.path)
        if skip:
            dep.jev["securityRelevant"] = {"skippedReason": skip, "advisory": True}
            continue
        items.append(({"library": dep.path, "diff": diff,
                       "importedBy": _importers_of(repo, scope, dep.path)},
                      {"securityRelevant": jev_p0.VENDORED_SECURITY}))
        deps.append(dep)
    results = js.ask_many(items, consumers=[
        f"p0_scoping/provenance.json#vendoredDeps[{d.path}].securityRelevant" for d in deps])
    for dep, res in zip(deps, results, strict=True):
        ans = res.get("securityRelevant")
        if ans is None:
            dep.jev["securityRelevant"] = {"skippedReason": res.skippedReason, "advisory": True}
        else:
            apply_vendored_security_answer(dep, ans)


# ── generated files detection ───────────────────────────────────────────────


def detect_generated_files(repo: Path) -> list[str]:
    """Detect files that appear to be auto-generated."""
    generated: list[str] = []
    gen_markers = [
        re.compile(r"DO NOT EDIT", re.IGNORECASE),
        re.compile(r"AUTO.?GENERATED", re.IGNORECASE),
        re.compile(r"GENERATED BY", re.IGNORECASE),
    ]
    source_dirs = ["src", "contracts", "solidity", "protocol"]
    # Scan every existing source dir — a mixed Hardhat+Foundry repo keeps
    # contracts under both src/ and contracts/, so stopping after the first
    # would miss generated-file markers in the other. (#894)
    for d in source_dirs:
        src = repo / d
        if not src.is_dir():
            continue
        for sol in src.rglob("*.sol"):
            try:
                # Read only the first 5 lines — generated-file markers live in
                # the file header. ``islice`` stops the file iterator early so a
                # large generated file is not slurped whole (the old
                # ``read_text().splitlines()[:5]`` loaded the entire file). (#1750)
                with sol.open("r", errors="replace") as fh:
                    header = "".join(itertools.islice(fh, 5))
            except OSError:
                continue
            for marker in gen_markers:
                if marker.search(header):
                    try:
                        generated.append(str(sol.relative_to(repo)))
                    except ValueError:
                        generated.append(sol.name)
                    break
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

    build_root = find_project_root(repo)[0]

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
            ),
            method="byte-level",
            comparedBytes=len(a) // 2,
        )
    return BytecodeComparison(
        reason=(
            "MISMATCH: deployed runtime bytecode differs from the locally "
            "compiled artifact after normalisation. The audited source is not "
            "what is deployed"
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


def find_local_runtime(repo: Path, contract: str) -> tuple[str, object, str]:
    """Locate the compiled runtime object for *contract*. The I/O shell.

    Returns ``(runtime hex, immutableReferences, artifact path)``, all empty
    when no artefact was found — which is a non-comparison, not a mismatch.
    ``contract`` is the ``scope.chains[].addresses`` label, which is
    conventionally the contract name; a label that names no artefact simply
    finds nothing rather than matching some other contract by accident.
    """
    name = str(contract or "").strip()
    if not name or not repo.is_dir():
        return "", None, ""
    # Accept a fully-qualified forge name ("src/Vault.sol:Vault") and a bare
    # one; the artefact file is always "<Contract>.json".
    if ":" in name:
        name = name.rsplit(":", 1)[-1]
    name = name.rsplit("/", 1)[-1].removesuffix(".sol")
    for root in (repo / "out", repo / "artifacts"):
        if not root.is_dir():
            continue
        for path in sorted(root.rglob(f"{name}.json")):
            if ".dbg." in path.name:
                continue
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
                return runtime, refs, rel
    return "", None, ""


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
            local, refs, artifact = find_local_runtime(repo, label)
            outcome = compare_runtime_bytecode(on_chain, local, refs)
            if outcome.method != "byte-level":
                notes.append(
                    f"{label} ({addr}) on '{name}': bytecode retrieved but NOT "
                    f"compared. {outcome.reason}. Run the build first "
                    f"(forge build / hardhat compile) and make sure "
                    f"scope.chains[].addresses names the contract",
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
        verified, actual = verify_commit(
            repo, expected_commit, dirty=dirty_paths, degraded=commit_failed,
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
        # 0.10: an ADVISORY typed answer on whether each modified dep's diff
        # changes a security property. The git-status result above is measured
        # evidence and is never touched (§2.5). Off without the key. (#3772)
        from audit_core.phases.p0_scoping import jev_p0

        with jev_p0.session(output_dir) as js:
            if js.enabled and modified:
                _jev_vendored_security(js, repo, scope, modified)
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
