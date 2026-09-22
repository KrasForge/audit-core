"""
Phase 1.1 — Environment Setup

Detects framework, builds, runs tests, collects coverage → environment.json
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

from audit_core.models import Environment, Optimizer
from audit_core.redact import redact
from audit_core.runner import (
    FORK_ENV,
    SANDBOX_VAR,
    build_info_input_files,
    log,
    run,
    save_raw,
    which,
)
from audit_core.untrusted import BuildGate, build_gate_note, untrusted_build_gate

PHASE = "1.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


#: Cap on how much subprocess output this phase keeps in memory / writes to the
#: raw capture. A large protocol's ``forge test -vvv`` easily emits 100+ MB of
#: traces; unbounded, the phase held the capture, the concatenation, the
#: lowercased copies and the redacted copy at once and spent ~70 s inside
#: ``redact()`` alone. Head+tail keeps both the summary (tail) and the first
#: errors (head). (#3058)
_MAX_CAPTURE_BYTES = 4 * 1024 * 1024


def _bound(text: str) -> str:
    """Truncate *text* to a head+tail window of ``_MAX_CAPTURE_BYTES``. (#3058)"""
    if len(text) <= _MAX_CAPTURE_BYTES:
        return text
    half = _MAX_CAPTURE_BYTES // 2
    dropped = len(text) - 2 * half
    return (f"{text[:half]}\n"
            f"…[audit-core truncated {dropped} characters]…\n"
            f"{text[-half:]}")


def _combine(r: object) -> str:
    """The bounded ``stdout + stderr`` of a CompletedProcess. (#3058)"""
    stdout = getattr(r, "stdout", "") or ""
    stderr = getattr(r, "stderr", "") or ""
    return _bound(stdout + "\n" + stderr)


def _mocks_own_tests(repo: Path, combined: str) -> bool:
    """Whether the *target's own* suite mocks critical dependencies.

    The old check was a case-insensitive scan for five spellings that all
    contain "mock", i.e. exactly ``"mock" in combined.lower()`` — a Foundry repo
    with no mocks of its own but with OpenZeppelin vendored under ``lib/`` set
    the flag purely from a ``Compiling lib/…/mocks/ERC20Mock.sol`` line. Look
    for mock *declarations* in the repo's own test sources instead. (#3048)
    """
    for test_dir in ("test", "tests"):
        base = repo / test_dir
        if not base.is_dir():
            continue
        for f in base.rglob("*"):
            if f.suffix not in (".sol", ".rs", ".ts", ".js") or not f.is_file():
                continue
            if any(part in ("node_modules", "lib", "target", "out")
                   for part in f.relative_to(repo).parts):
                continue
            try:
                text = f.read_text(errors="replace")
            except OSError:
                continue
            if _MOCK_DECL_RE.search(text):
                return True
    # Fall back to the tool output, but only where it names a path under the
    # repo's own test tree — never a vendored dependency's.
    return bool(_MOCK_OWN_PATH_RE.search(combined))


_MOCK_DECL_RE = re.compile(
    r"(?:contract|struct|impl|class|abstract\s+contract)\s+\w*Mock\w*\b"
    r"|\bmock_(?:env|auth|price|oracle)\b",
    re.IGNORECASE,
)
_MOCK_OWN_PATH_RE = re.compile(r"(?<![\w/])tests?/[\w./-]*mock", re.IGNORECASE)


def _note_failure(
    env: Environment, label: str, rc: int, stderr: str, where: str = "",
) -> None:
    """Record that *label* exited non-zero, so "unknown" never reads as "clean".

    *where* names the project root it ran in. Without it a monorepo emitted the
    same sentence once per package with nothing to tell them apart, so a reader
    could not see which package's tallies were the unknown ones. (#3708)

    ``_foundry_test``/``_hardhat_test``/``_soroban_test`` and the three coverage
    parsers used to parse whatever text came back and record nothing when the
    tool failed, so "the run crashed" was emitted as "zero tests, zero failures,
    no coverage gaps" — the "empty ≠ clean" hazard the codebase makes explicit
    elsewhere. (#2837)
    """
    if rc == 0:
        return
    first = next((ln.strip() for ln in stderr.splitlines() if ln.strip()), "")
    env.notes += (
        f"{label}{f' in {where}' if where else ''} exited {rc}. Its tallies are "
        "UNKNOWN, not zero"
        + (f" ({redact(_bound(first))[:200]})" if first else "") + ".\n"
    )


# ── framework detection ────────────────────────────────────────────────────

def detect_framework(repo: Path, scope_framework: str) -> str:
    """
    Detect whether the repo uses Foundry, Hardhat, Soroban, or both Foundry+Hardhat.
    Honour the hint from scope.json if present.
    """
    has_foundry = (repo / "foundry.toml").exists()
    has_hardhat = any(
        (repo / f"hardhat.config.{ext}").exists()
        for ext in ("js", "ts", "cjs", "mjs")
    )

    if has_foundry and has_hardhat:
        return "mixed"
    if has_foundry:
        return "foundry"
    if has_hardhat:
        return "hardhat"

    # The operator's explicit scope.json hint outranks the soroban *probe*: a
    # monorepo whose Solidity lives in `evm/` (so no root foundry.toml) but that
    # also ships a soroban-sdk crate was forced to "soroban", and the whole
    # phase then built and tested the wrong subtree. Config-file detection above
    # stays first — that is direct evidence, not a probe. (#3041)
    if scope_framework:
        return scope_framework

    # Soroban / Stellar smart contracts (Rust + soroban-sdk)
    if _is_soroban_project(repo):
        return "soroban"

    pkg = repo / "package.json"
    if pkg.exists():
        # ``errors="replace"`` so a non-UTF8 byte can't raise UnicodeDecodeError;
        # ``isinstance`` guards so a non-object top level or a ``"dependencies":
        # null`` value degrades to "unknown" instead of a TypeError. (#1800)
        try:
            data = json.loads(pkg.read_text(errors="replace"))
        except (json.JSONDecodeError, OSError, ValueError):
            data = None
        if isinstance(data, dict):
            deps = data.get("dependencies")
            dev = data.get("devDependencies")
            all_deps = {
                **(deps if isinstance(deps, dict) else {}),
                **(dev if isinstance(dev, dict) else {}),
            }
            if "hardhat" in all_deps:
                return "hardhat"

    return "unknown"


#: Directories whose Cargo.toml is build output / vendored, never the target's.
_CARGO_SKIP_DIRS = frozenset({"target", ".cargo", "node_modules"})


def _cargo_manifests(repo: Path) -> list[Path]:
    """Every non-vendored ``Cargo.toml`` under *repo*, in a stable order.

    Both callers used to walk ``repo.rglob("Cargo.toml")`` inline, which yields
    directories in ``os.scandir`` order — filesystem/inode dependent, so the
    crate this phase built and tested could differ between machines or after a
    re-clone. They also excluded build output with the substring test
    ``"target/" in rel``, which additionally dropped any crate whose directory
    merely *ends* in ``target`` (``build-target/Cargo.toml``). Sort, and match
    the exclusions against path *components*. (#3103)
    """
    out: list[Path] = []
    for cargo in sorted(repo.rglob("Cargo.toml")):
        try:
            parts = cargo.relative_to(repo).parts
        except ValueError:                      # pragma: no cover - defensive
            continue
        # parts[:-1] is the directory chain; the file name itself never matches.
        if any(part in _CARGO_SKIP_DIRS for part in parts[:-1]):
            continue
        out.append(cargo)
    return out


def _is_soroban_project(repo: Path) -> bool:
    """Return True when the repo (or a sub-crate) uses the soroban-sdk."""
    for cargo in _cargo_manifests(repo):
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        if "soroban-sdk" in text or "stellar-strkey" in text:
            return True
    return False


# ── build-root resolution ───────────────────────────────────────────────────

#: The config file that makes a directory a project of each EVM toolchain.
#: Kept in step with `scope_recon._FRAMEWORK_CONFIGS`, which `project_roots`
#: walks — this table only says which of those hits belong to which toolchain.
_TOOLCHAIN_CONFIGS: dict[str, tuple[str, ...]] = {
    "foundry": ("foundry.toml",),
    "hardhat": ("hardhat.config.ts", "hardhat.config.js",
                "hardhat.config.cjs", "hardhat.config.mjs"),
}

#: Cap on how many project roots this phase builds. Each root costs an install,
#: a compile, a test run and a coverage run, each with its own multi-minute
#: timeout, so an unbounded walk of a large monorepo turns Phase 1 into an
#: overnight job. Twelve covers every layout seen in practice; roots past the
#: cap are named in `notes`, so the truncation is never silent.
_MAX_BUILD_ROOTS = 12

#: Directories whose ``.sol`` files are dependencies or build output, never the
#: package's own sources.
_SOL_SKIP_DIRS = frozenset({
    "node_modules", "lib", "libs", "vendor", "dependencies", "third_party",
    "out", "cache", "artifacts", "typechain", "typechain-types", ".git",
})


def _has_toolchain_config(directory: Path, toolchain: str) -> bool:
    """Whether *directory* itself carries a build config for *toolchain*."""
    return any((directory / name).is_file()
               for name in _TOOLCHAIN_CONFIGS.get(toolchain, ()))


def _has_own_solidity(directory: Path) -> bool:
    """Whether *directory* holds Solidity of its own (deps/build output aside)."""
    for _parent, dirnames, filenames in os.walk(directory):
        dirnames[:] = [d for d in dirnames
                       if d.lower() not in _SOL_SKIP_DIRS and not d.startswith(".")]
        if any(f.endswith(".sol") for f in filenames):
            return True
    return False


def _build_roots(repo: Path, toolchain: str) -> list[Path]:
    """Every directory to run *toolchain* from, shallowest first. (#3708)

    `_foundry_build` / `_hardhat_build` / their install, test and coverage
    siblings all ran with ``cwd=repo`` unconditionally, and nothing in this
    module ever consulted `find_project_root`, `project_roots` or
    `scope.target.projectRoot`. On any layout that puts the build project below
    the repo root, the toolchain was invoked where its config does not exist:
    an Nx/pnpm monorepo of 11 Hardhat packages, none of them at the root,
    answered ``npx hardhat compile`` with ``HHE3: No Hardhat config file
    found``, and the non-zero exit was written down as
    ``buildStatus: "failed"`` — a claim about the *target's source* produced by
    a tool that never reached a compiler. Every package compiles clean.

    This is #3707 (`provenance_check`) and #3103 (`_find_soroban_workspace`)
    one module over: the same "no manifest at the root" layout, the same fix.
    The Soroban branch here already resolved its workspace; the EVM branches
    never did.

    Two rules keep it conservative:

    * **A config at the repo root wins outright.** That is what
      `find_project_root` does (root probe first) and what this module did
      before, so every layout that resolved to ``repo`` still resolves to
      ``repo`` and no currently-working target changes behaviour. Only a root
      with no config of its own descends.
    * **A descended root needs Solidity of its own.** A workspace member
      carrying a `hardhat.config.ts` and no `.sol` is a deploy/tooling or
      service package (the observed monorepo has two), and building it can only
      add a failure that says nothing about the contracts. The filter is
      skipped when it would empty the list, so it can never turn a resolvable
      build into an unresolvable one.
    """
    if _has_toolchain_config(repo, toolchain):
        return [repo]

    from audit_core.phases.p0_scoping.scope_recon import project_roots

    roots = [d for d in project_roots(repo) if _has_toolchain_config(d, toolchain)]
    with_sources = [d for d in roots if _has_own_solidity(d)]
    return with_sources or roots


#: Files that make the repo root a JS workspace owner, i.e. a root whose single
#: install populates every member package's dependencies.
_WORKSPACE_MARKERS = ("pnpm-workspace.yaml", "nx.json", "lerna.json",
                      "turbo.json", "rush.json")


def _is_npm_workspace_root(repo: Path) -> bool:
    """Whether one install at *repo* covers the packages below it."""
    if any((repo / name).is_file() for name in _WORKSPACE_MARKERS):
        return True
    pkg = repo / "package.json"
    if not pkg.is_file():
        return False
    try:
        data = json.loads(pkg.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError, ValueError):
        return False
    return isinstance(data, dict) and bool(data.get("workspaces"))


def _npm_install_roots(repo: Path, hardhat_roots: list[Path]) -> list[Path]:
    """Where to run the package-manager install for *hardhat_roots*.

    A workspace installs once at the top — running `pnpm install` inside a
    member of a pnpm workspace is wrong and, with a frozen lockfile, fails —
    while a repo that merely happens to hold several independent projects needs
    one install each. (#3708)
    """
    if not hardhat_roots or hardhat_roots == [repo]:
        return hardhat_roots
    if _is_npm_workspace_root(repo):
        return [repo]
    return hardhat_roots


class _BuildSettings(NamedTuple):
    """One project root's compile settings, as read from its build config."""

    root: Path
    optimizer: Optimizer | None
    optimizerSource: str
    viaIR: bool | None


def _record(
    readings: list[_BuildSettings] | None, root: Path,
    optimizer: Optimizer | None, source: str, via_ir: bool | None,
) -> None:
    """Note what *root*'s build config said, for `_reconcile_build_settings`."""
    if readings is not None:
        readings.append(_BuildSettings(root, optimizer, source, via_ir))


def _reconcile_build_settings(
    env: Environment, repo: Path, readings: list[_BuildSettings],
) -> None:
    """Collapse per-root compile settings into the artefact's single scalars.

    `optimizer` and `viaIR` are one scalar each, and a monorepo has one build
    config per package. Writing them per root left last-writer-wins: the
    artefact stated one package's settings as the whole target's, and which
    package won depended on directory order.

    There is no correct scalar when the packages disagree, so say so rather
    than pick. Agreement (the single-root case included, which is every target
    that worked before) carries the reading through unchanged; disagreement
    leaves the field ``None`` — NOT MEASURED, the state `optimizer` already had
    words for (#3699) — and puts the per-package breakdown in `notes` so
    nothing is lost.

    The two fields are reconciled INDEPENDENTLY. Deciding them together read
    the observed monorepo, where all nine packages enable the optimizer at 200
    runs and only three enable via-IR, as unmeasured on both — discarding a
    unanimous reading because a different setting happened to differ. (#3708)
    """
    measured = [r for r in readings if r.optimizer is not None or r.viaIR is not None]
    if not measured:
        # Keep whichever "why not" label the roots produced; they are all
        # `not-measured-*`, and the first is as true as the last.
        for reading in readings:
            if reading.optimizerSource:
                env.optimizerSource = reading.optimizerSource
                break
        env.optimizer = None
        env.viaIR = None
        return

    opts = [r for r in measured if r.optimizer is not None]
    vias = [r for r in measured if r.viaIR is not None]
    opt_agrees = bool(opts) and all(r.optimizer == opts[0].optimizer for r in opts)
    via_agrees = bool(vias) and all(r.viaIR == vias[0].viaIR for r in vias)

    env.optimizer = opts[0].optimizer if opt_agrees else None
    env.viaIR = vias[0].viaIR if via_agrees else None
    if opt_agrees:
        env.optimizerSource = opts[0].optimizerSource
    elif opts:
        env.optimizerSource = "conflicting-multi-root"

    if opt_agrees and via_agrees:
        return

    detail = "; ".join(
        f"{_root_label(repo, r.root)}: "
        f"optimizer={'unmeasured' if r.optimizer is None else r.optimizer.enabled}"
        f"/{'' if r.optimizer is None else r.optimizer.runs} "
        f"viaIR={'unmeasured' if r.viaIR is None else r.viaIR}"
        for r in measured
    )
    disputed = " and ".join(
        n for n, ok in (("optimizer", opt_agrees), ("viaIR", via_agrees)) if not ok
    )
    env.notes += (
        f"Project roots disagree on {disputed}, so it is reported as not "
        f"measured. Per root: {detail}.\n"
    )


def _root_label(repo: Path, root: Path) -> str:
    """*root* relative to *repo* — ``"the repo root"`` for *repo* itself."""
    if root == repo:
        return "the repo root"
    try:
        return str(root.relative_to(repo))
    except ValueError:                          # pragma: no cover - defensive
        return str(root)


def _raw_name(repo: Path, root: Path, base: str) -> str:
    """Raw-capture file name for *base* run at *root*.

    Single-root runs keep the historical name, so an existing consumer of
    ``raw/hardhat-compile.txt`` is unaffected; a multi-root run suffixes each
    package so eleven compiles do not overwrite one file ten times.
    """
    if root == repo:
        return base
    rel = str(root.relative_to(repo)).replace(os.sep, "-")
    return f"{base}-{rel}"


# ── Foundry helpers ─────────────────────────────────────────────────────────

def _parse_foundry_config(repo: Path) -> dict:
    r = run(["forge", "config", "--json"], cwd=repo)
    if r.returncode != 0:
        return {}
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return {}


def _extract_foundry_compiler_settings(
    env: Environment, repo: Path, readings: list[_BuildSettings] | None = None,
) -> None:
    cfg = _parse_foundry_config(repo)

    solc = cfg.get("solc_version") or cfg.get("solc")
    if solc:
        # Append rather than assign: with more than one project root this used
        # to keep only the LAST root's pin, so a monorepo pinning 0.8.19 in one
        # package and 0.8.26 in another reported whichever ran last. (#3708)
        if solc not in env.compilerVersions:
            env.compilerVersions.append(solc)

    # `forge config --json` failing — no forge on PATH, an unparseable
    # foundry.toml — hands back `{}`, and the branches below then wrote
    # `enabled=False` from `cfg.get("optimizer", False)`: a default serialised
    # as a reading. Nothing was read, so leave the field unmeasured. (#3699)
    if not cfg:
        env.optimizerSource = "not-measured-forge-config-failed"
        _record(readings, repo, None, "not-measured-forge-config-failed", None)
        return

    profile = cfg.get("optimizer", cfg.get("optimizer_runs"))
    if isinstance(profile, dict):
        env.optimizer = Optimizer(
            enabled=profile.get("enabled", False),
            runs=profile.get("runs", 200),
        )
    elif isinstance(cfg.get("optimizer"), bool):
        env.optimizer = Optimizer(
            enabled=cfg["optimizer"],
            runs=cfg.get("optimizer_runs", 200),
        )
    else:
        env.optimizer = Optimizer(
            enabled=cfg.get("optimizer", False),
            runs=cfg.get("optimizer_runs", 200),
        )
    env.optimizerSource = "foundry-config"

    env.viaIR = cfg.get("via_ir", False)
    _record(readings, repo, env.optimizer, "foundry-config", env.viaIR)


def _foundry_install(env: Environment, repo: Path, output_dir: Path | None) -> None:
    # The result used to be discarded entirely: a `forge install` that fails
    # behind a proxy left the repo without libs, and the resulting "file not
    # found" compile errors were then attributed to the audited code. (#3044)
    _log("forge install")
    r = run(["forge", "install", "--no-commit"], cwd=repo, timeout=300)
    save_raw(output_dir, "forge-install", redact(_combine(r)))
    if r.returncode != 0:
        env.notes += (
            f"forge install exited {r.returncode}. The build below ran without "
            "(all) dependencies; compile errors may not be the target's.\n"
        )


def _foundry_build(env: Environment, repo: Path) -> str:
    _log("forge build")
    r = run(["forge", "build"], cwd=repo, timeout=300)
    env.buildSuccess = r.returncode == 0
    env.buildStatus = "ok" if env.buildSuccess else "failed"

    # `redact()` before the line reaches the model: the identical byte stream
    # written to raw/forge-build.txt is redacted, but environment.json — which
    # `_emit` also prints to stdout — used to carry the raw text, API keys and
    # private RPC URLs included. (#2834)
    for line in (r.stderr or "").splitlines():
        stripped = line.strip()
        if stripped and "warning" in stripped.lower():
            env.buildWarnings.append(redact(stripped))

    if not env.buildSuccess:
        _log(f"build failed:\n{r.stderr}")

    return _combine(r)


def _foundry_test(env: Environment, repo: Path, where: str = "") -> str:
    _log("forge test -vvv")
    r = run(
        ["forge", "test", "-vvv", "--no-match-test", "DOESNOTEXIST_PLACEHOLDER_xyz"],
        cwd=repo,
        timeout=600,
        env_passthrough=FORK_ENV,
    )

    combined = _combine(r)
    _note_failure(env, "forge test", r.returncode, r.stderr or "", where)

    # Forge prints one "N passed; M failed; K skipped" line PER suite. Sum ONLY
    # those per-suite "Suite result:" lines — the final grand-total line
    # ("N tests passed, M failed, K skipped") would otherwise double-count the
    # failed/skipped tallies on top of the per-suite lines. (#923)
    passed = failed = skipped = 0
    for line in combined.splitlines():
        if "Suite result:" not in line:
            continue
        mp = re.search(r"(\d+)\s+passed", line, re.IGNORECASE)
        mf = re.search(r"(\d+)\s+failed", line, re.IGNORECASE)
        ms = re.search(r"(\d+)\s+skipped", line, re.IGNORECASE)
        passed += int(mp.group(1)) if mp else 0
        failed += int(mf.group(1)) if mf else 0
        skipped += int(ms.group(1)) if ms else 0
    # Accumulate (``+=``) rather than assign so a mixed Foundry+Hardhat repo sums
    # both toolchains' tallies instead of the second run overwriting the first.
    # For a single-framework repo the counters start at 0, so this is unchanged.
    # (#1800)
    env.testResults.passed += passed
    env.testResults.failed += failed
    env.testResults.skipped += skipped

    for m_fail in re.finditer(r"\[FAIL[^\]]*\]\s+(\S+)", combined):
        env.testResults.brokenTests.append(redact(m_fail.group(1)))  # (#2834)

    # forge's real message is `environment variable "X" not found`; accept the
    # shorter `env var "X"` form too. The old `env var` only regex never matched
    # forge, so missingEnvVars was always empty for Foundry. (#922)
    for m_env in re.finditer(
        r"(?:environment variable|env\s+var)\s+[`'\"](\w+)[`'\"]",
        combined, re.IGNORECASE,
    ):
        var = m_env.group(1)
        if var not in env.testResults.missingEnvVars:
            env.testResults.missingEnvVars.append(var)

    if _mocks_own_tests(repo, combined):
        env.testResults.mocksCriticalDeps = True

    return combined


def _foundry_coverage(env: Environment, repo: Path, where: str = "") -> str:
    _log("forge coverage")
    r = run(["forge", "coverage"], cwd=repo, timeout=600)
    _note_failure(env, "forge coverage", r.returncode, r.stderr or "", where)

    # Reuse `parse_forge_coverage`, which already applies the `-1` branchless
    # sentinel (#1827/#925). Re-implementing the row loop here meant a fully
    # covered branchless library — forge renders its branch cell as
    # `0.00% (0/0)` — was reported as low-branch-coverage, flooding the field
    # with false positives on any repo with many interfaces. (#2840)
    from audit_core.phases.p1_fingerprinting.forge_coverage import (
        parse_forge_coverage,
    )

    for rec in parse_forge_coverage(r.stdout or ""):
        if rec["line"] == 0.0:
            env.coverage.zeroCoverage.append(rec["file"])
        elif 0.0 <= rec["branch"] < 20.0:
            env.coverage.lowBranchCoverage.append(rec["file"])

    return _bound(r.stdout or "")


# ── Hardhat helpers ─────────────────────────────────────────────────────────

def _detect_pkg_manager(repo: Path) -> str:
    if (repo / "pnpm-lock.yaml").exists():
        return "pnpm"
    if (repo / "yarn.lock").exists():
        return "yarn"
    return "npm"


def _hardhat_install(
    env: Environment, repo: Path, output_dir: Path | None,
    node_env: dict | None = None,
) -> None:
    mgr = _detect_pkg_manager(repo)
    _log(f"{mgr} install --ignore-scripts")
    # --ignore-scripts blocks the target's (untrusted) pre/post-install lifecycle
    # scripts — a common arbitrary-code-execution vector via a malicious
    # package.json or any transitive dependency. npm/yarn/pnpm all honour it.
    # (#1800)
    # *node_env* carries the PATH override for a node install a version manager
    # keeps off PATH, per call rather than by mutating os.environ. (#3108)
    r = run([mgr, "install", "--ignore-scripts"], cwd=repo, timeout=300,
            env=node_env)
    # Yarn 2+ rejects `--ignore-scripts` outright ("Unsupported option name"), so
    # nothing gets installed; discarding the result made that invisible and the
    # subsequent "Cannot find module hardhat" was blamed on the target. (#3044)
    save_raw(output_dir, f"{mgr}-install", redact(_combine(r)))
    if r.returncode != 0:
        env.notes += (
            f"{mgr} install exited {r.returncode}. The build below ran without "
            "(all) dependencies; compile errors may not be the target's.\n"
        )


#: How many build-info *input* files to read for compiler settings. One is
#: written per compilation job, i.e. per distinct solc version + settings combo,
#: so a project with a multi-compiler `solidity.compilers` array needs one read
#: per entry. The cap used to be 3 *over an unfiltered glob*, which on the
#: Hardhat 3 layout (input + `.output.json` sidecar per job) left room for two
#: real jobs, lexically the two oldest solc versions — so a target building
#: 0.4.18/0.5.16/0.6.6/0.8.27 reported `["0.4.18", "0.5.16"]` and every consumer
#: read it as a pre-0.8 codebase with unchecked arithmetic. The cap is only here
#: to bound the read of a directory of multi-MB standard-json blobs; it must not
#: be small enough to truncate a normal multi-compiler project.
_MAX_BUILD_INFO_FILES = 50


def _extract_hardhat_compiler_settings(
    env: Environment, repo: Path, readings: list[_BuildSettings] | None = None,
) -> None:
    #: Whether THIS root contributed a compiler version, which is what decides
    #: the config fallback below on a multi-root target. (#3708)
    found_here = False
    build_info = repo / "artifacts" / "build-info"
    if build_info.is_dir():
        for bi_file in build_info_input_files(build_info)[:_MAX_BUILD_INFO_FILES]:
            # ``errors="replace"`` (non-UTF8 build-info) + ``isinstance`` guards
            # (a null / non-object ``input`` or ``settings``) so a malformed
            # build-info file is skipped rather than raising past the except. (#1800)
            try:
                data = json.loads(bi_file.read_text(errors="replace"))
            except (json.JSONDecodeError, OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            input_cfg = data.get("input")
            settings = input_cfg.get("settings") if isinstance(input_cfg, dict) else None
            if isinstance(settings, dict):
                opt = settings.get("optimizer")
                if not isinstance(opt, dict):
                    opt = {}
                env.optimizer = Optimizer(
                    enabled=opt.get("enabled", False),
                    runs=opt.get("runs", 200),
                )
                env.optimizerSource = "hardhat-build-info"
                env.viaIR = settings.get("viaIR", False)
                _record(readings, repo, env.optimizer,
                        "hardhat-build-info", env.viaIR)

            # Normalise BEFORE the membership test: the old code compared the
            # unsplit `0.8.20+commit.abc` against a list holding `0.8.20`, so
            # two build-info files carrying only `solcLongVersion` produced
            # `["0.8.20", "0.8.20"]`. (#3050)
            solc_ver = data.get("solcVersion") or data.get("solcLongVersion", "")
            ver = solc_ver.split("+")[0] if isinstance(solc_ver, str) else ""
            if ver and ver not in env.compilerVersions:
                env.compilerVersions.append(ver)
                found_here = True

    # `if not env.compilerVersions` guarded this before, which is the right
    # question for one project and the wrong one for several: once the first
    # package contributed a version the list was non-empty, so every later
    # package's config fallback was skipped and its pin never recorded. Ask
    # whether THIS root produced anything. (#3708)
    if not found_here:
        for ext in ("js", "ts", "cjs", "mjs"):
            cfg_file = repo / f"hardhat.config.{ext}"
            if cfg_file.exists():
                # ``errors="replace"`` so a non-UTF8 config can't raise
                # UnicodeDecodeError past the ``except OSError``. (#1800)
                try:
                    text = cfg_file.read_text(errors="replace")
                except OSError:
                    continue
                for m in re.finditer(
                    r"""version\s*:\s*["'](\d+\.\d+\.\d+)["']""", text
                ):
                    ver = m.group(1)
                    if ver not in env.compilerVersions:
                        env.compilerVersions.append(ver)


def _hardhat_build(
    env: Environment, repo: Path, node_env: dict | None = None
) -> str:
    _log("npx hardhat compile")
    r = run(["npx", "hardhat", "compile"], cwd=repo, timeout=300, env=node_env)
    env.buildSuccess = r.returncode == 0
    env.buildStatus = "ok" if env.buildSuccess else "failed"

    for line in (r.stderr or "").splitlines() + (r.stdout or "").splitlines():
        stripped = line.strip()
        if stripped and "warning" in stripped.lower():
            env.buildWarnings.append(redact(stripped))  # (#2834)

    if not env.buildSuccess:
        _log(f"build failed:\n{r.stderr}")

    return _combine(r)


def _hardhat_test(
    env: Environment, repo: Path, node_env: dict | None = None, where: str = "",
) -> str:
    _log("npx hardhat test")
    r = run(["npx", "hardhat", "test"], cwd=repo, timeout=600, env=node_env,
            env_passthrough=FORK_ENV)

    combined = _combine(r)
    _note_failure(env, "npx hardhat test", r.returncode, r.stderr or "", where)

    m_pass = re.search(r"(\d+)\s+passing", combined)
    m_fail = re.search(r"(\d+)\s+failing", combined)
    m_pend = re.search(r"(\d+)\s+pending", combined)

    # Accumulate (``+=``) so a mixed repo sums Foundry + Hardhat tallies rather
    # than Hardhat overwriting Foundry's counts. Counters start at 0 for a
    # single-framework repo, so this is unchanged there. (#1800)
    env.testResults.passed += int(m_pass.group(1)) if m_pass else 0
    env.testResults.failed += int(m_fail.group(1)) if m_fail else 0
    env.testResults.skipped += int(m_pend.group(1)) if m_pend else 0

    for title in _mocha_broken_tests(combined):
        env.testResults.brokenTests.append(redact(title))  # (#2834)

    for var in _missing_env_vars(combined):
        if var not in env.testResults.missingEnvVars:
            env.testResults.missingEnvVars.append(var)

    if _mocks_own_tests(repo, combined):
        env.testResults.mocksCriticalDeps = True

    return combined


_MOCHA_FAILING_RE = re.compile(r"^\s*\d+\s+failing\b", re.MULTILINE)
_MOCHA_ENTRY_RE = re.compile(r"^\s*(\d+)\)\s+(.*)$")


def _mocha_broken_tests(combined: str) -> list[str]:
    """Failing-test titles from mocha's failure *summary*.

    ``^\\s+\\d+\\)\\s+(.+)$`` matched both mocha's inline marker in the progress
    output and the first line of each summary entry — where the numbered line
    holds the *suite* title and the test name is on the following indented
    line. One failing test in suite ``Vault`` yielded
    ``['should revert on zero', 'Vault']``, and a suite with 12 failures yielded
    12 entries all reading ``Vault``. Parse only the summary (after the
    ``N failing`` line) and join each entry's continuation lines up to the
    trailing ``:`` to reconstruct the full ``suite → test`` title. (#3053)
    """
    m = _MOCHA_FAILING_RE.search(combined)
    if not m:
        return []
    lines = combined[m.end():].splitlines()
    titles: list[str] = []
    i = 0
    while i < len(lines):
        entry = _MOCHA_ENTRY_RE.match(lines[i])
        i += 1
        if not entry:
            continue
        first = entry.group(2).strip()
        parts = [first.rstrip(":")]
        if not first.endswith(":"):
            while i < len(lines):
                stripped = lines[i].strip()
                if not stripped or _MOCHA_ENTRY_RE.match(lines[i]):
                    break
                parts.append(stripped.rstrip(":"))
                i += 1
                if stripped.endswith(":"):
                    break
        title = " ".join(p for p in parts if p).strip()
        if title and title not in titles:
            titles.append(title)
    return titles


_ENV_REF_RE = re.compile(
    r"(?:process\.env\.(\w+)|env(?:ironment)?\s+var(?:iable)?\s+[`'\"](\w+)[`'\"])",
    re.IGNORECASE,
)
_ENV_MISSING_CTX_RE = re.compile(
    r"\bnot\s+(?:defined|set|found|configured)\b|\bundefined\b|\bmissing\b"
    r"|\bHH8\d*\b|\bis\s+required\b|\bunset\b",
    re.IGNORECASE,
)


def _missing_env_vars(combined: str) -> list[str]:
    """Environment variables the output says are *missing*, not merely mentioned.

    The old pattern recorded any ``process.env.X`` anywhere in stdout/stderr, so
    a Node stack frame quoting ``url: process.env.ALCHEMY_MAINNET_URL`` reported
    a configured variable as missing. Require a failure context on the same
    line. (#3055)
    """
    out: list[str] = []
    for line in combined.splitlines():
        if not _ENV_MISSING_CTX_RE.search(line):
            continue
        for m in _ENV_REF_RE.finditer(line):
            var = m.group(1) or m.group(2)
            if var and var not in out:
                out.append(var)
    return out


def _parse_istanbul_table(text: str) -> list[tuple[str, float, float]]:
    """``(path, %stmts, %branch)`` rows from an istanbul/solidity-coverage table.

    The old loop filtered only ``-``-prefixed, empty, ``File`` and ``%``-bearing
    names, so the ``All files`` aggregate and every per-directory row landed in
    coverage.zeroCoverage as if they were contracts — and real file rows, which
    istanbul prints with only their basename, were stored without the directory
    prefix every downstream consumer matches on. (#2842)
    """
    rows: list[tuple[str, float, float]] = []
    current_dir = ""
    dir_indent = -1
    for line in text.splitlines():
        cells = line.split("|")
        if len(cells) < 6:
            continue
        offset = 1 if not cells[0].strip() else 0
        raw_name = cells[offset]
        name = raw_name.strip()
        indent = len(raw_name) - len(raw_name.lstrip())
        if (not name or name.startswith("-") or name == "File" or "%" in name
                or name.lower() == "all files"):
            continue
        if name.endswith("/"):
            current_dir, dir_indent = name, indent
            continue
        try:
            pct_stmts = float(cells[offset + 1].strip())
            pct_branch = float(cells[offset + 2].strip())
        except (ValueError, IndexError):
            continue
        path = f"{current_dir}{name}" if current_dir and indent > dir_indent else name
        rows.append((path, pct_stmts, pct_branch))
    return rows


def _hardhat_coverage(
    env: Environment, repo: Path, node_env: dict | None = None, where: str = "",
) -> str:
    _log("npx hardhat coverage")
    r = run(["npx", "hardhat", "coverage"], cwd=repo, timeout=900, env=node_env)

    combined = _combine(r)
    _note_failure(env, "npx hardhat coverage", r.returncode, r.stderr or "", where)

    for path, pct_stmts, pct_branch in _parse_istanbul_table(combined):
        if pct_stmts == 0.0:
            env.coverage.zeroCoverage.append(path)
        elif pct_branch < 20.0:
            env.coverage.lowBranchCoverage.append(path)

    return combined


# ── Soroban / Stellar helpers ───────────────────────────────────────────────

#: A real ``[workspace]`` table header — line-anchored, so neither a
#: ``[workspace.dependencies]`` section nor a commented-out header matches.
_WORKSPACE_RE = re.compile(r"(?m)^[ \t]*\[workspace\][ \t]*(?:#.*)?$")


def _find_soroban_workspace(repo: Path) -> Path:
    """The directory to run ``cargo build``/``cargo test`` from.

    The old loop returned the *first* ``rglob`` hit whose manifest mentioned
    ``soroban-sdk`` **or** ``[workspace]``, so on a repo with no root manifest
    (``contracts/token`` + ``contracts/pool``) the crate that got built and
    tested was whichever one ``os.scandir`` happened to return first — one
    machine's environment.json reported the token crate's results, another's
    the pool crate's, and the other crate was never built at all. Prefer a
    ``[workspace]`` manifest (building it builds every member, so no crate is
    dropped) and otherwise take the shallowest soroban crate, breaking ties
    lexicographically so the answer is the same everywhere. (#3103)
    """
    workspaces: list[Path] = []
    crates: list[Path] = []
    for cargo in _cargo_manifests(repo):
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        if _WORKSPACE_RE.search(text):
            workspaces.append(cargo.parent)
        elif "soroban-sdk" in text:
            crates.append(cargo.parent)

    def _depth(p: Path) -> tuple[int, str]:
        return (len(p.relative_to(repo).parts), str(p))

    for group in (workspaces, crates):
        if group:
            return min(group, key=_depth)
    return repo


def _soroban_build(env: Environment, repo: Path) -> str:
    """Build Soroban contracts via stellar contract build or cargo build."""
    ws = _find_soroban_workspace(repo)

    # Prefer `stellar contract build` when available
    if which("stellar"):
        _log("stellar contract build")
        r = run(["stellar", "contract", "build"], cwd=ws, timeout=600)
    else:
        _log("cargo build --target wasm32-unknown-unknown --release (stellar-cli not found)")
        r = run(
            ["cargo", "build", "--target", "wasm32-unknown-unknown", "--release"],
            cwd=ws, timeout=600,
        )

    stderr = r.stderr or ""
    env.buildSuccess = r.returncode == 0
    env.buildStatus = "ok" if env.buildSuccess else "failed"

    for line in stderr.splitlines():
        stripped = line.strip()
        if stripped and "warning" in stripped.lower():
            env.buildWarnings.append(redact(stripped))  # (#2834)

    if not env.buildSuccess:
        _log(f"build failed:\n{stderr}")

    return _combine(r)


def _extract_soroban_compiler_settings(env: Environment, repo: Path) -> None:
    """Extract Rust toolchain version used for compilation."""
    r = run(["rustc", "--version"], cwd=repo, timeout=10)
    if r.returncode == 0 and r.stdout:
        env.compilerVersions = [r.stdout.strip()]

    # Soroban doesn't use a Solidity optimizer. That used to be written as
    # `Optimizer(enabled=False, runs=0)`, which reads as "the optimizer was
    # measured and it is off" rather than "this field does not apply here".
    # (#3699)
    env.optimizer = None
    env.optimizerSource = "not-applicable-non-evm"
    # Same reasoning for viaIR, which is a Solidity codegen setting and does not
    # apply to a Rust/wasm target either. `False` read as "measured, and off".
    # (#3699, #3708)
    env.viaIR = None


def _soroban_test(env: Environment, repo: Path) -> str:
    """Run ``cargo test`` for Soroban projects."""
    ws = _find_soroban_workspace(repo)
    _log("cargo test")
    r = run(["cargo", "test"], cwd=ws, timeout=600)

    combined = _combine(r)
    _note_failure(env, "cargo test", r.returncode, r.stderr or "")

    # Parse Rust test output: "test result: ok. 42 passed; 0 failed; 0 ignored".
    # A cargo workspace reports one such line PER test binary, so always
    # accumulate across all of them — a single re.search counted only the first
    # binary and dropped the rest. (#924)
    for m_sub in re.finditer(
        r"test result:.*?(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored",
        combined,
    ):
        env.testResults.passed += int(m_sub.group(1))
        env.testResults.failed += int(m_sub.group(2))
        env.testResults.skipped += int(m_sub.group(3))

    # Collect individual failures: "test <name> ... FAILED"
    for m_fail in re.finditer(r"test\s+(\S+)\s+\.\.\.\s+FAILED", combined):
        env.testResults.brokenTests.append(redact(m_fail.group(1)))  # (#2834)

    # Mock detection over the target's own tests, not any "mock" substring in a
    # vendored crate's output. (#3048)
    if _mocks_own_tests(repo, combined) or "register_stellar_asset" in combined:
        env.testResults.mocksCriticalDeps = True

    return combined


def _soroban_coverage(env: Environment, repo: Path) -> str:
    """Run coverage for Soroban via cargo-tarpaulin if available."""
    ws = _find_soroban_workspace(repo)

    if not which("cargo-tarpaulin"):
        _log("cargo-tarpaulin not found, skipping Soroban coverage")
        env.notes += (
            "cargo-tarpaulin not found. Install: cargo install cargo-tarpaulin\n"
        )
        return ""

    _log("cargo tarpaulin")
    r = run(
        ["cargo", "tarpaulin", "--out", "Stdout", "--skip-clean"],
        cwd=ws, timeout=900,
    )

    combined = _combine(r)
    _note_failure(env, "cargo tarpaulin", r.returncode, r.stderr or "")

    # Parse tarpaulin output: "src/foo.rs: 0/20 lines, 0.00%"
    for m_line in re.finditer(
        r"([\w/.-]+\.rs):\s+\d+/\d+\s+lines?,?\s+([\d.]+)%", combined,
    ):
        fname = m_line.group(1)
        pct = float(m_line.group(2))
        if pct == 0.0:
            env.coverage.zeroCoverage.append(fname)
        elif pct < 20.0:
            env.coverage.lowBranchCoverage.append(fname)

    return combined


# ── 1.1.3 L2 / chain-specific behavior check ────────────────────────────────

# Chains whose VM does not implement PUSH0 — compiling for Shanghai+ and
# deploying here bricks the bytecode (docs 1.1.3). Names are normalised (lower,
# no separators) before lookup.
_NO_PUSH0_CHAINS = {"zksync", "zksyncera", "polygonzkevm", "zkevm"}
# EVM versions whose solc output includes the PUSH0 opcode (Shanghai onward).
_PUSH0_EVM_VERSIONS = {"shanghai", "cancun", "prague", "osaka"}

_BLOCK_PROP_RE = re.compile(
    r"block\.(number|timestamp|basefee|difficulty|prevrandao|chainid|gaslimit"
    r"|coinbase)"
)
_SEQUENCER_RE = re.compile(
    r"sequencer|isSequencerUp|sequencerUptimeFeed|SEQUENCER_GRACE", re.IGNORECASE
)
_HARDCODED_ADDR_RE = re.compile(r"0x[0-9a-fA-F]{40}\b")
_GAS_MODEL_RE = re.compile(
    r"gasleft\s*\(\s*\)|tx\.gasprice|\.call\s*\{[^}]*\bgas\s*:"
)


def _norm_chain(name: str) -> str:
    return name.lower().replace(" ", "").replace("-", "").replace("_", "")


def _foundry_evm_version(repo: Path) -> str:
    """Read the *active profile's* ``evm_version`` from foundry.toml.

    No forge subprocess, so it works offline and for hardhat-only repos. Parsed
    with ``tomllib`` and keyed on the active profile (``FOUNDRY_PROFILE``, else
    ``default``): the old regex took the first ``evm_version`` anywhere in the
    file, so a ``[profile.zksync] evm_version = "paris"`` block sitting above
    the default profile suppressed the PUSH0 verdict for a build that actually
    targets cancun — and the mirror case produced a false positive. Falls back
    to the regex only when the TOML does not parse. (#2760)
    """
    toml = repo / "foundry.toml"
    if not toml.is_file():
        return ""
    try:
        raw = toml.read_bytes()
    except OSError:
        return ""

    profile = os.environ.get("FOUNDRY_PROFILE", "").strip() or "default"
    try:
        data = tomllib.loads(raw.decode("utf-8", "replace"))
    except (tomllib.TOMLDecodeError, ValueError):
        data = None
    if isinstance(data, dict):
        profiles = data.get("profile")
        if isinstance(profiles, dict):
            for name in (profile, "default"):
                section = profiles.get(name)
                if isinstance(section, dict):
                    ver = section.get("evm_version")
                    if isinstance(ver, str) and ver:
                        return ver
        # A profile-less foundry.toml puts the keys at the top level.
        top = data.get("evm_version")
        return top if isinstance(top, str) else ""

    m = re.search(r'(?m)^\s*evm_version\s*=\s*["\']([^"\']+)["\']',
                  raw.decode("utf-8", "replace"))
    return m.group(1) if m else ""


#: EVM version names oldest-first. Used to reduce a project that compiles
#: several units to the *newest* target it builds for, which is the
#: risk-conservative answer for both questions this field is asked: whether the
#: deployed set can contain PUSH0, and whether post-Cancun opcodes (EIP-1153
#: transient storage) are even available to the code under review.
_EVM_VERSION_ORDER: tuple[str, ...] = (
    "homestead", "tangerinewhistle", "spuriousdragon", "byzantium",
    "constantinople", "petersburg", "istanbul", "berlin", "london", "paris",
    "shanghai", "cancun", "prague", "osaka",
)

_HARDHAT_EVM_VERSION_RE = re.compile(r"""evmVersion\s*:\s*["']([A-Za-z]+)["']""")


def _newest_evm_version(names: list[str]) -> str:
    """The newest recognised EVM version in *names* (first unknown wins)."""
    best = ""
    best_rank = -1
    for raw_name in names:
        name = raw_name.strip().lower()
        if not name:
            continue
        if name not in _EVM_VERSION_ORDER:
            # An unrecognised pin is still information; report it rather than
            # silently degrading to "unset", which reads as "not configured".
            if not best:
                best = raw_name.strip()
            continue
        rank = _EVM_VERSION_ORDER.index(name)
        if rank > best_rank:
            best, best_rank = name, rank
    return best


def _hardhat_evm_version(repo: Path) -> str:
    """The EVM version a Hardhat project compiles for, or ``""``.

    ``_chain_checks`` used to source ``chainChecks.evmVersion`` from
    ``foundry.toml`` alone, so on a Hardhat-only target the field was *always*
    the empty string no matter what the project pinned. A consumer cannot tell
    that apart from "the project pinned nothing", and the two lead opposite
    ways: a target compiling for cancun has EIP-1153 transient storage
    available (and `ReentrancyGuardTransient`, and TSTORE-based flags) while an
    unset field routes every transient-storage check to N/A.

    Prefers ``artifacts/build-info`` — what solc was actually handed — and falls
    back to the ``evmVersion:`` keys in ``hardhat.config.*``. The config is read
    with a regex on purpose: it is TypeScript, the compilers array is routinely
    behind a ``process.env.X ? [...] : [...]`` ternary, and both branches are
    builds this repo can produce, so reducing across all of them is correct.
    """
    found: list[str] = []

    build_info = repo / "artifacts" / "build-info"
    if build_info.is_dir():
        for bi_file in build_info_input_files(build_info)[:_MAX_BUILD_INFO_FILES]:
            try:
                data = json.loads(bi_file.read_text(errors="replace"))
            except (json.JSONDecodeError, OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            input_cfg = data.get("input")
            settings = input_cfg.get("settings") if isinstance(input_cfg, dict) else None
            ver = settings.get("evmVersion") if isinstance(settings, dict) else None
            if isinstance(ver, str) and ver:
                found.append(ver)
    if found:
        return _newest_evm_version(found)

    for ext in ("js", "ts", "cjs", "mjs"):
        cfg = repo / f"hardhat.config.{ext}"
        if not cfg.is_file():
            continue
        try:
            text = cfg.read_text(errors="replace")
        except OSError:
            continue
        found.extend(_HARDHAT_EVM_VERSION_RE.findall(text))
    return _newest_evm_version(found)


_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


#: ``solc = "0.8.30"`` / ``solc_version = "0.8.30"`` in a foundry.toml.
_SOLC_PIN_RE = r'(?m)^\s*solc(?:_version)?\s*=\s*["\']([^"\']+)["\']'

#: ``version: "0.8.30"`` in a hardhat.config compilers entry.
_HH_SOLC_VERSION_RE = r"""version\s*:\s*["\'](\d+\.\d+\.\d+)["\']"""


def _evm_version_across_roots(repo: Path) -> str:
    """The EVM version the target compiles for, over EVERY build root. (#3744)

    ``_chain_checks`` asked ``<repo>/foundry.toml`` and
    ``<repo>/artifacts/build-info`` and nothing else. On a workspace of sibling
    projects neither path exists, so ``chainChecks.evmVersion`` was the empty
    string for a target where all three members pin one explicitly — and an
    unset field routes every transient-storage / PUSH0 check to N/A, which is
    the opposite of what an explicit ``cancun`` pin means.

    Reduced with :func:`_newest_evm_version`, the same rule this module already
    applies across a multi-compiler Hardhat project's build-info files. Newest
    wins because the field gates *capability* questions: a workspace where one
    member targets cancun does have TSTORE in play.
    """
    from audit_core.build_roots import build_roots

    found: list[str] = []
    for root in build_roots(repo):
        ver = _foundry_evm_version(root) or _hardhat_evm_version(root)
        if ver:
            found.append(ver)
    return _newest_evm_version(found)


def _declared_compiler_versions(repo: Path, scope: dict) -> list[str]:
    """Compiler versions declared by config/pragmas — without building anything.

    ``env.compilerVersions`` is only ever populated inside the ``elif
    want_build:`` block, which is gated off by default, so on a default run
    ``_chain_checks`` had no compiler version to reason about and ``push0Risk``
    could essentially never fire — silently dropping the high-risk
    "compiler ↔ chain EVM version" boundary Phase 2 keys off. (#2764)
    """
    versions: list[str] = []

    def _add(v: str) -> None:
        m = _VERSION_RE.search(v)
        if m and m.group(0) not in versions:
            versions.append(m.group(0))

    # Every build root's config, not `<repo>/foundry.toml` alone. A workspace
    # whose members each pin a solc version reported NO declared compiler at
    # all, so `push0Risk` had no version to reason about and could not fire.
    # (#3744)
    from audit_core.build_roots import build_roots

    roots = build_roots(repo)

    for root in roots:
        toml = root / "foundry.toml"
        if not toml.is_file():
            continue
        try:
            text = toml.read_text(errors="replace")
        except OSError:
            continue
        for m in re.finditer(_SOLC_PIN_RE, text):
            _add(m.group(1))

    for root in roots:
        for ext in ("js", "ts", "cjs", "mjs"):
            cfg = root / f"hardhat.config.{ext}"
            if not cfg.is_file():
                continue
            try:
                text = cfg.read_text(errors="replace")
            except OSError:
                continue
            for m in re.finditer(_HH_SOLC_VERSION_RE, text):
                _add(m.group(1))


    # Fall back to the in-scope sources' own pragmas — the common case, since a
    # repo that does not pin `evm_version` or `solc_version` still declares a
    # floating range per file.
    for v in pragma_declared_versions(_evm_source_files(repo, scope)):
        _add(v)
    return versions


def pragma_versions_in(text: str) -> list[str]:
    """Concrete solc versions named by one source's ``pragma solidity`` line.

    Text-level so a caller that is ALREADY reading the file can harvest the
    pragma in its own pass — `surface_scan` reads each in-scope source exactly
    once and a second walk to answer this would break that contract. (#3697)
    """
    out: list[str] = []
    pragma = _PRAGMA_RE.search(text)
    if pragma:
        for candidate in _VERSION_RE.findall(pragma.group(1)):
            v = ".".join(candidate)
            if v not in out:
                out.append(v)
    return out


def pragma_declared_versions(files: Iterable[Path], limit: int = 400) -> list[str]:
    """Concrete solc versions named by the sources' own ``pragma solidity`` lines.

    Shared with `surface_scan`, which needs the same answer for a target that
    has NO build system at all — a staged snapshot of explorer-verified sources,
    where `fingerprint.compiler.versions` used to come out `[]` although every
    file states its pragma. Kept as one implementation so the two producers
    cannot drift. (#3697)

    These are *declared* bounds, not the version a build used: ``^0.8.0``
    yields ``0.8.0``, which is the floor of a range, so a caller must label
    where the answer came from rather than present it as a build setting.
    """
    versions: list[str] = []
    for f in list(files)[:limit]:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for v in pragma_versions_in(text):
            if v not in versions:
                versions.append(v)
    return versions


def _solc_emits_push0(versions: list[str]) -> bool:
    """solc >= 0.8.20 defaults to the shanghai target, which emits PUSH0."""
    for v in versions:
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", v)
        if m and tuple(int(x) for x in m.groups()) >= (0, 8, 20):
            return True
    return False


def _within(child: Path, parent: Path) -> bool:
    """True when *child* resolves to a path inside *parent* (blocks ``../``
    traversal and symlink escapes from an untrusted scope). (#1800)"""
    try:
        return child.resolve().is_relative_to(parent.resolve())
    except (OSError, ValueError):
        return False


def _evm_source_files(repo: Path, scope: dict) -> list[Path]:
    # `or []` rather than a `get` default: `dict.get`'s default only applies to
    # an *absent* key, so an explicit `"inScope": null` in a hand-written
    # scope.json used to raise TypeError. (#2768)
    in_scope = scope.get("inScope") or []
    if in_scope:
        # scope.inScope may be untrusted; keep every entry contained under repo
        # so an ``../../etc/hosts`` entry can't be read into the chain checks.
        # (#1800)
        out: list[Path] = []
        for f in in_scope:
            if not str(f).endswith(".sol"):
                continue
            cand = repo / f
            if _within(cand, repo) and cand.is_file():
                out.append(cand)
        return out
    # Every build root's source directories, not `<repo>/src` alone: on a
    # workspace of sibling projects this returned no files, so the pragma
    # fallback in `_declared_compiler_versions` had nothing to read and the
    # hardcoded-address / gas scan below ran over an empty list and reported
    # clean. (#3744)
    from audit_core.build_roots import build_roots

    files: list[Path] = []
    for root in build_roots(repo):
        for d in ("src", "contracts", "solidity", "protocol"):
            sub = root / d
            if sub.is_dir():
                files.extend(sub.rglob("*.sol"))
    return sorted(set(files))


def _chain_checks(env: Environment, repo: Path, scope: dict) -> None:
    """Populate env.chainChecks — the 1.1.3 L2/chain-specific checklist.

    Previously the field was never assigned, so Phase 2's L2/PUSH0/sequencer
    analysis (which reads chainChecks) was permanently empty. (#913)
    """
    cc = env.chainChecks
    chains = scope.get("chains") or []          # explicit null → [] (#2768)
    cc.targetChains = [
        c.get("name", "") if isinstance(c, dict) else str(c) for c in chains
    ]
    cc.targetChains = [c for c in cc.targetChains if c]

    # foundry.toml first (an explicit pin on the framework that owns the build),
    # then the Hardhat project's own configured/built evmVersion — which used to
    # have no reader at all, leaving the field empty on every Hardhat target.
    cc.evmVersion = _evm_version_across_roots(repo)

    # Declared (not built) compiler versions, so the PUSH0 verdict below works
    # on a default run where the untrusted-build block never executes. (#2764)
    if not env.compilerVersions:
        env.compilerVersions = _declared_compiler_versions(repo, scope)

    block_props: dict[str, int] = {}
    hardcoded: set[str] = set()
    gas_risks: list[str] = []
    for f in _evm_source_files(repo, scope):
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(f.relative_to(repo))
        except ValueError:
            rel = f.name
        for m in _BLOCK_PROP_RE.finditer(text):
            block_props[m.group(1)] = block_props.get(m.group(1), 0) + 1
        for m in _HARDCODED_ADDR_RE.finditer(text):
            hardcoded.add(m.group(0))
        if _SEQUENCER_RE.search(text):
            cc.sequencerAware = True
        if _GAS_MODEL_RE.search(text):
            gas_risks.append(f"{rel}: gas-dependent logic (gasleft/tx.gasprice/call gas:)")

    cc.blockPropertyUsage = [
        f"block.{k} ({v} site{'s' if v != 1 else ''})"
        for k, v in sorted(block_props.items())
    ]
    cc.hardcodedAddresses = sorted(hardcoded)[:50]
    cc.gasModelRisks = list(dict.fromkeys(gas_risks))

    # PUSH0 risk: compiling for a PUSH0-emitting EVM version while a target chain
    # lacks PUSH0.
    emits_push0 = (
        cc.evmVersion.lower() in _PUSH0_EVM_VERSIONS
        or (not cc.evmVersion and _solc_emits_push0(env.compilerVersions))
    )
    if emits_push0 and any(
        _norm_chain(c) in _NO_PUSH0_CHAINS for c in cc.targetChains
    ):
        cc.push0Risk = True


# ── untrusted-build safety ──────────────────────────────────────────────────
# Building/testing the target executes ITS build, test, and dependency scripts
# on this host — arbitrary code execution with the auditor's environment
# (`forge test`/`vm.ffi`, `npm` postinstall, `hardhat.config.js`, `build.rs`).
# The decision of whether that may happen, and under what isolation, lives in
# audit_core.untrusted so every phase that runs the target's code makes it the
# same way — p1 used to be one of only two callers, and p5 ran the same
# target's test suite without asking at all. (#1800, #3332)

# Variables a build toolchain genuinely needs. Everything else in os.environ
# (ETHERSCAN/GITHUB tokens, private RPC URLs, seed mnemonics, …) is withheld
# from the untrusted build. This narrowing predates the runner's own allowlist
# (child_env, #2878) and is now belt-and-braces for it: it still covers the
# steps that shell out through anything other than run(), and it is what forces
# FOUNDRY_FFI off for the whole build.
_ENV_KEEP = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "PWD", "TERM",
    "TMPDIR", "TMP", "TEMP", "TZ", "LANG", "LANGUAGE",
    # TLS trust stores so dependency downloads can verify certificates
    "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
    # toolchain install roots / caches (locations, not secrets)
    "FOUNDRY_DIR", "RUSTUP_HOME", "CARGO_HOME", "RUSTUP_TOOLCHAIN",
    "NVM_DIR", "FNM_DIR", "VOLTA_HOME", "NPM_CONFIG_PREFIX", "NODE_PATH",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    # proxy / ssh-agent so dependency fetch still works behind a corporate proxy
    # or for git+ssh deps when the operator has opted into the untrusted build;
    # these are connectivity locations (a socket path / proxy host), not keys.
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "SSH_AUTH_SOCK",
})
# Locale variables (LC_ALL, LC_CTYPE, …) are safe and affect tool output.
_ENV_KEEP_PREFIX = ("LC_",)


def _env_is_safe(name: str) -> bool:
    """Whether *name* survives the scrub into ``os.environ`` for the build block.

    Surviving the scrub is NOT the same as reaching a child. ``run()`` builds
    each child's environment by its own allowlist plus whatever that call
    *declares* (``env_passthrough``), so a fork endpoint kept here still reaches
    only the test steps that asked for it — ``forge build`` and
    ``npx hardhat compile`` never see it. That two-stage gate is what lets the
    fork credential be present for the suite without widening the #1800
    secret-scrubbing boundary for the build. (#3333)
    """
    return (
        name in _ENV_KEEP
        or name in FORK_ENV
        or name.startswith(_ENV_KEEP_PREFIX)
    )


@contextlib.contextmanager
def _scrubbed_environ(gate: BuildGate | None = None):
    """Temporarily narrow os.environ to a minimal, secret-free build environment
    (forge cheatcode FFI forced off, overriding any ``ffi = true`` in the
    target's foundry.toml), restoring the full environment afterwards. (#1800)

    When *gate* resolved to an isolated run this also raises the runner's
    sandbox policy for the duration, which is what actually confines the
    target's code: ``run()`` leaves isolation to :data:`runner.SANDBOX_VAR`
    unless a call asks for it, and that defaults to ``off`` — so before #3332
    the "gated" build ran with exactly the ambient authority the gate existed
    to withhold. Setting the policy here rather than passing ``sandbox=True``
    to each of the ten build/install/test helpers means every child the block
    spawns is covered, including ones added later. ``require`` (not ``auto``)
    because the gate already established a backend exists: if it disappears
    mid-run the tool must refuse, not silently fall back to running bare.
    """
    saved = dict(os.environ)
    minimal = {k: v for k, v in saved.items() if _env_is_safe(k)}
    minimal["FOUNDRY_FFI"] = "false"
    if gate is not None and gate.isolated:
        minimal[SANDBOX_VAR] = "require"
    try:
        os.environ.clear()
        os.environ.update(minimal)
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _node_version_key(entry: Path) -> tuple[int, int, int]:
    """Numeric sort key for a node install dir like ``v20.5.0`` so v20 outranks
    v8 — a lexicographic ``sorted`` ranked ``v8.17.0`` above ``v20.5.0`` and
    prepended a stale major to PATH. Non-version names sort last. (#1800)"""
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", entry.name)
    if not m:
        return (-1, -1, -1)
    a, b, c = (int(x) for x in m.groups())
    return (a, b, c)


def _node_manager_dirs() -> list[tuple[str, Path]]:
    """Candidate node-manager roots as ``(layout, directory)`` pairs.

    ``"versioned"`` roots hold one directory per installed node version, each
    with its own ``bin/`` (nvm, fnm); ``"flat"`` roots hold the shims directly
    (volta). Carrying the layout alongside the path is what lets
    :func:`_find_npx_bin` stop guessing it from the path text. (#3108)
    """
    nvm_dir = os.environ.get("NVM_DIR", "").strip()
    candidates: list[tuple[str, Path]] = [
        ("versioned", Path.home() / ".nvm" / "versions" / "node"),
    ]
    if nvm_dir:
        candidates.append(("versioned", Path(nvm_dir) / "versions" / "node"))
    candidates.append(("versioned", Path.home() / ".fnm" / "node-versions"))
    candidates.append(("flat", Path.home() / ".volta" / "bin"))
    return candidates


def _find_npx_bin() -> Path | None:
    """The bin directory of an ``npx`` a version manager installed off PATH.

    The branch used to be chosen by ``"volta" in str(node_mgr_dir)``, a
    substring test over the whole absolute path rather than over the candidate
    we actually knew to be volta's. An auditor whose home directory contains
    that substring (``/home/volta``) therefore sent the *nvm* candidate down
    the volta branch: it looked for ``~/.nvm/versions/node/npx``, which never
    exists, skipped the per-version scan entirely, and disabled hardhat with
    "npx not found on PATH" on a machine with a perfectly good nvm install.
    Dispatch on the candidate's declared layout instead. (#3108)
    """
    for layout, base in _node_manager_dirs():
        if not base.is_dir():
            continue
        if layout == "flat":
            if (base / "npx").exists():
                return base
            continue
        try:
            # Sort node versions numerically (v20 > v8), not lexically. (#1800)
            entries = sorted(base.iterdir(), key=_node_version_key, reverse=True)
        except OSError:
            continue
        for ver_dir in entries:
            bin_dir = ver_dir / "bin"
            if (bin_dir / "npx").exists():
                return bin_dir
    return None


def _path_env(bin_dir: Path | None) -> dict | None:
    """A per-call ``PATH`` override prepending *bin_dir*, or ``None``.

    Handed to ``run(..., env=…)`` so the discovered node install reaches the
    hardhat subprocesses *only*. The old code assigned
    ``os.environ["PATH"] = f"{bin_dir}:…"`` instead, which mutated the audit
    process's own PATH for every later phase in the same process and was never
    undone — ``_scrubbed_environ`` snapshots ``os.environ`` after the mutation,
    so its ``finally`` restores the mutated value too. (#3108)
    """
    if bin_dir is None:
        return None
    return {"PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}


# ── orchestration ───────────────────────────────────────────────────────────

def run_environment_setup(
    repo: Path,
    scope: dict,
    provenance: dict,
    *,
    output_dir: Path | None = None,
    skip_tests: bool = False,
    skip_coverage: bool = False,
) -> Environment:
    env = Environment()
    # Unmeasured until a build config or a compilation record says otherwise;
    # every writer below sets `optimizer` and `optimizerSource` together. (#3699)
    env.optimizerSource = "not-measured-no-build-config"

    # `(… or {})`: `dict.get`'s default only covers an absent key, so a
    # scope.json carrying `"target": null` used to abort the phase with an
    # AttributeError before any output was produced. (#2768)
    scope_framework = (scope.get("target") or {}).get("framework", "")
    env.framework = detect_framework(repo, scope_framework)
    _log(f"detected framework: {env.framework}")

    if env.framework == "unknown":
        env.notes = (
            "Could not detect build framework. "
            "Populate scope.json target.framework."
        )
        return env

    is_foundry = env.framework in ("foundry", "mixed")
    is_hardhat = env.framework in ("hardhat", "mixed")
    is_soroban = env.framework == "soroban"

    # prerequisite checks
    if is_foundry and not which("forge"):
        env.notes += (
            "forge not found on PATH. "
            "Install Foundry: curl -L https://foundry.paradigm.xyz | bash && foundryup\n"
        )
        is_foundry = False
    # bin dir of an npx a version manager keeps off PATH; handed to the hardhat
    # steps as a per-call env override rather than mutating os.environ. (#3108)
    node_bin: Path | None = None
    if is_hardhat and not which("npx"):
        # Try to find npx via nvm, fnm, or volta before giving up.
        node_bin = _find_npx_bin()
        if node_bin is not None:
            env.notes += f"npx found via node manager: {node_bin}\n"
        else:
            env.notes += "npx not found on PATH. Install Node.js.\n"
            is_hardhat = False
    if is_soroban and not which("cargo"):
        env.notes += (
            "cargo not found on PATH. "
            "Install Rust: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh\n"
        )
        is_soroban = False

    # Building/testing the target executes its (untrusted) build, test, and
    # dependency scripts on this host. Isolate them where the host can, refuse
    # where it cannot and the operator has not opted in, and either way run
    # every tool with a minimized/secret-free environment and forge FFI
    # disabled. Raw captures are redacted before they touch disk. (#1800, #3332)
    want_build = is_foundry or is_hardhat or is_soroban
    gate = untrusted_build_gate()
    if want_build:
        # Record the outcome either way. On the refused path this leads with the
        # disambiguation, because `buildSuccess` stays at its `False` default
        # having never invoked a compiler and both the artifact and render.py's
        # "**Build Success:** No" otherwise read as "this target does not
        # compile" — the same "empty ≠ clean" hazard `_note_failure` guards for
        # the test tallies. On the allowed path it records whether the target's
        # code was actually confined, since unsandboxed ≠ isolated. (#3111)
        env.notes += build_gate_note(
            gate,
            subject="build",
            consequence=(
                "buildSuccess=false below means no compiler was ever invoked, "
                "NOT that the target failed to compile; the test and coverage "
                "tallies are likewise UNKNOWN, not zero."
            ),
        )
    if want_build and not gate.allowed:
        # A build framework IS present here; the gate refused to run it. That is
        # a different "unmeasured" from having no build config at all, and the
        # operator can turn this one into a reading. (#3699)
        env.optimizerSource = "not-measured-build-not-attempted"
    # Where each EVM toolchain is actually invoked. `[repo]` for every layout
    # that carries its config at the root — i.e. unchanged for those — and the
    # config-bearing packages for a monorepo that does not. An EVM toolchain
    # with NO root at all was previously run at `repo` anyway, producing "no
    # config file found" and a `buildStatus: "failed"` that described the tool's
    # own misdirection as a defect in the target's source. (#3708)
    foundry_roots = _build_roots(repo, "foundry") if is_foundry else []
    hardhat_roots = _build_roots(repo, "hardhat") if is_hardhat else []
    for toolchain, roots in (("foundry", foundry_roots), ("hardhat", hardhat_roots)):
        if len(roots) > _MAX_BUILD_ROOTS:
            dropped = [_root_label(repo, r) for r in roots[_MAX_BUILD_ROOTS:]]
            env.notes += (
                f"{len(roots)} {toolchain} project roots found; only the first "
                f"{_MAX_BUILD_ROOTS} were built. Not built: "
                f"{', '.join(dropped)}.\n"
            )
            del roots[_MAX_BUILD_ROOTS:]

    # A detected toolchain with no config anywhere is UNMEASURABLE, not broken.
    # `detect_framework` reaches "hardhat" from a root `package.json` devDep
    # alone, which is exactly the Nx monorepo that has no root config, and
    # running the toolchain anyway is what manufactured the false failure.
    # Say so and do not invoke it. (#3708)
    if is_foundry and not foundry_roots:
        env.notes += (
            "Build not attempted for foundry: no foundry.toml at the repo root "
            "or in any project directory below it. buildStatus stays "
            "not-attempted; this says nothing about whether the target "
            "compiles.\n"
        )
        is_foundry = False
    if is_hardhat and not hardhat_roots:
        env.notes += (
            "Build not attempted for hardhat: no hardhat.config.{ts,js,cjs,mjs} "
            "at the repo root or in any project directory below it. buildStatus "
            "stays not-attempted; this says nothing about whether the target "
            "compiles.\n"
        )
        is_hardhat = False

    if want_build and gate.allowed and (is_foundry or is_hardhat or is_soroban):
        with _scrubbed_environ(gate):
            # Built inside the scrub so the override prepends to the *scrubbed*
            # PATH the child would otherwise inherit. (#3108)
            node_env = _path_env(node_bin)
            #: One entry per project root whose build config stated compile
            #: settings; collapsed into the artefact's single scalars below.
            readings: list[_BuildSettings] = []

            # install dependencies (npm lifecycle scripts suppressed)
            for root in foundry_roots:
                _foundry_install(env, root, output_dir)
            for root in _npm_install_roots(repo, hardhat_roots):
                _hardhat_install(env, root, output_dir, node_env)

            # build — track each toolchain's result so a mixed repo's
            # buildSuccess reflects ALL toolchains, not just the last, and a
            # monorepo's reflects ALL its packages, not just the last. (#1800)
            oks: list[bool] = []
            if is_soroban:
                save_raw(output_dir, "soroban-build",
                         redact(_soroban_build(env, repo)))
                oks.append(env.buildSuccess)
                _extract_soroban_compiler_settings(env, repo)
            for root in foundry_roots:
                save_raw(output_dir, _raw_name(repo, root, "forge-build"),
                         redact(_foundry_build(env, root)))
                oks.append(env.buildSuccess)
                _extract_foundry_compiler_settings(env, root, readings)
            for root in hardhat_roots:
                save_raw(output_dir, _raw_name(repo, root, "hardhat-compile"),
                         redact(_hardhat_build(env, root, node_env)))
                oks.append(env.buildSuccess)
                _extract_hardhat_compiler_settings(env, root, readings)
            if oks:
                env.buildSuccess = all(oks)
                # Reconcile the tri-state with the same all-toolchains rule the
                # bool uses, so the two can never disagree. (#3111, #3127)
                env.buildStatus = "ok" if env.buildSuccess else "failed"
            if foundry_roots or hardhat_roots:
                _reconcile_build_settings(env, repo, readings)

            # tests
            if not skip_tests:
                if is_soroban:
                    save_raw(output_dir, "cargo-test",
                             redact(_soroban_test(env, repo)))
                for root in foundry_roots:
                    save_raw(output_dir, _raw_name(repo, root, "forge-test"),
                             redact(_foundry_test(env, root,
                                                  _root_label(repo, root))))
                for root in hardhat_roots:
                    save_raw(output_dir, _raw_name(repo, root, "hardhat-test"),
                             redact(_hardhat_test(env, root, node_env,
                                                  _root_label(repo, root))))

            # coverage
            if not skip_coverage:
                if is_soroban:
                    save_raw(output_dir, "cargo-tarpaulin",
                             redact(_soroban_coverage(env, repo)))
                elif is_foundry:
                    for root in foundry_roots:
                        save_raw(
                            output_dir, _raw_name(repo, root, "forge-coverage"),
                            redact(_foundry_coverage(
                                env, root, _root_label(repo, root))),
                        )
                elif is_hardhat:
                    for root in hardhat_roots:
                        save_raw(
                            output_dir,
                            _raw_name(repo, root, "hardhat-coverage"),
                            redact(_hardhat_coverage(
                                env, root, node_env, _root_label(repo, root))),
                        )

    # submodule notes
    submodules = provenance.get("submodules") or []       # explicit null (#2768)
    if submodules:
        unpinned = [s["path"] for s in submodules
                    if isinstance(s, dict) and not s.get("verified") and "path" in s]
        if unpinned:
            env.notes += f"Unverified submodules: {', '.join(unpinned)}\n"

    gitmodules = repo / ".gitmodules"
    if gitmodules.exists() and not submodules:
        env.notes += (
            ".gitmodules present but provenance.json has no submodule entries.\n"
        )

    # 1.1.3 L2 / chain-specific behavior check (EVM only). (#913)
    if env.framework in ("foundry", "hardhat", "mixed"):
        _chain_checks(env, repo, scope)

    return env
