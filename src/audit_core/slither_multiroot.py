"""Run one slither invocation across EVERY Solidity project root. (#3774)

``slither .`` asks crytic-compile to treat the working directory as one
compilation unit. Every wrapper in this repo used to spell that as a single
call with ``cwd=repo``, which encodes two assumptions that a staged
multi-project engagement breaks at once:

1. **that the repo root is a project root.** A block explorer's "download
   source" export has no build manifest anywhere — ``Vault/contracts/*.sol``
   beside ``Vault/@openzeppelin/**``, one such tree per deployed contract — so
   crytic-compile finds no build system, produces an EMPTY compilation unit and
   slither prints ``. analyzed (0 contracts)``. The wrapper then saved that as
   its raw output and returned an empty result, which every downstream reader
   takes for "the printer had nothing to say".
2. **that there is only one of them.** The reported target holds 26 independent
   Solidity projects under ``contracts/``, each with its own vendored
   ``@openzeppelin/`` at its own version. They do not share an import
   namespace, so no single cwd can serve them.

``standard_static_analyzers`` (#3729), ``mythril_analysis`` (#3729),
``smtchecker`` (#3729) and ``taint_datalog`` (#3732) each grew their own copy of
the answer. This module is that answer factored out once, so the twelve
remaining call sites across p1/p3/p4 become a few lines each instead of a
fifth, sixth and seventh hand-rolled implementation that drifts apart.

The answer has two halves and BOTH are load-bearing on a manifest-less target:

* **per root** — run the invocation once from each project root
  (:func:`~audit_core.phases.p3_automated_triage.standard_static_analyzers._find_solidity_project_roots`).
* **per file within a root that compiled nothing** — naming a source explicitly
  gives crytic-compile the one thing it was missing (#3701). Without this half
  a per-root sweep on this target still analyses zero contracts, because no
  root compiles as a whole project either.

Coverage is *reported*, never assumed: :attr:`SlitherSweep.coverageLimitation`
names how many roots produced output and which did not, so a partial sweep can
never be read as a clean one — which is the failure this whole family of
defects consists of.
"""

from __future__ import annotations

import shutil
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.runner import (
    log,
    run,
    slither_compile_flags,
    stale_cache_retry_argv,
    which,
)

__all__ = [
    "DotCollector",
    "SlitherSweep",
    "SlitherUnit",
    "solidity_project_roots",
    "sweep_slither",
]


def _log(msg: str) -> None:
    log("slither-multiroot", msg)


#: How many sources the per-file fallback compiles across the whole sweep. The
#: fallback only fires for a root with no build system, which is small by
#: construction; the cap stops a pathological tree from turning a one-minute
#: pass into an hour. Shared round-robin across the blank roots so one large
#: tree cannot consume it before a later one is reached — the failure that left
#: 21 of 26 roots untouched in #3732.
PER_FILE_LIMIT = 60

#: Wall-clock ceiling for one sweep. Deliberately generous: a cap tight enough
#: to bite is a cap that trades a visible crash for an invisible coverage
#: collapse, which is how a 323-finding / 17-root smtcheck pass silently became
#: 0 findings / 2 roots while still reporting ``status: ok``. Whatever the
#: deadline does cut is NAMED in ``coverageLimitation`` rather than dropped.
SWEEP_BUDGET_SECONDS = 1800


@dataclass(frozen=True)
class SlitherUnit:
    """One slither invocation: the compilation unit, and what it said."""

    #: Directory the invocation ran from — a project root, never the repo
    #: unless the repo is itself the only root.
    root: Path
    #: *root* as the repo names it (``.`` for the repo itself).
    label: str
    #: What was handed to slither: ``.`` for a whole-project run, or the
    #: root-relative path of a single source for a per-file run.
    target: str
    returncode: int | None
    stdout: str
    stderr: str
    #: How many contracts slither's own log says it analysed.
    analysedContracts: int
    #: The ``--json`` document, when the sweep asked for one. Empty otherwise.
    jsonText: str = ""

    @property
    def text(self) -> str:
        """Both streams, the way every raw-sidecar caller concatenates them."""
        return (self.stdout or "") + "\n" + (self.stderr or "")

    @property
    def perFile(self) -> bool:
        """Whether this unit is a per-file fallback rather than a project run."""
        return self.target != "."

    @staticmethod
    def dot_dir(root: Path, target: str) -> Path:
        """:attr:`dotDir` for a unit that has not been run yet.

        The DOT collectors need this BEFORE the invocation, to snapshot the
        directory; taking the snapshot afterwards counts the files slither just
        wrote as pre-existing and collects nothing.
        """
        return root if target == "." else (root / target).parent

    @property
    def dotDir(self) -> Path:
        """Where a DOT printer writes for THIS unit.

        slither prefixes the files it writes with the target it was given, so a
        whole-project run (``slither .``) drops them in the cwd while a
        per-file run drops them beside the source
        (``contracts/access/Governable.sol.Governable.call-graph.dot``). A
        collector that only watches the root therefore sees nothing from the
        per-file half and reports "produced no .dot files" — with the files
        left behind in the target tree, where the next run's snapshot treats
        them as pre-existing and drops them for good. (#3774)
        """
        return SlitherUnit.dot_dir(self.root, self.target)

    def anchor(self, path: str) -> str:
        """Re-express a unit-relative *path* as repo-relative. Pure.

        slither reports ``filename_relative`` against the directory it ran
        from. Once that is one of 26 project roots rather than the repo,
        ``contracts/core/Vault.sol`` names a DIFFERENT file in each of them and
        every downstream consumer — the scope filter, the dedup key, the
        reviewer opening the file — resolves it against the repo. Anchoring is
        what keeps those from colliding. (#3774)
        """
        if not path or self.label == ".":
            return path
        return f"{self.label}/{path}"


@dataclass
class DotCollector:
    """Reclaim the ``.dot`` files ONE sweep's units wrote into the target tree.

    A slither DOT printer (``call-graph``, ``inheritance-graph``, ``cfg``) does
    not write to stdout: it writes files, into the directory the invocation ran
    from — which for a sweep is a PROJECT ROOT INSIDE THE AUDITED REPO. A caller
    that runs such a printer and only keeps ``sweep.text()`` therefore leaves
    its whole real output behind in the evidence it is auditing. Measured on a
    three-repo target: 194 untracked ``*.call-graph.dot`` across the three
    working trees and none in audit-output, which is enough to make
    ``git status`` useless and to pollute the diff that the p9 remediation
    tools and ``review_diff`` are scoped by. The audit must not mutate the
    target. (#3789, #3812)

    Hook it into :func:`sweep_slither` as ``before_unit=`` / ``on_unit=`` and
    call :meth:`move_into` afterwards. Ownership is decided by ``(path ->
    mtime)`` rather than by a set-difference of directory listings: slither
    writes DETERMINISTIC names and overwrites them in place, so a dot left by
    an earlier interrupted run already occupies the name the printer is about
    to write and a set-difference classifies it as pre-existing forever — never
    collected and never disposed of, an absorbing state where one leaked dot
    can never be reclaimed. A file is ours when it is new OR when this run
    rewrote it; a checked-in ``.dot`` the printer never touched keeps its mtime
    and is left strictly alone.
    """

    repo: Path
    #: Per directory, the (path -> mtime_ns) known before this sweep touched it.
    _seen: dict[Path, dict[Path, int]] = field(default_factory=dict)
    #: Every dot this sweep wrote, in collection order.
    produced: list[Path] = field(default_factory=list)

    @staticmethod
    def _mtimes(where: Path) -> dict[Path, int]:
        stamps: dict[Path, int] = {}
        for f in where.glob("*.dot"):
            try:
                stamps[f] = f.stat().st_mtime_ns
            except OSError:
                continue
        return stamps

    def before_unit(self, root: Path, target: str) -> None:
        """Snapshot a unit's dot directory BEFORE slither runs in it.

        Not *root*: a per-file unit writes beside the source it was given, not
        into the cwd. And before the run, or the files slither is about to
        write count as pre-existing and nothing is ever collected. (#3774)
        """
        where = SlitherUnit.dot_dir(Path(root), target)
        self._seen.setdefault(where, self._mtimes(where))

    def on_unit(self, unit: SlitherUnit) -> None:
        """Collect what this unit wrote, while its cwd is still the live one."""
        where = unit.dotDir
        known = self._seen.setdefault(where, self._mtimes(where))
        for f, stamp in sorted(self._mtimes(where).items()):
            if known.get(f) != stamp:
                self.produced.append(f)
            known[f] = stamp

    def dots(self) -> list[Path]:
        """The collected dots, deduplicated and ordered."""
        return sorted(set(self.produced))

    @property
    def repoLabel(self) -> str:
        """The audited tree's own directory name, for the destination path.

        Resolved, because ``Path(".").name`` is the empty string and a caller
        that passes a relative repo would otherwise file every dot at the top
        of the destination — the collision this prefix exists to prevent.
        """
        return Path(self.repo).resolve().name or "repo"

    def move_into(self, dest_dir: Path | None) -> int:
        """MOVE the collected dots out of the target tree and into *dest_dir*.

        #955's remedy for "slither's dots linger in the audited repo" was to
        DELETE them, which honours the no-write-into-evidence rule by throwing
        away output the audit paid to produce. Moving satisfies both halves:
        the audited tree is left as it was found, and the graphs reach the
        deliverable. Never raises — disposal must not fail a phase whose
        analysis already succeeded.

        Each dot is filed under ``<repo name>/<its path relative to repo>``,
        never flattened to a basename, because ``all_contracts.call-graph.dot``
        is the name EVERY compilation unit writes. The repo-relative half
        separates the roots of one multi-root sweep; the repo-name half
        separates repeated invocations, which is how a target with no unified
        ``foundry.toml`` is actually audited — the tool run once per build root
        with one shared output directory, where three runs would otherwise
        overwrite each other's graph and the last one would look like the whole
        engagement.

        With no *dest_dir* the dots are DELETED instead, because a caller
        running without an output directory writes no artefacts anywhere and
        leaving them would be pollution with nothing gained. Either way the
        audited tree ends up as it was found, which is the invariant that
        matters and the one a conditional "keep them where they are" would
        break for exactly the runs nobody inspects.
        """
        kept = 0
        for f in self.dots():
            if dest_dir is None:
                try:
                    f.unlink()
                except OSError:
                    pass
                continue
            try:
                rel = f.relative_to(self.repo)
            except ValueError:
                rel = Path(f.name)
            dest = dest_dir / self.repoLabel / rel
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(f), str(dest))
            except OSError:
                continue
            kept += 1
        return kept


@dataclass
class SlitherSweep:
    """Every unit one logical slither invocation turned into, plus coverage."""

    units: list[SlitherUnit] = field(default_factory=list)
    #: EVERY invocation, including the ones that produced nothing. ``units``
    #: alone loses the reason a root failed — the stderr a caller has to put in
    #: its ``error`` field, without which a dead analyzer's zero findings enter
    #: the artefact with nothing to explain them (#3311).
    attempts: list[SlitherUnit] = field(default_factory=list)
    #: Every project root the sweep set out to cover.
    roots: list[str] = field(default_factory=list)
    #: Roots whose whole-project run produced output.
    projectRoots: list[str] = field(default_factory=list)
    #: Roots that compiled nothing as a project and fell back to per-file.
    fallbackRoots: list[str] = field(default_factory=list)
    #: Roots the sweep never reached (deadline) or that produced nothing at all.
    uncoveredRoots: list[str] = field(default_factory=list)
    #: How many sources the per-file half was asked to compile, and could have.
    perFileAnalysed: int = 0
    perFileAttempted: int = 0
    perFileTotal: int = 0
    #: Empty when every root produced output as a whole project.
    coverageLimitation: str = ""

    @property
    def produced(self) -> bool:
        """Whether ANY unit produced output. False means an honest zero."""
        return bool(self.projectRoots or self.perFileAnalysed)

    @property
    def worstAttempt(self) -> SlitherUnit | None:
        """The attempt whose exit code should drive a caller's run status.

        A failure on any root must not be masked by a later clean one, so the
        first errored attempt wins; otherwise the last. Mirrors
        ``standard_static_analyzers._worst_result`` (#1654).
        """
        worst: SlitherUnit | None = None
        for unit in self.attempts:
            if worst is not None and worst.returncode not in (0, None):
                break
            worst = unit
        return worst

    def text(self, *, headers: bool = True) -> str:
        """Every unit's output, concatenated.

        *headers* prefixes each unit with the root and target it came from —
        without it a reader of the merged sidecar cannot tell which of 26 trees
        a table describes, and ``Contract Vault`` exists in several of them.
        """
        parts: list[str] = []
        for unit in self.units:
            if headers:
                parts.append(f"=== slither: {unit.label} :: {unit.target} ===")
            parts.append(unit.text)
        return "\n".join(parts)


def solidity_project_roots(repo: Path) -> list[Path]:
    """Every independent Solidity project root under *repo*, shallowest first.

    Thin re-export so a caller does not have to reach into a p3 module's
    private name (and so the p1/p4 callers do not import a 5000-line analyzer
    module for one function's sake at module-import time).
    """
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        _find_solidity_project_roots,
    )

    return _find_solidity_project_roots(Path(repo)) or [Path(repo)]


def _root_label(repo: Path, root: Path) -> str:
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        _root_label as impl,
    )

    return impl(repo, root)


def _analysed_contracts(result: object) -> int:
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        _analysed_contracts as impl,
    )

    return impl(result)


def _solcs_select_args(source: Path) -> list[str]:
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        slither_solcs_select_args,
    )

    return slither_solcs_select_args(source)


def _first_party_first(rels: list[Path]) -> list[Path]:
    """Protocol sources ahead of vendored ones, order otherwise preserved.

    The per-file budget is finite, so what it is spent on decides what the
    sweep can see. Spending it on stock OpenZeppelin under
    ``<root>/@openzeppelin/`` while the audited contract goes uncompiled is the
    shape that made #3732's graph hold ``Address.*`` and nothing else.
    """
    vendored = ("lib", "node_modules", "third_party", "vendor")

    def is_vendored(rel: Path) -> bool:
        return any(
            part in vendored or part.startswith("@") for part in rel.parts[:-1]
        )

    return [r for r in rels if not is_vendored(r)] + [
        r for r in rels if is_vendored(r)
    ]


def _source_paths(repo: Path, root: Path, scope: dict | None = None) -> list[Path]:
    """The root's own in-scope sources, root-relative.

    *scope* is only consulted when the root IS the repo: its ``inScope`` entries
    are repo-relative, so matching them against a root-relative path silently
    drops every explicitly-scoped file. The ``_SKIP_DIRS`` exclusions inside
    :func:`iter_source_paths` apply either way, which is what keeps ``test/``
    and ``node_modules/`` out.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import iter_source_paths

    return _first_party_first(
        list(iter_source_paths(root, scope if root == repo else None))
    )


def sweep_slither(
    repo: Path,
    args: Sequence[str],
    *,
    timeout: int = 300,
    per_file: bool = True,
    per_file_limit: int = PER_FILE_LIMIT,
    per_file_args: Sequence[str] | None = None,
    json_raw_name: str | None = None,
    budget_seconds: int = SWEEP_BUDGET_SECONDS,
    scope: dict | None = None,
    output_dir: Path | None = None,
    produced: Callable[[SlitherUnit], bool] | None = None,
    before_unit: Callable[[Path, str], None] | None = None,
    on_unit: Callable[[SlitherUnit], None] | None = None,
) -> SlitherSweep:
    """Run ``slither <target> <args>`` once per project root under *repo*.

    *args* are the flags after the target (``["--print", "modifiers",
    "--no-fail"]``). ``--skip-clean`` / ``--ignore-compile`` are appended per
    root by :func:`slither_compile_flags`, which is asked about *that root*
    rather than about *repo*: the build-artifact freshness it decides on
    belongs to the project being compiled, and asking the repo about it is how
    one tree's stale ``out/`` came to govern another tree's compile.

    *produced* decides whether a unit yielded anything, defaulting to "slither
    says it analysed at least one contract". A printer that writes ``.dot``
    files into the cwd rather than to stdout passes its own predicate, and
    collects those files from *on_unit*, which is called right after each
    invocation while that cwd is still the one slither wrote into.

    *per_file* runs the #3701 fallback for roots whose whole-project run
    produced nothing. It is on by default because on a manifest-less export
    NOTHING compiles without it; pass ``per_file=False`` for an invocation
    whose per-file form would be meaningless (a whole-project inheritance
    graph, say).

    A single-root repo with a working build config runs exactly one
    ``slither .`` from that root, which is what every one of these call sites
    did before.
    """
    repo = Path(repo)
    sweep = SlitherSweep()
    if not which("slither"):
        sweep.coverageLimitation = "slither is not on PATH, so nothing was analysed"
        return sweep

    decided = produced or (lambda unit: unit.analysedContracts > 0)
    deadline = time.monotonic() + budget_seconds
    roots = solidity_project_roots(repo)
    sweep.roots = [_root_label(repo, r) for r in roots]
    if len(roots) > 1:
        _log(f"{len(roots)} Solidity project roots, running once per root")

    blank: list[Path] = []
    skipped: list[str] = []
    for root in roots:
        label = _root_label(repo, root)
        if time.monotonic() >= deadline:
            skipped.append(label)
            continue
        if before_unit is not None:
            before_unit(root, ".")
        unit = _invoke(
            repo, root, ".", list(args), timeout=timeout,
            json_raw_name=json_raw_name, output_dir=output_dir,
            fan_out=len(roots) > 1,
        )
        if on_unit is not None:
            on_unit(unit)
        sweep.attempts.append(unit)
        if decided(unit):
            sweep.units.append(unit)
            sweep.projectRoots.append(label)
        else:
            blank.append(root)

    if per_file and blank:
        _run_per_file(
            repo, blank, list(per_file_args if per_file_args is not None else args),
            sweep, timeout=timeout, limit=per_file_limit, deadline=deadline,
            scope=scope, decided=decided, before_unit=before_unit,
            on_unit=on_unit, json_raw_name=json_raw_name,
            output_dir=output_dir,
        )

    covered = set(sweep.projectRoots) | set(sweep.fallbackRoots)
    sweep.uncoveredRoots = [r for r in sweep.roots if r not in covered]
    sweep.coverageLimitation = _coverage_note(sweep, skipped)
    return sweep


def _invoke(
    repo: Path, root: Path, target: str, args: list[str], *, timeout: int,
    json_raw_name: str | None = None, output_dir: Path | None = None,
    fan_out: bool = False,
) -> SlitherUnit:
    """One ``slither`` invocation from *root*, captured as a :class:`SlitherUnit`."""
    extra = slither_compile_flags(root) if target == "." else _solcs_select_args(
        root / target
    )
    cmd = ["slither", target, *args, *extra]
    json_text = ""
    if json_raw_name is None:
        result = run(cmd, cwd=root, timeout=timeout)
        # The one-shot poisoned-cache recovery `run_slither_json` has had since
        # #3474 — the `else` branch below goes through it and this one did not,
        # so a printer sweep lost exactly the roots the detector sweep
        # recovered, on the same tree in the same run. (#3776)
        retry = stale_cache_retry_argv(cmd, root, result)
        if retry is not None:
            result = run(retry, cwd=root, timeout=timeout)
            cmd = retry
    else:
        # The JSON document goes to a FILE, not to ``-``: under ``--json -``
        # slither folds its own diagnostics into the payload, so a crash before
        # the document exists leaves both streams empty. (#3311)
        from audit_core.runner import run_slither_json

        # A single-root repo keeps the raw capture under the name it has
        # always had, so `_run_meta`'s pointer at it still resolves and a
        # reader looking for `raw/slither-custom-<det>.txt` still finds it.
        # Only a sweep that fanned out needs the per-unit suffix. (#3774)
        name = json_raw_name
        if fan_out:
            label = _root_label(repo, root).replace("/", "-")
            stem = Path(target).name if target != "." else "project"
            name = f"{json_raw_name}-{label}-{stem}"
        result, json_text = run_slither_json(
            cmd, root, output_dir=output_dir, raw_name=name, timeout=timeout,
        )
    return SlitherUnit(
        root=root,
        label=_root_label(repo, root),
        target=target,
        returncode=result.returncode,
        stdout=result.stdout or "",
        stderr=result.stderr or "",
        analysedContracts=_analysed_contracts(result),
        jsonText=json_text or "",
    )


def _run_per_file(
    repo: Path,
    blank: list[Path],
    args: list[str],
    sweep: SlitherSweep,
    *,
    timeout: int,
    limit: int,
    deadline: float,
    scope: dict | None,
    decided: Callable[[SlitherUnit], bool],
    before_unit: Callable[[Path, str], None] | None,
    on_unit: Callable[[SlitherUnit], None] | None,
    json_raw_name: str | None = None,
    output_dir: Path | None = None,
) -> None:
    """The #3701 per-file fallback, over the roots that compiled nothing.

    The budget is shared round-robin across *blank*, so a root late in path
    order is still reached: spending the whole budget on the first tree is what
    made #3732 report a graph of stock library code.
    """
    per_root = [_source_paths(repo, root, scope) for root in blank]
    sweep.perFileTotal = sum(len(r) for r in per_root)
    queued: list[tuple[Path, Path]] = []
    for i in range(max((len(r) for r in per_root), default=0)):
        for root, rels in zip(blank, per_root, strict=True):
            if i < len(rels):
                queued.append((root, rels[i]))
    capped = queued[:limit]
    if not capped:
        return
    _log(
        f"{len(blank)} root(s) compiled nothing as a project, "
        f"falling back to {len(capped)} per-file unit(s)"
    )
    reached: set[str] = set()
    for root, rel in capped:
        if time.monotonic() >= deadline:
            break
        sweep.perFileAttempted += 1
        if before_unit is not None:
            before_unit(root, rel.as_posix())
        unit = _invoke(
            repo, root, rel.as_posix(), args, timeout=timeout,
            json_raw_name=json_raw_name, output_dir=output_dir, fan_out=True,
        )
        if on_unit is not None:
            on_unit(unit)
        sweep.attempts.append(unit)
        if not decided(unit):
            continue
        sweep.perFileAnalysed += 1
        sweep.units.append(unit)
        reached.add(_root_label(repo, root))
    sweep.fallbackRoots = [
        label for label in sweep.roots
        if label in reached and label not in sweep.projectRoots
    ]


def _coverage_note(sweep: SlitherSweep, skipped: list[str]) -> str:
    """What this sweep did NOT cover, in the words a reader needs. Pure.

    Empty only when every root produced output as a whole project — the one
    case where "no finding" and "no coverage" cannot be confused.
    """
    total = len(sweep.roots)
    # Empty only when every root compiled as a whole project and none was
    # missed — the one case where "no finding" and "no coverage" cannot be
    # confused, and the only case where a caller may say nothing.
    if not sweep.uncoveredRoots and not sweep.fallbackRoots and not skipped:
        return ""
    parts: list[str] = []
    covered = len(sweep.projectRoots) + len(sweep.fallbackRoots)
    parts.append(
        f"{covered} of {total} Solidity project root(s) were analysed"
    )
    if sweep.fallbackRoots:
        parts.append(
            f"{len(sweep.fallbackRoots)} of them compiled nothing as a whole "
            f"project, so their sources were analysed individually and "
            f"cross-file inheritance is NOT modelled there "
            f"({', '.join(sweep.fallbackRoots[:8])})"
        )
    if sweep.perFileTotal > sweep.perFileAttempted and sweep.perFileAttempted:
        parts.append(
            f"the per-file fallback compiled {sweep.perFileAnalysed} of the "
            f"{sweep.perFileAttempted} source(s) it attempted, out of "
            f"{sweep.perFileTotal} in those roots, so that part is INCOMPLETE"
        )
    if sweep.uncoveredRoots:
        parts.append(
            f"no analysis ran over {', '.join(sweep.uncoveredRoots[:8])}"
            + ("…" if len(sweep.uncoveredRoots) > 8 else "")
            + ", which is UNKNOWN rather than clean"
        )
    if skipped:
        parts.append(
            f"the sweep's wall-clock budget ran out before "
            f"{', '.join(skipped[:8])}"
        )
    return ". ".join(parts)
