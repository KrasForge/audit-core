"""In-scope Solidity source selection, shared by the p5 source scanners.

``mutation_testing`` and ``gas_dos_testing`` each carried a byte-identical copy
of this filter, and both matched the exclusion list as an **unanchored,
case-sensitive substring of the whole relative path**. That over-matches in one
direction and under-matches in the other (#2318):

- ``src/latest/Vault.sol`` contains ``"test/"``, ``src/mylib/Math.sol`` contains
  ``"lib/"``, and ``src/protest/Governor.sol`` contains ``"test"`` — all three
  are real, in-scope protocol sources, and all three were silently dropped;
- ``src/Mocks/Bad.sol`` does *not* contain the lowercase ``"mock"``, so a
  capitalised mock directory was scanned as if it were protocol code.

Neither direction was ever recorded, so ``filesAnalyzed`` under-reported and the
mutation / DoS plans covered the wrong set with no indication anything had been
dropped. Matching whole **path segments** (case-insensitively) fixes both, and
:func:`select_sol_sources` returns the exclusions alongside the kept files so a
caller can surface them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

#: Directory names that are never protocol source. Matched as a whole path
#: segment, case-insensitively — never as a bare substring. (#2318)
_EXCLUDED_SEGMENTS = frozenset({
    "test", "tests", "node_modules", "mock", "mocks",
    "script", "scripts", "out", "cache", "forge-std",
})

#: ``lib`` / ``libs`` mean "vendored dependencies" only as a **top-level**
#: directory (Foundry's dependency root). Matching them at any depth dropped the
#: target's own sources whenever it keeps libraries in ``contracts/lib/`` — a
#: common Solidity layout. On Connext NXTP that is 3 of the 6 in-scope files
#: (``LibAsset``/``LibERC20``/``LibUtils``), so every consumer of this selector
#: analysed half the contract and reported no exclusion. The ``scope.inScope``
#: override (#3301) papered over this only when the auditor had already noticed
#: and listed them. (#3306)
_ROOT_ONLY_EXCLUDED = frozenset({"lib", "libs"})

#: Trees the *pipeline itself* writes ``.sol`` into. Unlike the segments above
#: these are never protocol source under any scoping, so an explicit
#: ``scope.inScope`` entry must not resurrect them: p1 flattens every in-scope
#: source under ``audit-output/…/flattened/`` and p5's ``scribble_arm`` writes an
#: instrumented copy under ``scribble/``, both of which then matched an inScope
#: entry by substring and were re-scanned as if they were the originals —
#: double-reporting every finding against a path that is not the audited file.
#: (#3306)
_GENERATED_SEGMENTS = frozenset({
    "audit-output", "scribble", "forge-doc", "artifacts", "typechain",
    "typechain-types", "coverage", "broadcast",
    # Tool scratch trees. `certora_prep` runs earlier in the same phase and
    # leaves `.certora_internal/<run>/.certora_sources/{.pre,.post}_autofinders.N/
    # contracts/*.sol` — full copies of the target's source that nothing
    # compiles. `mutation_test` then planned 213 of 264 mutants (81%) inside
    # them, and every one of the 60 it executed was in that scratch: the
    # path-ordered sampler never reached a real `contracts/*.sol`. No mutant in
    # an uncompiled copy can ever be killed, so the run reported
    # `mutationScore: 0.0` — the single most alarming thing a mutation report
    # can say — as an artefact. The real score over the in-scope mutants was
    # 49%. (#3424)
    "crytic-export", "corpus", "echidna-corpus", "medusa-corpus", "forge-out",
})

#: Any dot-prefixed directory is tool scratch or VCS metadata, never protocol
#: source. Stated as a rule rather than a list so the next tool that writes a
#: `.something/` copy of the target cannot reintroduce this. (#3424)
def _is_dot_dir(segment: str) -> bool:
    return segment.startswith(".") and segment not in (".", "..")


def claimed_segments(scope: dict | None) -> frozenset[str]:
    """Directory segments an explicit ``scope.inScope`` path actually traverses.

    An engagement that names ``gost/test/swivel/Swivel.sol`` in ``inScope`` has
    stated, in writing, that ``test`` is a source directory on THIS target. That
    statement must outrank a directory-name guess, and until #3514 it did not
    reach the analyzer-flag path at all: :func:`analyzer_exclude_dirs` took no
    arguments, so it could not consult the scope even in principle. Phase 3 on
    that target produced 864 findings, 863 of them anchored to the
    `make`-generated `build/` duplicate the same scope.json lists as
    `outOfScope`, and **zero** from any of the 64 `*_scan` detectors. Staged to a
    directory with no `test` segment, the identical detectors yielded 1874
    findings and 1019 confirmed leads, including the target's Critical.

    Only :data:`_EXCLUDED_SEGMENTS` can be claimed. The pipeline's own generated
    trees stay unconditional: #3306 established that an inScope entry must never
    resurrect audit-core's own output, which matches an inScope prefix by
    substring and would otherwise be re-scanned as if it were the original.
    (#3514)
    """
    if not scope:
        return frozenset()
    claimed: set[str] = set()
    for entry in (scope.get("inScope") or []):
        text = str(entry or "").strip().replace("\\", "/")
        if not text:
            continue
        parts = Path(text).parts
        # A trailing bare directory ("gost/test/") is a claim about that
        # directory too, so only drop the last part when it looks like a file.
        segments = parts[:-1] if Path(text).suffix else parts
        claimed.update(s.lower() for s in segments)
    return frozenset(claimed & _EXCLUDED_SEGMENTS)


def excluded_segment(rel: Path, claimed: frozenset[str] = frozenset()) -> str:
    """The excluded path segment that rejects *rel*, or ``""``. (#2318, #3306)

    Public so a scanner outside `select_sol_sources` -- p9's operational
    readiness scan, which rglobbed straight into `contracts/node_modules/` and
    `contracts/lib/` -- honours the SAME exclusion rule rather than growing a
    third list. (#3461)

    Covers the pipeline-generated trees and dot-directories too, so it is the
    WHOLE rule `select_sol_sources` applies and not the directory-name half.
    The gap mattered: p3's `custom_pattern_matching` re-scanned p1's own
    flattened `.sol` copies under `audit-output/` and produced 708 duplicate
    findings -- 21% of the phase's raw output -- anchored to paths that do not
    exist in the repository. 556 of them came from one 7-line import-only shim,
    because flattening had inlined the whole Balancer Vault into it. (#3478)
    """
    for seg in rel.parts[:-1]:
        if seg.lower() in _GENERATED_SEGMENTS or _is_dot_dir(seg):
            return seg
    return _is_excluded_dir(rel, claimed)


def analyzer_exclude_dirs(scope: dict | None = None) -> list[str]:
    """Directory names to hand a whole-tree analyzer as an exclusion. (#3479)

    Derived from the same sets :func:`select_sol_sources` applies, so slither's
    ``--filter-paths``, semgrep's ``--exclude`` and aderyn's exclusion stop
    being three hand-maintained lists with three different holes. They had
    exactly that: slither filtered the mocks but not ``node_modules`` (185
    findings), aderyn filtered nothing (60), semgrep filtered nothing (70 in
    ``lib/forge-std``).

    ``lib``/``libs`` are deliberately **absent**. They exclude only at the repo
    root (Foundry's dependency root), and a bare name passed to ``--exclude``
    matches at any depth -- which would drop a target's own
    ``contracts/lib/LibAsset.sol``, the regression #3306 exists to prevent. The
    flags are a cheap, safe over-approximation; :func:`out_of_scope_finding`
    applies the exact rule afterwards, where the full path is in hand.

    The dot-directories are named explicitly: the rule they follow is "any
    segment starting with a dot", which a ``--exclude <name>`` flag cannot
    express, so the common ones are listed and the rest are caught by the
    post-filter.

    *scope* is the engagement's ``scope.json``. A segment an ``inScope`` path
    actually traverses is not an exclusion on this target: this function used to
    take no arguments, so slither's ``--filter-paths`` was handed ``test`` on a
    project whose audited contracts live under ``test/`` and analysed 0
    contracts. See :func:`claimed_segments`. (#3514)
    """
    segments = _EXCLUDED_SEGMENTS | _GENERATED_SEGMENTS | _ANALYZER_DOT_DIRS
    return sorted(segments - claimed_segments(scope))


#: Dot-directories worth naming in an analyzer's exclusion flag. `_is_dot_dir`
#: states the general rule, but a flag takes names, not predicates.
_ANALYZER_DOT_DIRS = frozenset({
    ".git", ".github", ".certora_internal", ".venv", ".tox", ".mypy_cache",
})


def out_of_scope_finding(path: str, scope: dict | None = None) -> str:
    """Why a finding at *path* is not about the target, or ``""``. (#3478, #3479)

    The post-filter every analyzer's output passes through. The 64 native
    `*_scan` detectors route through :func:`select_sol_sources` and were exactly
    clean; the wrapped external analyzers each carry their own ad-hoc filtering
    -- or none -- and contributed 461 findings from vendored dependencies,
    out-of-scope mocks and the auditor's own forge-std harness. The per-tool
    split was the tell: not one missing filter but N independently-maintained
    ones, each with different holes (slither filtered mocks but not
    `node_modules`; aderyn and semgrep filtered nothing).

    Takes a bare path so it can be applied to a finding whose repo root is no
    longer in hand -- which is the situation at the artefact write, the one
    place every producer passes through.

    Only findings that claim to be about **source** are filtered. An
    engagement-level finding is deliberately anchored at the artefact that
    evidences it (`process_defect_scan` points its readiness rows at
    `audit-output/p0_scoping/intake.json`, #3290) so that every row carries a
    non-empty `file` and answers "where did this claim come from?". Those live
    under `audit-output/` by construction and are not contamination -- dropping
    them would delete real findings to fix a reporting problem.

    *scope* lets an explicit ``inScope`` entry win over the directory-name
    guess, the same precedence :func:`analyzer_exclude_dirs` applies. Without it
    this filter dropped 85 in-scope findings as "test" while retaining 863 on
    the explicitly out-of-scope generated tree. (#3514)
    """
    text = str(path or "").strip()
    if not text:
        return ""
    # Absolute or relative, POSIX or Windows: only the segments matter.
    normalised = text.replace("\\", "/")
    rel = Path(normalised)
    if rel.is_absolute():
        rel = Path(*rel.parts[1:])
    if rel.suffix.lower() not in _SOURCE_SUFFIXES:
        return ""
    # The engagement's own exclusion, applied before the heuristic and before
    # the inScope override. It used to be applied nowhere here at all, so 863
    # findings anchored to a generated `build/` tree that scope.json lists in
    # `outOfScope` survived the filter while in-scope findings were dropped by
    # the directory-name guess. The engagement is the authority in both
    # directions. (#3514)
    for entry in ((scope or {}).get("outOfScope") or []):
        needle = str(entry or "").strip().replace("\\", "/")
        if needle and needle in normalised:
            return f"listed in scope.outOfScope ('{needle}')"
    return excluded_segment(rel, claimed_segments(scope))


#: Extensions a finding about *code* carries. Anything else is an artefact
#: reference: engagement-level provenance, not a claim about a contract.
_SOURCE_SUFFIXES = frozenset({
    ".sol", ".vy", ".yul", ".rs", ".cairo", ".move", ".fc", ".tact", ".sw",
    ".ak", ".huff",
})


def _is_excluded_dir(rel: Path, claimed: frozenset[str] = frozenset()) -> str:
    """The excluded path segment that rejects *rel*, or ``""``. (#2318, #3306)

    *claimed* is the set of segments an explicit ``scope.inScope`` entry
    traverses; those are not exclusions on this target. (#3514)
    """
    dirs = rel.parts[:-1]
    for seg in dirs:
        if seg.lower() in _EXCLUDED_SEGMENTS and seg.lower() not in claimed:
            return seg
    if dirs and dirs[0].lower() in _ROOT_ONLY_EXCLUDED:
        return dirs[0]
    # A *nested* `lib/` is the target's own library folder when it holds sources
    # directly (`contracts/lib/LibAsset.sol`), but a vendored dependency root
    # when it holds packages (`contracts/lib/openzeppelin-contracts/contracts/
    # governance/Governor.sol`). Anchoring `lib` to the repo root alone fixed
    # the first case and broke the second, pulling OpenZeppelin's governance
    # loops in as target source. Depth past the `lib` segment is the
    # discriminator: a file sitting directly under it is ours, anything deeper
    # is inside a package. (#3306)
    for i, seg in enumerate(dirs):
        if seg.lower() in _ROOT_ONLY_EXCLUDED and i < len(dirs) - 1:
            return f"{seg}/{dirs[i + 1]}"
    return ""


@dataclass
class SolSelection:
    """The kept sources plus why each excluded one was dropped. (#2318)"""

    files: list[str] = field(default_factory=list)
    #: ``{relative path: reason}`` for every candidate that was not kept.
    excluded: dict[str, str] = field(default_factory=dict)

    @property
    def excluded_by_directory(self) -> list[str]:
        return sorted(p for p, r in self.excluded.items() if r.startswith("directory"))


def select_sol_sources(repo: Path, scope: dict | None) -> SolSelection:
    """In-scope ``.sol`` files under *repo*, relative, with the drops recorded."""
    scope = scope or {}
    in_scope: list[str] = scope.get("inScope") or []
    out_scope: list[str] = scope.get("outOfScope") or []
    sel = SolSelection()
    for p in sorted(repo.rglob("*.sol")):
        rel_path = p.relative_to(repo)
        rel = str(rel_path)
        # An explicit ``scope.inScope`` entry is the auditor's own judgement and
        # outranks the directory-name heuristic. Protocols do ship real,
        # in-scope source under a directory literally named ``lib`` (Tracer's
        # ``contracts/lib/Lib*.sol`` math libraries) or ``test``; the heuristic
        # used to win, so those files were dropped from every consumer of this
        # selector — skeleton, scan_all, the p5 scanners — while scope.json said
        # they were in scope and nothing surfaced the contradiction. (#3301)
        # The pipeline's own output is excluded unconditionally — before the
        # inScope override, which otherwise resurrects the generated copies of
        # the very files it names. (#3306)
        gen = next(
            (s for s in rel_path.parts[:-1]
             if s.lower() in _GENERATED_SEGMENTS or _is_dot_dir(s)),
            "",
        )
        if gen:
            sel.excluded[rel] = f"pipeline-generated tree '{gen}'"
            continue
        explicit = bool(in_scope) and any(s in rel for s in in_scope)
        seg = "" if explicit else _is_excluded_dir(rel_path)
        if seg:
            sel.excluded[rel] = f"directory segment '{seg}'"
            continue
        if out_scope and any(o in rel for o in out_scope):
            sel.excluded[rel] = "listed in scope.outOfScope"
            continue
        if in_scope and not any(s in rel for s in in_scope):
            sel.excluded[rel] = "not listed in scope.inScope"
            continue
        sel.files.append(rel)
    sel.files.sort()
    return sel


def in_scope_sol_files(repo: Path, scope: dict | None) -> list[str]:
    """Just the kept files — the drop-in shape the p5 scanners used. (#2318)"""
    return select_sol_sources(repo, scope).files
