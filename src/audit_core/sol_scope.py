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


def excluded_segment(rel: Path) -> str:
    """The excluded path segment that rejects *rel*, or ``""``. (#2318, #3306)

    Public so a scanner outside `select_sol_sources` -- p9's operational
    readiness scan, which rglobbed straight into `contracts/node_modules/` and
    `contracts/lib/` -- honours the SAME exclusion rule rather than growing a
    third list. (#3461)
    """
    return _is_excluded_dir(rel)


def _is_excluded_dir(rel: Path) -> str:
    """The excluded path segment that rejects *rel*, or ``""``. (#2318, #3306)"""
    dirs = rel.parts[:-1]
    for seg in dirs:
        if seg.lower() in _EXCLUDED_SEGMENTS:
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
