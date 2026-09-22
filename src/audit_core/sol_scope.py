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

import re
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
    # Through the shared needle reader, so an annotated entry
    # ("gost/test/swivel/Swivel.sol -- the sponsor's canonical tree") claims
    # `test` here exactly as a bare one does. (#3723)
    for text in scope_path_needles(scope.get("inScope")):
        parts = Path(text).parts
        # A trailing bare directory ("gost/test/") is a claim about that
        # directory too, so only drop the last part when it looks like a file.
        segments = parts[:-1] if Path(text).suffix else parts
        claimed.update(s.lower() for s in segments)
    return frozenset(claimed & _EXCLUDED_SEGMENTS)


def generated_segment(rel: Path) -> str:
    """The pipeline-generated / dot segment in *rel*, or ``""``.

    Unconditional by construction: this is the one exclusion an ``inScope``
    entry may never override, because audit-core's own flattened copies match
    an inScope entry by prefix and would be re-scanned as the originals.
    (#3306, #3424)
    """
    for seg in rel.parts[:-1]:
        if seg.lower() in _GENERATED_SEGMENTS or _is_dot_dir(seg):
            return seg
    return ""


def explicitly_in_scope(rel_posix: str, scope: dict | None) -> bool:
    """Whether the engagement NAMED this exact path in ``scope.inScope``.

    The engagement speaking about one path outranks any directory-name guess
    about it -- and only about it. :func:`claimed_segments` states the same
    precedence over a segment NAME, which is the coarser of the two: a name can
    only be claimed if it is in :data:`_EXCLUDED_SEGMENTS`, so the two
    ``lib``/``libs`` rules in :func:`_is_excluded_dir` were unreachable by any
    override and were the only exclusions in this module an engagement could not
    answer. On a target whose verified-source unpack preserved a remapping
    layout, ``contracts/Fountain/lib/nft-staking-module/`` is first-party code
    and scope.json listed all 5 of its files in ``inScope``; the nested-package
    heuristic dropped every one, including the NFT-custody base contract of a
    deployed staking contract.

    :func:`select_sol_sources` had this per-path override from the start and was
    correct throughout; :func:`out_of_scope_finding` was given the segment-name
    form instead, so the two disagreed on exactly the nested-``lib`` case while
    #3723's docstring said they "are now one rule [...] by construction". One
    function now answers for both. Matching a path is inherently as narrow as
    the evidence: the engagement named that package, so that package is claimed
    and the 292 vendored OpenZeppelin files beside it -- which it did not name
    -- stay excluded. (#3306, #3514, #3723)
    """
    needles = scope_path_needles((scope or {}).get("inScope"))
    return bool(needles) and any(
        path_matches_scope_entry(n, rel_posix) for n in needles)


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
    return generated_segment(rel) or _is_excluded_dir(rel, claimed)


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


def scope_path_needles(entries: object) -> list[str]:
    """The path each ``scope.inScope`` / ``outOfScope`` entry actually names.

    An engagement writes its scope for a human, so an entry routinely carries
    its rationale inline::

        "contracts/flux.sol -- FluxToken, the Ethereum L1 counterpart; not one
         of the 3 in-scope Arbitrum addresses"

    Every matcher tested the WHOLE entry as a substring of the path, which is
    backwards: that string is never a substring of ``contracts/flux.sol``, so an
    exclusion written the normal way matched nothing at all. On the reported run
    all 8 outOfScope entries were annotated, 5 of them naming a real file, and
    the filter dropped 0 findings while 67 of 174 (38%) were about the excluded
    contracts.

    Only the entry's leading path token is taken -- deliberately not a blanket
    loosening. A prose entry ("inlined OpenZeppelin / ERC-777 library code --
    the program excludes imported contracts") yields ``inlined``, which matches
    no path segment, rather than every path containing one of its words.
    (#3723)
    """
    out: list[str] = []
    if not isinstance(entries, (list, tuple)):
        return out
    for entry in entries:
        token = _leading_path_token(entry)
        if token and token not in out:
            out.append(token)
    return out


def _leading_path_token(entry: object) -> str:
    """The single path token an entry opens with, or ``""``.

    Split out of :func:`scope_path_needles` so :func:`scope_excepts_path` can
    ask which entry a path was excluded BY without a second copy of the
    extraction rule. (#3839)
    """
    text = str(entry or "").strip().replace("\\", "/")
    if not text:
        return ""
    # " -- " is the annotation separator the scope questionnaire emits; the
    # first whitespace-delimited token covers the other forms
    # ("contracts/market.sol (DatamineTimRewards) -- pragma ^0.8.0 ...").
    head = text.split(" -- ", 1)[0].split()
    token = head[0] if head else ""
    while token.startswith("./"):
        token = token[2:]
    return token.strip("/")


#: The one annotation on an exclusion entry that changes WHAT IT EXCLUDES,
#: rather than explaining it: ``"vendor/spv/ (except ValidateSPV.sol and
#: BTCUtils.sol, which are linked into the deployed Bridge)"``. Anchored on the
#: literal word ``except`` so every other parenthetical an engagement writes
#: ("contracts/market.sol (DatamineTimRewards)") keeps being pure annotation.
_EXCEPT_CLAUSE = re.compile(r"\(\s*except\b([^)]*)\)", re.IGNORECASE)


def _entry_exceptions(entry: str) -> list[str]:
    """The files an ``(except A and B, …)`` clause names, or ``[]``.

    Only tokens that carry a *source* suffix count. The clause is prose around
    the filenames ("…, which are linked into the deployed Bridge"), and a bare
    word from it must never re-include anything -- the same discipline
    :func:`names_a_path` applies to the needle. (#3839)
    """
    out: list[str] = []
    for m in _EXCEPT_CLAUSE.finditer(entry):
        for raw in re.split(r"[\s,;]+", m.group(1)):
            tok = raw.strip("\"'`.,;:()[]").replace("\\", "/").strip("/")
            dot = tok.rfind(".")
            if dot != -1 and tok[dot:].lower() in _SOURCE_SUFFIXES:
                out.append(tok)
    return out


def scope_excepts_path(entries: object, path: str) -> bool:
    """Whether an ``outOfScope`` entry excepts *path* back INTO scope. (#3839)

    #3723 made an annotated exclusion enforceable by reducing the entry to its
    leading path token, and in doing so threw away the half of the annotation
    that is not commentary. An engagement that scopes out a vendored tree but
    keeps two of its files -- ``"system-contracts/lib/bitcoin-spv/ (except
    ValidateSPV.sol and BTCUtils.sol, which are linked into the deployed
    Bridge)"`` -- had the whole tree excluded, including the two files it says
    are in scope and that ``inScope`` lists individually. Those two are the
    Bitcoin SPV proof parsers linked into the deployed Bridge: they were
    invisible to :func:`select_sol_sources` (so no scanner read them), any
    finding about them was dropped by :func:`out_of_scope_finding`, and
    ``scope_guard`` reported the engagement's own ``inScope`` entries as scope
    VIOLATIONS.

    The exception is paired with its own entry -- a file is re-included only by
    the exclusion that would otherwise drop it -- so ``(except Token.sol)`` on
    one vendored tree does not resurrect a same-named file under another.
    """
    if not isinstance(entries, (list, tuple)):
        return False
    for entry in entries:
        text = str(entry or "").strip().replace("\\", "/")
        if "except" not in text.lower():
            continue
        needle = _leading_path_token(text)
        if needle and not path_matches_scope_entry(needle, path):
            continue
        if any(path_matches_scope_entry(t, path) for t in _entry_exceptions(text)):
            return True
    return False


def names_a_path(needle: str) -> bool:
    """Whether a scope needle is specific enough to exclude ON. (#3723)

    "not listed in scope.inScope" deletes everything the list does not name, so
    it may only fire off a list that names paths. An engagement that writes its
    inScope as prose ("all contracts in the repo") yields the needle ``all``,
    and treating that as the whole scope would drop every finding on the target
    -- trading a leak for a blackout. A needle carrying a directory separator or
    a source suffix is a path; a bare word is not, and merely fails to switch
    the rule on (it still MATCHES, so a mixed list keeps working).
    """
    text = str(needle or "")
    if "/" in text:
        return True
    dot = text.rfind(".")
    return dot != -1 and text[dot:].lower() in _SOURCE_SUFFIXES



def scope_names_paths(entries: object) -> bool:
    """Retain a directory's trailing slash as evidence it names a path.

    Matching normalizes ``src/`` to ``src``. Classification must happen before
    that normalization or an explicit directory allowlist becomes prose.
    """
    if not isinstance(entries, (list, tuple)):
        return False
    return any(names_a_path(str(entry).strip().replace("\\", "/").split()[0])
               for entry in entries if str(entry or "").strip())

def path_matches_scope_entry(needle: str, path: str) -> bool:
    """Whether *path* IS *needle*, or lies under it -- on segment boundaries.

    The unanchored substring test these lists used matches ``test`` inside
    ``contracts/latest.sol``; anchoring to segments is what lets an entry be
    matched without reintroducing the #2318 over-match. Both directions are
    accepted because the two paths can be rooted differently: a container's
    sub-project reports a finding at ``contracts/A.sol`` while the scope entry
    reads ``code/proj/contracts/A.sol``, and they are the same file. (#3723)
    """
    n = str(needle or "").strip("/").lower()
    p = str(path or "").strip("/").lower()
    if not n or not p:
        return False
    if n == p:
        return True
    return p.endswith("/" + n) or n.endswith("/" + p) or f"/{n}/" in f"/{p}/"


def out_of_scope_finding(path: str, scope: dict | None = None) -> str:
    """Why a finding at *path* is not about the target, or ``""``. (#3478, #3479)

    The post-filter every analyzer's output passes through. The wrapped external
    analyzers each carry their own ad-hoc filtering -- or none -- and
    contributed 461 findings from vendored dependencies, out-of-scope mocks and
    the auditor's own forge-std harness. The per-tool split was the tell: not
    one missing filter but N independently-maintained ones, each with different
    holes (slither filtered mocks but not `node_modules`; aderyn and semgrep
    filtered nothing).

    This used to claim the 64 native `*_scan` detectors "route through
    :func:`select_sol_sources` and were exactly clean". They do not route
    through it at all: they reach the corpus through
    `fork_delta.gather_sources`, which enumerates `src/` + `contracts/` under a
    directory-name heuristic and, until #3723, was never handed the engagement
    scope. On the reported run they contributed 67 of 174 findings (38%) about
    contracts the same scope.json excludes. The false claim is why nobody looked
    -- so it is corrected here rather than deleted. (#3723)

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
    rel_posix = rel.as_posix()
    out_entries = (scope or {}).get("outOfScope")
    for needle in scope_path_needles(out_entries):
        if (path_matches_scope_entry(needle, rel_posix)
                and not scope_excepts_path(out_entries, rel_posix)):
            return f"listed in scope.outOfScope ('{needle}')"
    generated = generated_segment(rel)
    if generated:
        return generated
    # The engagement naming this exact path outranks the directory-name guess
    # about it, which is the precedence `select_sol_sources` already applied and
    # this filter did not. The segment-NAME claim stays as the coarser rule for
    # a path the engagement did not name individually. (#3306, #3514)
    if not explicitly_in_scope(rel_posix, scope):
        segment = _is_excluded_dir(rel, claimed_segments(scope))
        if segment:
            return segment
    # The last rule :func:`select_sol_sources` applies and this filter did not:
    # a file the engagement did not list is not under audit, wherever it sits.
    # Without it a sibling in the SAME directory as the in-scope contracts --
    # `contracts/flux.sol` beside `contracts/fluxL2.sol` -- was invisible to
    # every check here, since neither the outOfScope test nor the directory-name
    # guess can see it. The two functions are now one rule, so the set this
    # drops and the set `select_sol_sources` refuses to read agree by
    # construction. Applied only when the engagement actually named a path: a
    # scope whose `inScope` is prose ("all contracts in the repo") yields no
    # needles, and dropping everything would be worse than the leak. (#3723)
    in_scope = scope_path_needles((scope or {}).get("inScope"))
    if (scope_names_paths((scope or {}).get("inScope"))
            and not any(path_matches_scope_entry(n, rel_posix) for n in in_scope)):
        return "not listed in scope.inScope"
    return ""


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

    def empty_selection_note(self, zero_result: str) -> str:
        """Why a pass saw NO source at all, or ``""`` when it saw some. (#3698)

        An empty selection and an empty result are the same ``0`` in every
        headline a reader looks at. A pass whose scope needles miss the tree's
        layout — ``scope.inScope`` naming ``contracts/*.sol`` against a harness
        that restructured its sources under ``src/`` — excludes every candidate
        and then reports "0 candidate mutants" / "0 hotspots", which presents as
        a clean pass rather than as "I could not see any of your files". The
        reason survives only inside ``excludedFiles``, which the summary layers
        never carry. *zero_result* is the caller's own name for its empty
        result, so the note says which number not to believe.
        """
        if self.files or not self.excluded:
            return ""
        tally: dict[str, int] = {}
        for reason in self.excluded.values():
            tally[reason] = tally.get(reason, 0) + 1
        why = "; ".join(f"{n} {reason}" for reason, n in sorted(tally.items()))
        return (
            f"SAW NO IN-SCOPE SOLIDITY: all {len(self.excluded)} candidate .sol "
            f"file(s) under the target were excluded ({why}). {zero_result} "
            f"because no file was read, NOT because the target is clean. Check "
            f"that scope.inScope matches this tree's layout."
        )


def select_sol_sources(repo: Path, scope: dict | None) -> SolSelection:
    """In-scope ``.sol`` files under *repo*, relative, with the drops recorded."""
    scope = scope or {}
    # One reader, one matcher, shared with :func:`out_of_scope_finding`: the
    # selector's rule and the finding filter's rule were written twice and
    # disagreed, and only the selector had the "not listed in inScope" case.
    # (#3723)
    out_scope: list[str] = scope_path_needles(scope.get("outOfScope"))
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
        gen = generated_segment(rel_path)
        if gen:
            sel.excluded[rel] = f"pipeline-generated tree '{gen}'"
            continue
        rel_posix = rel_path.as_posix()
        explicit = explicitly_in_scope(rel_posix, scope)
        seg = "" if explicit else _is_excluded_dir(rel_path)
        if seg:
            sel.excluded[rel] = f"directory segment '{seg}'"
            continue
        # …unless the exclusion excepts this file back in ("lib/bitcoin-spv/
        # (except BTCUtils.sol …)"), which is a statement about scope and not
        # annotation. (#3839)
        if (out_scope
                and any(path_matches_scope_entry(o, rel_posix) for o in out_scope)
                and not scope_excepts_path(scope.get("outOfScope"), rel_posix)):
            sel.excluded[rel] = "listed in scope.outOfScope"
            continue
        if scope_names_paths(scope.get("inScope")) and not explicit:
            sel.excluded[rel] = "not listed in scope.inScope"
            continue
        sel.files.append(rel)
    sel.files.sort()
    return sel


def in_scope_sol_files(repo: Path, scope: dict | None) -> list[str]:
    """Just the kept files — the drop-in shape the p5 scanners used. (#2318)"""
    return select_sol_sources(repo, scope).files


def review_scope_reason(entry: dict, scope: dict | None) -> str:
    """Apply the source predicate to paths carried by any review-queue intake.

    Semantic-only labels have no file to judge; do not invent an exclusion.
    Producers must retain source paths when they have them.
    """
    if not scope or not (scope.get("inScope") or scope.get("outOfScope")):
        return ""
    for key in ("file", "path", "sourcePath", "entryPoint", "target"):
        value = str(entry.get(key) or "")
        match = re.search(r"([\w@./-]+\.sol)(?=$|[:#\s])", value)
        if match:
            reason = out_of_scope_finding(match.group(1), scope)
            if reason:
                return reason
    return ""


def rebase_scope_to_repo(scope: dict | None, repo: Path) -> dict:
    """Re-root a scope authored for a CONTAINER repo onto the sub-repo *repo*.

    A multi-root engagement (three independent Foundry roots under one clone)
    has ONE ``scope.json``, whose paths are rooted at the container:
    ``accounts-v2/src/Factory.sol``. The build-dependent tools must then be run
    per root, so the same scope reaches a producer whose ``repo`` IS
    ``accounts-v2/`` and whose paths therefore read ``src/Factory.sol``. Every
    prefix test in the phase (``rel.startswith(entry)``) is false for every
    entry and every file, so the producer scanned zero sources and reported
    zero findings -- ``integration-packs-scan`` claimed 0 integrations on a
    target that composes with Uniswap V3/V4, Aerodrome, Slipstream, Stargate,
    Chainlink and CoW, and the empty artifact is indistinguishable from a
    genuinely clean one. (#3742)

    Only the container segment is stripped, and only when it cannot mean
    anything else:

    - the entry's FIRST segment must equal ``repo.name`` -- a suffix match
      against the whole list would let ``lending-v2/src/Foo.sol`` admit
      ``accounts-v2``'s unrelated ``src/Foo.sol``, which is a false inclusion
      across sibling roots and is exactly what this must not do;
    - ``repo`` must not itself contain a directory of that name, or
      ``contracts/`` inside ``.../contracts`` would be re-rooted away from the
      files it names.

    Entries belonging to the OTHER roots are kept verbatim: they match nothing
    under this repo, which is the correct answer for them. Idempotent, so a
    runner may rebase and still hand the rebased scope to a sub-scan that
    rebases again.
    """
    if not isinstance(scope, dict):
        return {}
    name = repo.name
    if not name or (repo / name).is_dir():
        return scope

    prefix = name + "/"
    rebased: dict[str, list] = {}
    changed = False
    for key in ("inScope", "outOfScope"):
        raw = scope.get(key)
        if not isinstance(raw, list):
            continue
        entries: list = []
        for s in raw:
            posix = s.replace("\\", "/") if isinstance(s, str) else s
            if isinstance(posix, str) and posix.startswith(prefix):
                entries.append(posix[len(prefix):])
                changed = True
            else:
                entries.append(s)
        rebased[key] = entries

    if not changed:
        return scope
    out = dict(scope)
    out.update(rebased)
    return out
