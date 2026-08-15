"""One write-time check: no artifact may point at an excluded path. (#3521)

Three issues filed from one engagement are the same mistake in three modules:

- ``scope_recon`` selected the generated ``build/`` duplicate and excluded every
  audited file (#3498),
- Phase 3 kept 863 findings on that duplicate and dropped the in-scope ones
  (#3514),
- ``review_workspace`` anchored its whole attack checklist to it, and
  ``prepare_finding_proposals`` then inherited the anchors — **40 of 40 tasks**
  addressed to paths that do not survive the target's own ``make clean`` and
  that no sponsor or judge can resolve (#3521).

Each was fixed in its own module. This is the check that catches the *next* one:
it runs where every producer passes through — the artifact write — and reports
any string in the payload that names a path the engagement listed in
``scope.outOfScope``.

**Reports, never drops.** A finding anchored to the wrong path is a wiring bug,
and deleting it to fix the wiring would turn a visible defect into a silent
loss of coverage — the failure mode this whole class of issue is about. The
violations are recorded on the artifact under ``scopeViolations`` so the run
carries the evidence, and a reader (or ``validate``) can act on it.

**Only the engagement's own exclusion counts.** The directory-name heuristic is
deliberately not applied here: it is a guess, and #3514 established that an
explicit ``inScope`` entry outranks it. ``outOfScope`` is a statement, so a path
matching one is wrong wherever it appears.
"""

from __future__ import annotations

from audit_core.sol_scope import _SOURCE_SUFFIXES, scope_path_needles

__all__ = ["SCOPE_VIOLATIONS_KEY", "out_of_scope_references", "stamp_scope_violations"]

#: Where the violations land on the artifact.
SCOPE_VIOLATIONS_KEY = "scopeViolations"

#: Keys whose value IS the exclusion list, in whatever artifact mirrors it.
#: Walking into one reports every entry against the glob it was derived from:
#: `intake` copies `scope.outOfScope` into `questionnaire.outOfScope[]`, and the
#: guard then flagged all 20 entries as violations of themselves, which is 20
#: guaranteed false positives on any repo with a `node_modules/` exclusion. A
#: violation is an IN-SCOPE artifact pointing at an excluded path; the exclusion
#: list is the declaration, not a breach of it. The tell was the `at:` field —
#: the location of a real violation can never be the out-of-scope list. (#3551)
_EXCLUSION_LIST_KEYS = frozenset({
    "outOfScope", "out_of_scope", "excluded", "excludedFiles", "exclusions",
})

#: How many to record. The point is to surface the wiring bug, not to mirror the
#: artifact; a run with 40 of 40 tasks wrong is obvious from the first handful
#: plus the count.
_MAX_RECORDED = 20


def out_of_scope_references(data: object, scope: dict | None) -> list[dict]:
    """Every source path in *data* the engagement listed as out of scope.

    Returns ``[{"path": …, "at": …, "reason": …}]``, deepest-first in traversal
    order. Only values that look like a *source* path are considered, so an
    artifact reference (``audit-output/p0_scoping/intake.json``) is never a
    violation — those are engagement-level provenance, and #3290 anchors them
    there deliberately.
    """
    # The entry's leading PATH token, not the whole entry: an engagement writes
    # "contracts/flux.sol -- the L1 counterpart, not an in-scope address", and
    # testing that whole string as a substring of a path matches nothing, so an
    # annotated exclusion was silently unenforceable here. (#3723)
    excluded = scope_path_needles((scope or {}).get("outOfScope"))
    if not excluded:
        return []
    hits: list[dict] = []
    _walk(data, "", excluded, hits)
    return hits


def _walk(node: object, at: str, excluded: list[str], hits: list[dict]) -> None:
    if len(hits) >= _MAX_RECORDED:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            # …and never into the exclusion list itself, wherever an artifact
            # mirrors it. (#3551)
            if key == SCOPE_VIOLATIONS_KEY or key in _EXCLUSION_LIST_KEYS:
                continue
            _walk(value, f"{at}.{key}" if at else str(key), excluded, hits)
        return
    if isinstance(node, (list, tuple)):
        for i, value in enumerate(node):
            _walk(value, f"{at}[{i}]", excluded, hits)
        return
    if not isinstance(node, str):
        return
    text = node.strip().replace("\\", "/")
    if not text or not _looks_like_source_path(text):
        return
    for needle in excluded:
        if needle in text:
            hits.append({
                "path": text[:200],
                "at": at,
                "reason": f"listed in scope.outOfScope ('{needle}')",
            })
            return


def _looks_like_source_path(text: str) -> bool:
    """Whether *text* names a contract source file.

    Deliberately narrow: a locator (``src/Vault.sol:120-140``) and a bare path
    both qualify, prose mentioning a filename does not, because a violation the
    reader cannot act on is noise.
    """
    if " " in text:
        return False
    head = text.split(":", 1)[0]
    dot = head.rfind(".")
    return dot != -1 and head[dot:].lower() in _SOURCE_SUFFIXES


def stamp_scope_violations(data: dict, scope: dict | None) -> dict:
    """Record any out-of-scope reference *data* carries. Never drops. (#3521)

    A no-op when the engagement declared no exclusions, when the payload is not
    a mapping, or when nothing violates — so it is safe to call unconditionally
    from the artifact-write choke point.
    """
    if not isinstance(data, dict):
        return data
    hits = out_of_scope_references(data, scope)
    if not hits:
        return data
    out = dict(data)
    out[SCOPE_VIOLATIONS_KEY] = {
        "count": len(hits),
        "references": hits,
        "note": (
            "these entries point at paths the engagement lists in "
            "scope.outOfScope. They are recorded rather than removed: an anchor "
            "at the wrong path is a wiring bug, and dropping the entry would "
            "trade a visible defect for silent lost coverage. Re-run the "
            "producer against the in-scope tree"
        ),
    }
    return out
