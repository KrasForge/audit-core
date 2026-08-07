"""The one reader for an ``invariants.json``-shaped artefact.

`spec_reconstruction` writes invariants **category-keyed** — ``accounting``,
``authorization``, ``lifecycle``, ``economic``, each a list — because that is
the shape of the :class:`~audit_core.models.Invariants` dataclass. Consumers
wrote their own readers against whatever shape they imagined, and one of them
imagined wrong: `invariant_expressions._rows` accepted a flat list or
``{"invariants": [...]}`` and nothing else, so it returned ``[]`` for a valid,
populated 25-record artefact and reported *"no invariants found. Run
spec_reconstruction (p2) first"* — naming the producer that had already run
successfully.

That is the mechanism behind the measured "983 invariants across 10 engagements
carried 2 expressions; `invariant_suite` encoded 0 of 2705 properties": the tool
built to close the gap could not read the artefact it was built to read.

So the flattener lives here, once, and both callers import it. A test that feeds
a hand-built ``{"invariants": [...]}`` fixture proves nothing — that is a shape
the producer never emits — so :func:`invariant_records` is pinned against the
real category-keyed output. (#3405)
"""

from __future__ import annotations

#: The category keys `spec_reconstruction` writes. Kept explicit rather than
#: "every list-valued key", so a future non-invariant list on the artefact
#: (a `toolsRun`, a `warnings`) cannot silently be read as invariants.
INVARIANT_CATEGORIES: tuple[str, ...] = (
    "accounting", "authorization", "lifecycle", "economic",
)


def invariant_records(source: object) -> list[dict]:
    """Every invariant record in *source*, whatever shape it arrived in.

    Accepts the three shapes that exist in the tree:

    - the category-keyed artefact `spec_reconstruction` actually writes,
    - ``{"invariants": [...]}``, which several hand-written fixtures and the
      p4/p5 sibling artefacts use,
    - a bare list of records.

    The returned dicts are the *same objects* the caller passed in, so a caller
    that mutates a record (``apply_invariant_expressions`` writing an
    ``expression`` onto it) updates the original artefact and can write it back
    in the shape it read — which is what stops `apply` from flattening a
    category-keyed artefact and destroying the structure `threat_outputs` reads.
    """
    if isinstance(source, list):
        return [r for r in source if isinstance(r, dict)]
    if not isinstance(source, dict):
        return []

    rows: list[dict] = []
    seen: set[int] = set()
    for key in (*INVARIANT_CATEGORIES, "invariants"):
        group = source.get(key)
        if not isinstance(group, list):
            continue
        for record in group:
            # Identity dedup, not equality: the same record can be reachable
            # under two keys in a merged artefact, and two distinct invariants
            # can legitimately compare equal.
            if isinstance(record, dict) and id(record) not in seen:
                seen.add(id(record))
                rows.append(record)
    return rows
