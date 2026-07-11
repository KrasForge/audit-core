"""Lock-in tests for fork-delta hunk provenance (#957).

``diff_sources`` reports every hunk against fork line numbers, including pure
removals, which are anchored to the fork-side position where the removed
content used to be. This mirrors the ``ForkHunk.start_line`` contract ("1-based
line in the fork file") and the ``file:start-end`` locators emitted by
``review_order``. A prior insertion shifts the fork index off the base index so
the two provenances are distinguishable.
"""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.fork_delta import diff_sources


def test_pure_removal_uses_fork_side_line_number():
    # Fork inserts one line before removing "b", so the fork index (3) diverges
    # from the base index (2) of the removed line.
    base = "a\nb\nc\n"
    fork = "x\na\nc\n"
    hunks = diff_sources(base, fork, "f.sol")

    removed = [h for h in hunks if h.kind == "removed"]
    assert len(removed) == 1
    hunk = removed[0]

    # Fork-side provenance: the position where "b" used to be after the insert.
    # A base-side (i1 + 1) provenance would report line 2 instead.
    assert hunk.start_line == 3
    assert hunk.end_line == 3
    # Snippet still comes from the base (the removed content).
    assert hunk.snippet == "b"
