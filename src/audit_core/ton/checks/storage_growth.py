"""Detector: unbounded storage growth (#741).

Distinct from ``dos-griefing`` (an unbounded *loop inside one call*): here a
message handler (``recv_internal``/``receive``/``bounced``) grows a persistent
dict/cell collection by one caller-controlled entry per call -- FunC's
``udict_set``/``idict_set``-family calls, or Tact's ``map<K, V>`` field
``.set(...)`` method -- with no cap check anywhere in the function. Nothing
traps in the call that adds the entry, but the collection grows without bound
across many calls until a later read/iteration over it (or the contract's own
storage-rent economics) makes that later call too expensive or bricks the
contract outright, the same failure mode the rust_wasm/Sway packs'
``storage-growth`` category documents, adapted to TON's dict/map idiom.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "storage-growth"

_GROWTH_KINDS = frozenset({"recv_internal", "receive", "bounced"})

_GROWTH = re.compile(
    r"\b\w*dict_set\w*\s*\(|self\s*\.\s*\w+\s*\.\s*set\s*\("
)
_CAP = re.compile(
    r"\.len\(\)\s*[<>]=?|MAX_|MAXIMUM|_LIMIT|\blimit\b|\bcap(?:acity)?\b|"
    r"throw_unless\s*\([^)]*(?:count|len|size)|require\s*\([^)]*(?:count|len|size)",
    re.IGNORECASE,
)


class StorageGrowth:
    id = "ton.storage-growth"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.entry_points(ctx):
            if fn.kind not in _GROWTH_KINDS:
                continue
            if not _GROWTH.search(fn.body):
                continue
            if _CAP.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.4,
                message=(
                    f"'{fn.name}' grows a dict/map collection with no size "
                    f"cap; unbounded growth across calls can make a later "
                    f"read/iteration too expensive or brick the contract"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = StorageGrowth()
register(DETECTOR)
