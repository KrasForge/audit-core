"""Detector: PDA seed collision and bump handling.

Two related mistakes:

* **Seed collision.** A PDA whose seeds are only static byte-string literals
  (no per-entity component such as ``authority.key()``) derives to the same
  address for every caller, so distinct users share one account.
* **Attacker-chosen bump.** Binding ``bump = <instruction data>`` lets the
  caller pick a non-canonical bump and address instead of the canonical one
  Anchor derives; a stored ``bump = state.bump`` or a bare ``bump`` is fine.
"""

from __future__ import annotations

import re

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "pda-seed-handling"

# A dynamic seed component: a key, a byte view, or a numeric conversion.
_DYNAMIC = re.compile(r"\.key\(|\.as_ref\(|\.to_le_bytes|\.to_be_bytes|\.key\b")
# bump = <expr> bindings that draw the bump from instruction data (caller-chosen).
_BUMP_FROM_DATA = re.compile(
    r"bump\s*=\s*(?:params|args|ix|instruction|data|_bump\b|bump_seed)[\w.]*"
)


def _is_static_seeds(seeds: str) -> bool:
    """True if the seeds are only literals (no per-entity dynamic component)."""
    if _DYNAMIC.search(seeds):
        return False
    # Remove string / byte-string literals and numeric/separator noise; any
    # word characters left over imply a dynamic identifier seed.
    stripped = re.sub(r'b?"[^"]*"', "", seeds)
    stripped = re.sub(r"[\s,\d]", "", stripped)
    return not re.search(r"[A-Za-z_]", stripped)


class PdaSeedHandling:
    id = "solana.pda-seed-handling"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []

        for st in _common.structs(ctx):
            for fld in st.fields:
                if not fld.seeds:
                    continue
                if _is_static_seeds(fld.seeds):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.5,
                        message=(
                            f"PDA '{fld.name}' in '{st.name}' uses only static "
                            f"seeds; all callers derive the same address"
                        ),
                        file=st.file,
                        line=st.line,
                        instruction=st.name,
                    ))

        for sf in ctx.sources:
            for i, line in enumerate(sf.lines, start=1):
                if _BUMP_FROM_DATA.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.5,
                        message="PDA bump bound to caller-supplied data (non-canonical)",
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = PdaSeedHandling()
register(DETECTOR)
