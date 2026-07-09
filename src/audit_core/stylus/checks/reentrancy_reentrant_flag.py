"""Detector: reentrancy via the stylus-sdk `reentrant` feature.

The stylus-sdk ``reentrant`` Cargo feature is **off by default**: without it,
the SDK's own host-call wrapper refuses reentrant calls into the same contract,
which rules out classic reentrancy for most Stylus contracts. A contract that
explicitly opts back in (``features = ["reentrant"]`` in Cargo.toml, or a
literal ``#[reentrant]`` marker) has removed that guardrail and is only as safe
as its own checks-effects-interactions ordering. We flag such a contract when a
method also writes storage *after* an external call, mirroring the generic
``reentrancy`` detector but gated on the feature actually being enabled.
"""

from __future__ import annotations

import re

from audit_core.stylus import source
from audit_core.stylus.checks import _common
from audit_core.stylus.detectors import DetectorContext, register
from audit_core.stylus.findings import Finding

_CATEGORY = "reentrant-flag"

_EXTERNAL_CALL = re.compile(
    r"\bcall\s*\(|\bdelegate_call\s*\(|\bstatic_call\s*\(|\bRawCall\b|"
    r"\.transfer\(|transfer_eth\(",
)
_STATE_WRITE = re.compile(
    r"self\.\w+\.set\(|self\.\w+\.insert\(|self\.\w+\.push\(|self\.\w+\.setter\(",
)


class ReentrancyReentrantFlag:
    id = "stylus.reentrant-flag"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        if not source.has_reentrant_feature(ctx.program_dir, ctx.sources):
            return []
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            seen_call = False
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith("//"):
                    continue
                if seen_call and _STATE_WRITE.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.55,
                        message=(
                            f"'{fn.name}' writes storage after an external call "
                            f"with the stylus-sdk 'reentrant' feature enabled; a "
                            f"reentrant callback observes stale state"
                        ),
                        file=fn.file,
                        line=fn.line + i,
                        context=fn.name,
                    ))
                    break
                if _EXTERNAL_CALL.search(line):
                    seen_call = True
        return findings


DETECTOR = ReentrancyReentrantFlag()
register(DETECTOR)
