"""Detector: undocumented `unsafe` block (#732).

Unlike EVM/Cairo/Move packs, a Rust/Wasm contract can drop out of the
language's memory-safety guarantees entirely with an ``unsafe`` block (raw
pointer derefs, `transmute`, FFI). That is sometimes legitimate (host-import
FFI shims), but it should always carry a `// SAFETY:` comment documenting the
invariant the caller is relying on - the convention Rust's own clippy
``undocumented_unsafe_blocks`` lint enforces. We flag an `unsafe {` block with
no such comment in the few lines immediately above it.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "unsafe-code"

_UNSAFE_BLOCK = re.compile(r"\bunsafe\s*\{")
_SAFETY_COMMENT = re.compile(r"//[!/]?\s*SAFETY\s*:", re.IGNORECASE)

_CONTEXT_LINES = 3


class UnsafeCode:
    id = "rust_wasm.unsafe-code"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            lines = sf.text.splitlines()
            for i, raw in enumerate(lines):
                if not _UNSAFE_BLOCK.search(raw):
                    continue
                window = "\n".join(lines[max(0, i - _CONTEXT_LINES):i + 1])
                if _SAFETY_COMMENT.search(window):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        "'unsafe' block has no preceding '// SAFETY:' comment "
                        "documenting the invariant it relies on"
                    ),
                    file=sf.path,
                    line=i + 1,
                ))
        return findings


DETECTOR = UnsafeCode()
register(DETECTOR)
