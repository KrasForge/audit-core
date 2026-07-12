"""Shared source-text parsing helpers for the Phase 3 triage scanners.

Small, pure helpers that were copy-pasted byte-for-byte across dozens of the
``*_scan`` modules. Centralising them keeps the line-number math identical
everywhere — drift between copies silently shifts reported finding locations,
which is a correctness hazard, not just noise.
"""

from __future__ import annotations


def line_of(text: str, pos: int) -> int:
    """1-based line number of byte offset *pos* within *text*."""
    return text.count("\n", 0, pos) + 1
