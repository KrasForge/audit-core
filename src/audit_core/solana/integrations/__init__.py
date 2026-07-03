"""Solana tool integrations.

Importing this package registers every wrapped tool's :class:`ToolSpec` (each
module registers at import time), so ``solana-doctor`` sees the full set.
"""

from __future__ import annotations

from audit_core.solana.integrations import build, cargo_audit, sec3  # noqa: F401
