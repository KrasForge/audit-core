"""CosmWasm tool integrations.

Importing this package registers every wrapped tool's :class:`ToolSpec`, so
``cosmwasm-doctor`` sees the full set.
"""

from __future__ import annotations

from audit_core.cosmwasm.integrations import (  # noqa: F401
    build,
    cargo_audit,
    cosmwasm_check,
)
