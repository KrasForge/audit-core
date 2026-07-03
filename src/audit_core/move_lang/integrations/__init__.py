"""Move tool integrations.

Importing this package registers every wrapped tool's :class:`ToolSpec`, so
``move-doctor`` sees the full set.
"""

from __future__ import annotations

from audit_core.move_lang.integrations import build, move_analyzer  # noqa: F401
