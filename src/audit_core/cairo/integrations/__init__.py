"""Cairo tool integrations.

Importing this package registers every wrapped tool's :class:`ToolSpec`, so
``cairo-doctor`` sees the full set.
"""

from __future__ import annotations

from audit_core.cairo.dynamic import run as _snforge_run  # noqa: F401  (registers ToolSpec)
from audit_core.cairo.integrations import amarna, build, caracal  # noqa: F401
