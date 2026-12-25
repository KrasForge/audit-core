"""``audit-mcp`` workspace package: phase-gated MCP server and CLI entrypoints."""

from __future__ import annotations

from audit_core import cli, mcp_phases, mcp_server

__all__ = ["cli", "mcp_phases", "mcp_server"]
