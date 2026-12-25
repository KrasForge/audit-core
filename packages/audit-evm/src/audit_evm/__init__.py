"""``audit-evm`` workspace package: EVM AST/SolQL engine, PoC linter, and source scoping."""

from __future__ import annotations

from audit_core import frontend, sol_scope, symbolic_poc
from audit_core.logic import solql
from audit_core.phases.p3_automated_triage import scan_all
from audit_core.phases.p6_exploit_development import poc_gate

__all__ = ["frontend", "poc_gate", "scan_all", "sol_scope", "solql", "symbolic_poc"]
