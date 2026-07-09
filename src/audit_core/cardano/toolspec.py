"""Tool registry for the Cardano pack (the ``doctor`` surface).

Each external tool the pack can drive registers a :class:`ToolSpec` describing
the binary it needs, what it does, and how to install it. ``cardano-doctor``
reads this registry to report which tools are present, so a run degrades
predictably when a tool is missing rather than failing opaquely. Mirrors the
rust_wasm/Stylus/Soroban/Sway pack registries.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.runner import which


@dataclass(frozen=True)
class ToolSpec:
    name: str
    binary: str
    purpose: str
    install_hint: str = ""

    def available(self) -> bool:
        return which(self.binary)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "binary": self.binary,
            "purpose": self.purpose,
            "installHint": self.install_hint,
            "available": self.available(),
        }


_REGISTRY: dict[str, ToolSpec] = {}


def register_tool(spec: ToolSpec) -> ToolSpec:
    """Register *spec* by name; a duplicate name replaces the prior entry."""
    _REGISTRY[spec.name] = spec
    return spec


def all_tools() -> list[ToolSpec]:
    return [_REGISTRY[k] for k in sorted(_REGISTRY)]


def doctor() -> list[dict]:
    """Availability report for every registered tool."""
    return [spec.to_dict() for spec in all_tools()]


# ── starter tool registry ────────────────────────────────────────────────
register_tool(ToolSpec(
    name="aiken",
    binary="aiken",
    purpose="Aiken toolchain entrypoint (build, check, and test Cardano validators)",
    install_hint="curl -sSfL https://install.aiken-lang.org | bash && aikup",
))
register_tool(ToolSpec(
    name="aiken-build",
    binary="aiken",
    purpose="Compile the Aiken project to its CIP-57 Plutus blueprint (aiken build)",
    install_hint="curl -sSfL https://install.aiken-lang.org | bash && aikup",
))
register_tool(ToolSpec(
    name="aiken-check",
    binary="aiken",
    purpose="Type-check the project and run its in-language test suite (aiken check)",
    install_hint="curl -sSfL https://install.aiken-lang.org | bash && aikup",
))
register_tool(ToolSpec(
    name="aiken-test",
    binary="aiken",
    purpose="Run unit/property tests (aiken test, an alias for aiken check)",
    install_hint="curl -sSfL https://install.aiken-lang.org | bash && aikup",
))
