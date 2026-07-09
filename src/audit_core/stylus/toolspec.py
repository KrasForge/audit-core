"""Tool registry for the Stylus pack (the ``doctor`` surface).

Each external tool the pack can drive registers a :class:`ToolSpec` describing
the binary it needs, what it does, and how to install it. ``stylus-doctor``
reads this registry to report which tools are present, so a run degrades
predictably when a tool is missing rather than failing opaquely. Mirrors the
rust_wasm/Soroban pack registries.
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
    name="cargo",
    binary="cargo",
    purpose="Build the contract Wasm (requires the wasm32-unknown-unknown target)",
    install_hint="https://rustup.rs && rustup target add wasm32-unknown-unknown",
))
register_tool(ToolSpec(
    name="cargo-stylus",
    binary="cargo-stylus",
    purpose="Stylus-specific cargo subcommand: check / deploy / export-abi the contract",
    install_hint="cargo install --force cargo-stylus",
))
register_tool(ToolSpec(
    name="cargo-kani",
    binary="kani",
    purpose="Bounded model checking of contract invariants (Kani)",
    install_hint="cargo install --locked kani-verifier && cargo kani setup",
))
