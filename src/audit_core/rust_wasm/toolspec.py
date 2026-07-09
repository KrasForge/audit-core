"""Tool registry for the rust_wasm pack (the ``doctor`` surface).

Each external tool the pack can drive registers a :class:`ToolSpec` describing
the binary it needs, what it does, and how to install it. ``rust-wasm-doctor``
reads this registry to report which tools are present, so a run degrades
predictably when a tool is missing rather than failing opaquely. Mirrors the
ink!/Soroban pack registries.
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
    purpose="Build the contract Wasm and run the Rust toolchain",
    install_hint="https://rustup.rs",
))
register_tool(ToolSpec(
    name="cargo-kani",
    binary="kani",
    purpose="Bounded model checking of contract invariants (Kani)",
    install_hint="cargo install --locked kani-verifier && cargo kani setup",
))
