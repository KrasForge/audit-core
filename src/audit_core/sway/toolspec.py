"""Tool registry for the Sway pack (the ``doctor`` surface).

Each external tool the pack can drive registers a :class:`ToolSpec` describing
the binary it needs, what it does, and how to install it. ``sway-doctor``
reads this registry to report which tools are present, so a run degrades
predictably when a tool is missing rather than failing opaquely. Mirrors the
rust_wasm/Stylus/Soroban pack registries.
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
    name="forc",
    binary="forc",
    purpose="Fuel/Sway toolchain entrypoint (build, test, and deploy Sway programs)",
    install_hint="curl https://install.fuel.network | sh && fuelup toolchain install latest",
))
register_tool(ToolSpec(
    name="forc-build",
    binary="forc",
    purpose="Compile the Sway program to FuelVM bytecode + ABI JSON (forc build)",
    install_hint="curl https://install.fuel.network | sh && fuelup toolchain install latest",
))
register_tool(ToolSpec(
    name="forc-test",
    binary="forc",
    purpose="Run in-language Sway unit tests (forc test)",
    install_hint="curl https://install.fuel.network | sh && fuelup toolchain install latest",
))
register_tool(ToolSpec(
    name="cargo-audit",
    binary="cargo-audit",
    purpose=(
        "Scan the companion Rust test-harness (fuels-rs, from `forc new "
        "--with-tests`) dependencies against the RustSec advisory DB"
    ),
    install_hint="cargo install cargo-audit",
))
