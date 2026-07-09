"""Tool registry for the TON pack (the ``doctor`` surface).

Each external tool the pack can drive registers a :class:`ToolSpec` describing
the binary it needs, what it does, and how to install it. ``ton-doctor`` reads
this registry to report which tools are present, so a run degrades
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
    name="func",
    binary="func",
    purpose="FunC compiler: compiles .fc/.func sources to TVM assembly (Fift)",
    install_hint="https://docs.ton.org/develop/smart-contracts/func/docs/compiler_tolk",
))
register_tool(ToolSpec(
    name="fift",
    binary="fift",
    purpose="Fift interpreter: assembles FunC's compiled output into a deployable BoC",
    install_hint="https://docs.ton.org/develop/smart-contracts/environment/installation",
))
register_tool(ToolSpec(
    name="tact",
    binary="tact",
    purpose="Tact compiler: compiles .tact contracts to FunC/TVM",
    install_hint="npm install -g @tact-lang/compiler",
))
register_tool(ToolSpec(
    name="blueprint",
    binary="blueprint",
    purpose=(
        "Blueprint: the standard TON dev framework (build/test/deploy via "
        "@ton/sandbox), usually invoked as `npx blueprint`"
    ),
    install_hint="npm create ton@latest",
))
register_tool(ToolSpec(
    name="toncli",
    binary="toncli",
    purpose="toncli: the older Python-based TON project/build/deploy CLI",
    install_hint="pip install toncli",
))
