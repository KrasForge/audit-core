"""Tool registry for the Circom pack (the ``circom-doctor`` surface).

Every tool here is optional and every wrapper degrades with a `skippedReason`,
so `circom-doctor` reports up front what will run and what will degrade rather
than a run failing opaquely. Mirrors the chain packs' registries.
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


# ── tool registry ────────────────────────────────────────────────────────
register_tool(ToolSpec(
    name="circomspect",
    binary="circomspect",
    purpose=(
        "Circuit linter: unconstrained and under-constrained signals, "
        "non-strict Num2Bits, unconstrained LessThan and division"
    ),
    install_hint="cargo install circomspect",
))
register_tool(ToolSpec(
    name="circom",
    binary="circom",
    purpose="Circuit compiler: r1cs + witness generator, for constraint counts",
    install_hint=(
        "cargo install --git https://github.com/iden3/circom circom"
    ),
))
register_tool(ToolSpec(
    name="snarkjs",
    binary="snarkjs",
    purpose=(
        "Groth16/Plonk setup, proof generation and `zkey verify` for the "
        "trusted-setup ceremony"
    ),
    install_hint="npm install -g snarkjs",
))
