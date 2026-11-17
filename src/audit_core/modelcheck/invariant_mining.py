"""Model-checked invariant discovery → seed derive_invariants / SpecIR / p5 (#2087).

``derive_invariants`` (#1986) *mines candidate* properties from the code; a model
check can *establish* which candidates actually hold on the intended design — a
higher-confidence seed. This filters a batch of :class:`ModelCheckResult`s to the
invariants that **held** and emits them as verified seeds for the
property-checking pipeline (derive_invariants candidates / SpecIR terms / p5
harnesses), tagged ``model-verified`` so downstream ranking trusts them more than
a code-mined guess. Invariants that were *violated* become findings, not seeds.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.modelcheck.driver import ModelCheckResult


@dataclass(frozen=True, slots=True)
class VerifiedInvariant:
    """An invariant the model check established, promoted to a verified seed."""

    invariant: str
    source: str = "model-check"
    confidence: str = "high"
    #: The step bound the checker explored (0 = unbounded). A seed from a
    #: bounded `quint verify` pass used to carry no trace of that, so p5 took
    #: "no violation within 10 steps" as an established invariant.
    max_steps: int = 0

    def to_seed(self) -> dict:
        """A derive_invariants / SpecIR candidate seed, tagged model-verified."""
        seed: dict = {
            "invariant": self.invariant,
            "verified": True,
            "source": self.source,
            "confidence": self.confidence,
        }
        if self.max_steps:
            seed["bounded"] = True
            seed["maxSteps"] = self.max_steps
        return seed


def mine_verified(results: list[ModelCheckResult]) -> list[VerifiedInvariant]:
    """The invariants that held (deduplicated), as verified seeds.

    Skipped/errored checks contribute nothing; a violated invariant is a finding,
    not a seed, so it is excluded here.
    """
    seen: set[str] = set()
    out: list[VerifiedInvariant] = []
    for r in results:
        if r.holds and r.invariant and r.invariant not in seen:
            seen.add(r.invariant)
            out.append(VerifiedInvariant(
                r.invariant, max_steps=r.max_steps if r.bounded else 0))
    return out


def verified_seeds(results: list[ModelCheckResult]) -> list[dict]:
    """The verified invariants as seed dicts for the p5/derive_invariants pipeline."""
    return [v.to_seed() for v in mine_verified(results)]


def violated_invariants(results: list[ModelCheckResult]) -> list[str]:
    """The invariants that the model *disproved* — candidate findings, not seeds."""
    return sorted({r.invariant for r in results if r.violated and r.invariant})
