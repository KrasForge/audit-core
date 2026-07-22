"""Proof-term → report-prose seam for the p8 root-cause section (#2076).

p8 write-ups author the "root cause" narrative by hand / LLM even when the finding
came from a rule engine that already computed *why* (#2051, #2075). For
logic-derived conclusions, the :class:`~audit_core.proof.ProofTerm` can seed the
prose **deterministically** — keeping ``report_prep`` traceable and cutting the
LLM's job to polishing, not reconstructing, the root cause. This is a pure
renderer: same proof in, same prose out.
"""

from __future__ import annotations

from audit_core.proof import ProofTerm


def _join(items: list[str]) -> str:
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return ", ".join(items[:-1]) + f", and {items[-1]}"


def to_root_cause(proof: ProofTerm) -> str:
    """A one-paragraph root-cause narrative from a proof term.

    "*conclusion* holds because *given facts*, via *rules*." A leaf proof (a bare
    given) states the fact directly.
    """
    if proof.is_leaf:
        return f"{proof.conclusion} (a given precondition)."
    leaves = proof.leaves()
    rules = proof.rules()
    parts = [f"{proof.conclusion}"]
    if leaves:
        parts.append(f" because {_join(leaves)}")
    if rules:
        parts.append(f", derived via {_join(rules)}")
    return "".join(parts) + "."


def to_report_block(proof: ProofTerm, *, title: str = "Root cause") -> dict:
    """A structured p8 root-cause block: prose + the machine-checkable derivation.

    ``derivation`` carries the full proof tree so the write-up is auditable — a
    reviewer can replay the reasoning rather than trust prose.
    """
    return {
        "title": title,
        "prose": to_root_cause(proof),
        "givens": proof.leaves(),
        "rules": proof.rules(),
        "derivation": proof.to_dict(),
        "derivationText": proof.explain(),
        "source": "proof-term",
    }


def seed_root_cause(proof: ProofTerm | None, fallback: str = "") -> str:
    """Deterministic root-cause seed for ``report_prep``.

    Returns the proof-derived prose when a proof exists, otherwise *fallback*
    (the hand/LLM narrative). So a logic-derived finding gets a traceable seed and
    everything else is unchanged.
    """
    if proof is None:
        return fallback
    return to_root_cause(proof)
