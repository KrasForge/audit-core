"""Phase 2 for the Circom pack — who can lie, and about what.

A circuit's threat model is not a contract's. There is no caller, no state, no
ordering and no external world; there is a prover who chooses the witness and a
verifier who checks a constraint system against public inputs. Every soundness
bug is the same sentence: the prover found a witness the author did not intend
and the constraints did not exclude.

Grounded in what the fingerprint recovered, so the invariants name the target's
own signals rather than reciting generic advice. (#3706)
"""

from __future__ import annotations

from pathlib import Path

from audit_core.circom.circuit import parse_sources
from audit_core.circom.source import load_circuits
from audit_core.circom.taxonomy import CATEGORIES

_ACTORS = (
    {
        "id": "prover",
        "title": "Prover",
        "trusted": False,
        "capability": (
            "Chooses the entire witness. Runs any witness generator it likes, "
            "including one that ignores the assert() statements and the "
            "generated JS/WASM calculator entirely."
        ),
    },
    {
        "id": "verifier",
        "title": "Verifier (on-chain or off)",
        "trusted": True,
        "capability": (
            "Checks the proof against the verifying key and the public inputs. "
            "Sees nothing about the circuit beyond what the constraints encode."
        ),
    },
    {
        "id": "ceremony",
        "title": "Trusted-setup participants",
        "trusted": False,
        "capability": (
            "Contribute to the structured reference string. Any participant "
            "retaining its toxic waste can forge proofs for every statement."
        ),
    },
)

_BOUNDARIES = (
    {
        "id": "witness-generation",
        "title": "Witness generation is outside the trust boundary",
        "assumption": (
            "Anything enforced only by the witness generator binds an honest "
            "prover and nothing else. That covers assert(), the generated "
            "calculator's control flow, and any `<--` computation."
        ),
    },
    {
        "id": "public-input-surface",
        "title": "Public inputs are the verifier's whole view",
        "assumption": (
            "A value the protocol treats as attested must appear in the public "
            "signals AND be bound by a constraint. Either alone is not enough."
        ),
    },
    {
        "id": "verifying-key",
        "title": "The verifying key corresponds to the audited circuit",
        "assumption": (
            "Established by reproducing the key from source and diffing it "
            "against the deployed verifier (Phase 1.9 zk_provenance), not by "
            "reading the circuit."
        ),
    },
)

_ATTACK_GOALS = (
    {
        "id": "forge-proof",
        "title": "Produce a verifying proof for a false statement",
        "via": ["under-constrained", "assert-not-constraint",
                "range-check-missing", "unconstrained-division"],
    },
    {
        "id": "unbound-public-input",
        "title": "Choose a public input the proof does not actually attest",
        "via": ["public-signal-binding"],
    },
    {
        "id": "substituted-key",
        "title": "Verify against a key that is not the audited circuit's",
        "via": ["trusted-setup"],
    },
)


def run_threat_model(circuit_dir: Path) -> dict:
    """Phase 2 — threat model for the circuit tree at *circuit_dir*."""
    circuit_dir = Path(circuit_dir).resolve()
    sources = load_circuits(circuit_dir)
    circuit = parse_sources([(sf.path, sf.text) for sf in sources])

    invariants: list[dict] = []
    main = circuit.main
    entry = circuit.template_named(main.template) if main else None

    if entry is not None:
        for sig in entry.outputs:
            invariants.append({
                "id": f"output-determined-{sig.name}",
                "statement": (
                    f"The output `{sig.name}` of `{entry.name}` is determined by "
                    f"the inputs: exactly one witness value satisfies the "
                    f"constraints for a given input assignment."
                ),
                "category": "under-constrained",
            })
        for name in (main.public_signals if main else []):
            invariants.append({
                "id": f"public-bound-{name}",
                "statement": (
                    f"The public input `{name}` is bound by at least one "
                    f"constraint, so the proof attests something about it."
                ),
                "category": "public-signal-binding",
            })

    notes = ""
    if entry is None:
        notes = (
            "No entry template was resolved, so the invariants below are the "
            "generic ones and name none of this circuit's own signals. Supply "
            "the file declaring `component main` to ground them."
        )

    return {
        "pack": "circom",
        "circuitDir": str(circuit_dir),
        "actors": list(_ACTORS),
        "trustBoundaries": list(_BOUNDARIES),
        "invariants": invariants,
        "attackGoals": [dict(g) for g in _ATTACK_GOALS],
        "categories": [
            {"id": c.id, "title": c.title, "defaultSeverity": c.default_severity,
             "summary": c.summary}
            for c in CATEGORIES.values()
        ],
        "notes": notes,
    }
