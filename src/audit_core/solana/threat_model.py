"""Solana threat-model (p2) artefact.

Mirrors the EVM phase-2 threat-modeling outputs for the seamed Solana pack:
it produces a ``threat-model.json`` capturing the actors, trust boundaries,
security invariants, and environment assumptions an auditor needs before
triage. The content is *seeded from the fingerprint* — it reuses
:func:`audit_core.solana.fingerprint.run_fingerprint` (which parses the
``#[derive(Accounts)]`` structs, instructions, PDAs, and crates via
:mod:`audit_core.solana.source`) and a light raw-source scan for CPI / sysvar /
token / oracle boundaries.

Every invariant is tied to the pack taxonomy (:mod:`audit_core.solana.taxonomy`)
so its ``category`` and ``severity`` stay a single source of truth with the
detectors that would falsify it. The account model makes the Solana
manifestation structurally different from EVM: actors are signers / PDA and
mint / freeze / upgrade authorities / the fee payer; trust boundaries are CPI
target program ids, sysvars, ``remaining_accounts``, the SPL / Token-2022 token
program, and oracle programs; invariants are lamport conservation,
account-owner integrity, discriminator soundness, PDA-derivation determinism,
no duplicate-mutable aliasing, and vault supply = Σ balances.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.solana import source, taxonomy
from audit_core.solana.fingerprint import run_fingerprint

# Source markers that imply an SPL / Token-2022 boundary.
_TOKEN_MARKERS = (
    "anchor_spl",
    "spl_token",
    "token_2022",
    "Token2022",
    "TokenAccount",
    "token_interface",
    "Mint>",
)
# Crate-name fragments that imply the token boundary.
_TOKEN_CRATES = ("anchor-spl", "spl-token", "token-2022")
# Markers / crate fragments that imply an oracle-program boundary.
_ORACLE_MARKERS = ("pyth", "switchboard")


def _uses_token(fp: dict, text: str) -> bool:
    """True if the program touches the SPL / Token-2022 token program."""
    if any(any(frag in c for frag in _TOKEN_CRATES) for c in fp["crates"]):
        return True
    return any(m in text for m in _TOKEN_MARKERS)


def _uses_oracle(fp: dict, text: str) -> bool:
    """True if the program reads a Pyth / Switchboard oracle."""
    low = text.lower()
    if any(m in low for m in _ORACLE_MARKERS):
        return True
    return any(any(m in c.lower() for m in _ORACLE_MARKERS) for c in fp["crates"])


def _invariant(inv_id: str, statement: str, category: str) -> dict:
    """Build one invariant record, tying severity to the pack taxonomy."""
    return {
        "id": inv_id,
        "statement": statement,
        "category": category,
        "severity": taxonomy.get(category).default_severity,
    }


def _derive_actors(fp: dict, text: str) -> list[dict]:
    """Actors that hold privilege in the Solana account model."""
    actors: list[dict] = []

    signer_names = sorted({c["account"] for c in fp["constraints"] if c.get("signer")})
    if signer_names:
        for name in signer_names:
            actors.append({
                "id": f"signer-{name}",
                "name": name,
                "kind": "transaction-signer",
                "description": f"Signs transactions authorizing instructions using `{name}`.",
            })
    else:
        actors.append({
            "id": "transaction-signer",
            "name": "transaction signer",
            "kind": "transaction-signer",
            "description": "The party whose signature authorizes an instruction.",
        })

    actors.append({
        "id": "fee-payer",
        "name": "fee payer",
        "kind": "fee-payer",
        "description": "Funds rent and transaction fees; the payer of init / create instructions.",
    })

    authorities = sorted({a for c in fp["constraints"] for a in c.get("hasOne", [])})
    for auth in authorities:
        actors.append({
            "id": f"authority-{auth}",
            "name": auth,
            "kind": "pda-authority",
            "description": f"Authority bound via has_one / constraint to gate privileged state (`{auth}`).",
        })

    actors.append({
        "id": "upgrade-authority",
        "name": "upgrade authority",
        "kind": "upgrade-authority",
        "description": "Holds the BPFLoaderUpgradeable upgrade authority; can replace program bytecode.",
    })

    if _uses_token(fp, text):
        actors.append({
            "id": "mint-authority",
            "name": "mint authority",
            "kind": "mint-authority",
            "description": "Can mint new SPL / Token-2022 supply for the program's mints.",
        })
        actors.append({
            "id": "freeze-authority",
            "name": "freeze authority",
            "kind": "freeze-authority",
            "description": "Can freeze token accounts for the program's mints.",
        })

    return actors


def _derive_trust_boundaries(fp: dict, text: str) -> list[dict]:
    """External-code / data trust boundaries the program crosses."""
    boundaries: list[dict] = []

    program_fields = sorted({c["account"] for c in fp["constraints"] if c.get("wrapper") == "Program"})
    boundaries.append({
        "id": "cpi-targets",
        "name": "CPI target programs",
        "kind": "program-id",
        "targets": program_fields,
        "description": (
            "Program ids invoked via CPI (system / SPL / callee programs); the "
            "callee is only trustworthy if its id is pinned, not caller-supplied."
        ),
    })

    if (
        any(c.get("wrapper") == "Sysvar" for c in fp["constraints"])
        or "sysvar" in text.lower()
        or "Clock::get" in text
        or "Rent::get" in text
    ):
        boundaries.append({
            "id": "sysvars",
            "name": "sysvars",
            "kind": "sysvar",
            "description": "Clock / Rent / Instructions sysvars must be the canonical addresses, not spoofed accounts.",
        })

    if "remaining_accounts" in text:
        boundaries.append({
            "id": "remaining-accounts",
            "name": "remaining_accounts",
            "kind": "account-list",
            "description": "Caller-supplied remaining_accounts must be bounds- / key- / owner-checked before use.",
        })

    if _uses_token(fp, text):
        boundaries.append({
            "id": "token-program",
            "name": "SPL / Token-2022 token program",
            "kind": "program-id",
            "description": "The token program (classic SPL vs Token-2022) and its mint extensions (transfer fees / hooks).",
        })

    if _uses_oracle(fp, text):
        boundaries.append({
            "id": "oracle-programs",
            "name": "oracle programs",
            "kind": "program-id",
            "description": "Pyth / Switchboard price accounts owned by external oracle programs.",
        })

    return boundaries


def _derive_invariants(fp: dict, text: str) -> list[dict]:
    """Security invariants (tied to taxonomy), seeded from the fingerprint."""
    invs: list[dict] = []

    ix_names = [i["name"] for i in fp["instructions"]]
    ix_ref = ", ".join(ix_names[:6]) or "each instruction"
    invs.append(_invariant(
        "inv-lamport-conservation",
        f"Total lamports are conserved across an instruction: Σ inputs = Σ outputs, "
        f"with no lamports minted or destroyed ({ix_ref}).",
        "native-value-accounting",
    ))

    invs.append(_invariant(
        "inv-account-owner-integrity",
        "Every account read or mutated is owned by the expected program before its "
        "data is trusted (owner integrity).",
        "missing-owner-check",
    ))

    acct_ref = ", ".join(fp["accounts"][:6]) or "each state account"
    invs.append(_invariant(
        "inv-discriminator-soundness",
        f"Each account's 8-byte discriminator matches its declared type before "
        f"deserialization ({acct_ref}); no type cosplay.",
        "account-type-confusion",
    ))

    pda_ref = f" ({len(fp['pdas'])} PDA derivation(s) discovered)" if fp["pdas"] else ""
    invs.append(_invariant(
        "inv-pda-derivation-determinism",
        f"Every PDA is re-derivable from fixed seeds and the canonical bump"
        f"{pda_ref}; identical seeds always yield the same address.",
        "pda-seed-handling",
    ))

    invs.append(_invariant(
        "inv-no-duplicate-mutable-aliasing",
        "No two mutable account slots of an instruction alias the same address "
        "(duplicate-mutable check).",
        "duplicate-mutable-accounts",
    ))

    invs.append(_invariant(
        "inv-vault-supply-conservation",
        "Vault / pool token supply equals the sum of tracked balances or shares: "
        "vault_supply = Σ balances.",
        "vault-share-accounting",
    ))

    if _uses_oracle(fp, text):
        invs.append(_invariant(
            "inv-oracle-freshness",
            "Any oracle price consumed is within the configured staleness "
            "(publish_time) and confidence bounds before it moves value.",
            "oracle-validation",
        ))

    if _uses_token(fp, text):
        invs.append(_invariant(
            "inv-token2022-safety",
            "Token amounts account for Token-2022 transfer-fee / hook extensions read "
            "from the mint rather than assuming raw SPL semantics.",
            "token-compatibility",
        ))

    return invs


def _derive_assumptions(fp: dict, text: str) -> list[dict]:
    """Environment assumptions the invariants rely on."""
    assumptions: list[dict] = [
        {
            "id": "a-signer-verification",
            "statement": "Anchor's Signer<'info> / is_signer enforces that required "
                         "authorities actually signed; unchecked accounts are validated manually.",
        },
        {
            "id": "a-owner-checks",
            "statement": "Every deserialized account is owned by this program (or the "
                         "expected program) before its data is trusted.",
        },
        {
            "id": "a-canonical-bump",
            "statement": "PDAs are derived with the canonical bump and non-collidable seeds.",
        },
    ]

    if _uses_token(fp, text):
        assumptions.append({
            "id": "a-token-program",
            "statement": "The SPL Token / Token-2022 program id used for CPIs is the "
                         "canonical one; mint extensions (transfer fees / hooks) are read "
                         "from the mint, not assumed.",
        })

    if _uses_oracle(fp, text):
        assumptions.append({
            "id": "a-oracle-freshness",
            "statement": "Oracle prices are checked for staleness (publish_time) and "
                         "confidence before use.",
        })

    return assumptions


def run_threat_model(program_dir: Path, idl_path: Path | None = None) -> dict:
    """Build the Solana threat-model artefact dict for *program_dir*.

    Returns ``{"actors", "trustBoundaries", "invariants", "assumptions"}`` plus
    fingerprint provenance (``protocol`` / ``framework`` / ``programId``).
    """
    program_dir = program_dir.resolve()
    sources = source.load_program(program_dir)
    text = "\n".join(sf.text for sf in sources)
    fp = run_fingerprint(program_dir, idl_path=idl_path)

    return {
        "protocol": fp["protocol"],
        "framework": fp["framework"],
        "programId": fp["programId"],
        "actors": _derive_actors(fp, text),
        "trustBoundaries": _derive_trust_boundaries(fp, text),
        "invariants": _derive_invariants(fp, text),
        "assumptions": _derive_assumptions(fp, text),
        "notes": fp["notes"],
    }
