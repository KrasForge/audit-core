"""Cairo / Starknet threat model (p2).

Builds a Starknet-specific threat model artefact — actors, trust boundaries,
invariants, and environment assumptions — seeded from the contract fingerprint
(:mod:`audit_core.cairo.fingerprint`), the ABI (:mod:`audit_core.cairo.abi`, via
the fingerprint), and the heuristic source scan (:mod:`audit_core.cairo.source`).
Every trust boundary and invariant is tied to a stable taxonomy id
(:mod:`audit_core.cairo.taxonomy`) so the p2 output lines up with the detectors
that later probe it.

The distinctive Starknet actors are the ``get_caller_address`` caller, the L1
sender that drives an ``#[l1_handler]``, the contract owner / admin, and the
account-abstraction validator. The distinctive trust boundaries are the
``library_call`` / ``call_contract`` class-hash boundary, L1<->L2 messaging, the
``replace_class`` upgrade path, and the Pragma / Empiric oracle. The invariants
capture felt252 / u256 bounds, storage-layout stability across ``replace_class``,
message-replay nonce monotonicity, and the absence of an unauthorized class
replacement.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.cairo import source, taxonomy
from audit_core.cairo.fingerprint import run_fingerprint

# --- source signal patterns --------------------------------------------------
_CALLER = re.compile(r"get_caller_address")
_OWNER = re.compile(r"(?i)assert_only_owner|only_owner|Ownable|\bowner\b|\badmin\b")
_L1_SEND = re.compile(r"send_message_to_l1")
_VALIDATE = re.compile(
    r"__validate__|__validate_declare__|__validate_deploy__|__execute__"
)
_LIBCALL = re.compile(r"library_call_syscall|call_contract_syscall|\bcall_contract\b")
_REPLACE_CLASS = re.compile(r"\breplace_class(?:_syscall)?\b")
_ORACLE = re.compile(
    r"(?i)get_data_median|get_data\b|get_spot_median|get_spot\b|PragmaOracle"
    r"|IPragma|Empiric|SpotEntry|DataType::"
)
_NONCE = re.compile(r"(?i)\bnonce\b|processed|consumed|already_|replay")

# Function-name heuristic for privileged (owner-gated) entry points.
_PRIVILEGED = re.compile(
    r"(?i)owner|admin|upgrade|replace_class|pause|unpause|set_|mint|burn"
    r"|withdraw|rescue|sweep|blacklist|whitelist|fee"
)


def _severity(category: str) -> str:
    cat = taxonomy.CATEGORIES.get(category)
    return cat.default_severity if cat is not None else "info"


def _build_actors(blob: str, fp: dict) -> list[dict]:
    """Seed the Starknet actor set from source signals + the fingerprint."""
    externals: list[str] = sorted(fp.get("externalFunctions") or [])
    l1_handlers: list[str] = sorted(fp.get("l1Handlers") or [])
    privileged = sorted(f for f in externals if _PRIVILEGED.search(f))
    open_entry = sorted(f for f in externals if f not in set(privileged))

    actors: list[dict] = []

    # The arbitrary caller — identified by get_caller_address on every entry
    # point. Always present: any external function is reachable by an untrusted
    # address.
    actors.append({
        "name": "caller",
        "identity": "get_caller_address",
        "trustLevel": "untrusted",
        "powers": open_entry,
        "category": "access-control",
    })

    # The contract owner / admin — the privileged principal behind ownership
    # guards. Seeded when an ownership guard or an owner/admin storage var shows
    # up, or a privileged entry point exists.
    storage_owner = any(
        _OWNER.search(v) for v in (fp.get("storageVars") or [])
    )
    if privileged or storage_owner or bool(_OWNER.search(blob)):
        actors.append({
            "name": "owner/admin",
            "identity": "assert_only_owner / stored owner == get_caller_address",
            "trustLevel": "trusted",
            "powers": privileged,
            "category": "access-control",
        })

    # The L1 sender — the L1 contract whose message drives an #[l1_handler].
    if l1_handlers:
        actors.append({
            "name": "l1-sender",
            "identity": "l1_handler from_address (L1 message sender)",
            "trustLevel": "semi-trusted",
            "powers": l1_handlers,
            "category": "l1-handler-auth",
        })

    # The account-abstraction validator — __validate__ / __execute__ gate.
    if _VALIDATE.search(blob):
        actors.append({
            "name": "aa-validator",
            "identity": "__validate__ / __execute__",
            "trustLevel": "semi-trusted",
            "powers": ["__validate__", "__execute__"],
            "category": "account-abstraction",
        })

    return actors


def _build_trust_boundaries(blob: str, fp: dict) -> list[dict]:
    """Seed the Starknet trust boundaries, each tied to a taxonomy id."""
    boundaries: list[dict] = []
    l1_handlers: list[str] = sorted(fp.get("l1Handlers") or [])

    if _LIBCALL.search(blob):
        boundaries.append({
            "name": "class-hash call (library_call / call_contract)",
            "category": "library-call-upgrade",
            "crossing": "control flow -> foreign class hash",
            "description": (
                "library_call / call_contract dispatches to a class hash; an "
                "attacker-influenced or unvalidated hash hands control to code "
                "outside the audited class."
            ),
            "severity": _severity("library-call-upgrade"),
        })

    if l1_handlers or _L1_SEND.search(blob):
        boundaries.append({
            "name": "L1<->L2 messaging",
            "category": "l1l2-message-replay",
            "crossing": "L1 <-> L2",
            "description": (
                "Messages cross between L1 and L2 via #[l1_handler] and "
                "send_message_to_l1; the L1 sender is untrusted until "
                "from_address is checked and each message must be consumed once."
            ),
            "severity": _severity("l1l2-message-replay"),
            "l1Handlers": l1_handlers,
        })

    if _REPLACE_CLASS.search(blob):
        boundaries.append({
            "name": "upgrade path (replace_class)",
            "category": "upgrade-authority",
            "crossing": "current class -> replacement class",
            "description": (
                "replace_class swaps the contract's code (and re-interprets its "
                "storage layout); an unauthorized or layout-incompatible "
                "replacement takes over the contract."
            ),
            "severity": _severity("upgrade-authority"),
        })

    if _ORACLE.search(blob):
        boundaries.append({
            "name": "oracle (Pragma / Empiric)",
            "category": "oracle-validation",
            "crossing": "external price feed -> value math",
            "description": (
                "A Pragma / Empiric oracle price crosses into value math; a "
                "stale, low-confidence, or single-source price is an untrusted "
                "input until staleness / confidence is checked."
            ),
            "severity": _severity("oracle-validation"),
        })

    return boundaries


def _build_invariants(blob: str, fp: dict) -> list[dict]:
    """The four core Starknet invariants, each tied to a taxonomy id.

    ``applies`` records whether the contract exhibits the relevant surface, so a
    reviewer can tell a structurally-irrelevant invariant from one that is live.
    """
    has_l1 = bool(fp.get("l1Handlers")) or bool(_L1_SEND.search(blob))
    has_replace = bool(_REPLACE_CLASS.search(blob))

    return [
        {
            "id": "felt-arith-bounds",
            "statement": (
                "Value arithmetic stays within u256 bounds; felt252 math never "
                "wraps the field prime and every felt->sized-int cast is "
                "range-checked."
            ),
            "category": "felt-overflow",
            "severity": _severity("felt-overflow"),
            "applies": True,
        },
        {
            "id": "storage-layout-stable",
            "statement": (
                "Storage layout is stable across a replace_class upgrade: no "
                "storage var moves address or changes type, so state survives "
                "the class swap."
            ),
            "category": "storage-collision",
            "severity": _severity("storage-collision"),
            "applies": has_replace,
        },
        {
            "id": "message-nonce-monotonic",
            "statement": (
                "Each L1->L2 message is consumed exactly once; the replay "
                "nonce / processed marker advances monotonically so a message "
                "cannot be replayed."
            ),
            "category": "l1l2-message-replay",
            "severity": _severity("l1l2-message-replay"),
            "applies": has_l1,
        },
        {
            "id": "no-unauthorized-replace-class",
            "statement": (
                "replace_class is only ever reached behind an owner / upgrader "
                "authorization gate; no unauthorized caller can swap the "
                "contract class."
            ),
            "category": "upgrade-authority",
            "severity": _severity("upgrade-authority"),
            "applies": has_replace,
        },
    ]


def _build_assumptions(blob: str, fp: dict) -> list[dict]:
    """Environment / trust assumptions implied by the detected boundaries."""
    assumptions: list[dict] = []
    l1 = bool(fp.get("l1Handlers")) or bool(_L1_SEND.search(blob))

    if l1:
        assumptions.append({
            "assumption": (
                "The L1 contract that sends messages to the l1_handlers is the "
                "trusted, expected bridge / messenger."
            ),
            "rationale": "any L1 contract can post a message; from_address is the only guard",
            "boundary": "l1-handler-auth",
        })
    if _ORACLE.search(blob):
        assumptions.append({
            "assumption": (
                "The Pragma / Empiric oracle reports fresh, honest prices within "
                "the configured staleness / confidence window."
            ),
            "rationale": "a stale or manipulated price would drive value math directly",
            "boundary": "oracle-validation",
        })
    if _REPLACE_CLASS.search(blob):
        assumptions.append({
            "assumption": (
                "replace_class is invoked only by an authorized upgrader and the "
                "replacement class preserves the storage layout."
            ),
            "rationale": "an unauthorized or incompatible class swap takes over the contract",
            "boundary": "upgrade-authority",
        })
    if _OWNER.search(blob):
        assumptions.append({
            "assumption": "The contract owner / admin key(s) are not compromised and act honestly.",
            "rationale": "privileged entry points trust get_caller_address == stored owner",
            "boundary": "access-control",
        })
    if _VALIDATE.search(blob):
        assumptions.append({
            "assumption": (
                "The account's __validate__ fully verifies the transaction "
                "signature before __execute__ runs."
            ),
            "rationale": "account abstraction moves signature checking into the contract",
            "boundary": "account-abstraction",
        })

    # Always-present platform assumption.
    assumptions.append({
        "assumption": "The Starknet sequencer does not censor or reorder transactions adversarially.",
        "rationale": "a single sequencer orders L2 transactions today",
        "boundary": "mev-ordering",
    })
    return assumptions


def run_threat_model(
    program_dir: Path,
    abi_path: Path | None = None,
) -> dict:
    """Build the Cairo p2 threat-model artefact dict for *program_dir*.

    Returns ``{protocol, network, edition, actors, trustBoundaries, invariants,
    assumptions}``. Actors and trust boundaries are seeded from the fingerprint
    plus a source scan; invariants and assumptions are tied to the Cairo
    taxonomy.
    """
    program_dir = Path(program_dir).resolve()
    fp = run_fingerprint(program_dir, abi_path=abi_path)
    sources = source.load_contract(program_dir)
    blob = "\n".join(sf.text for sf in sources)

    return {
        "protocol": fp.get("protocol", program_dir.name),
        "network": "starknet",
        "edition": fp.get("edition", ""),
        "actors": _build_actors(blob, fp),
        "trustBoundaries": _build_trust_boundaries(blob, fp),
        "invariants": _build_invariants(blob, fp),
        "assumptions": _build_assumptions(blob, fp),
    }
