"""TON contract threat model (Phase 2, p2).

Produces a TON-specific p2 threat-model artefact for a FunC/Tact program.
Like the other seamed packs, there is no single canonical interface artefact,
so the model is seeded heuristically from the recovered function model in
:mod:`audit_core.ton.source` and tied to the pack's taxonomy in
:mod:`audit_core.ton.taxonomy`.

The output is a plain ``dict`` with four sections:

``actors``
    Who can act on the program: any account that can send it a message, the
    contract owner/admin, and the code-replacement (upgrade) authority.
``trustBoundaries``
    Where control or data crosses into attacker-influenced territory: the
    incoming message body, ``recv_external`` handling, outbound message
    construction, sender-identity extraction, and bounce/failure handling.
``invariants``
    Properties that must hold: native-value conservation, state-commit
    ordering vs. outbound sends, arithmetic bounds, bounded iteration, replay
    protection, and bounce handling.
``assumptions``
    Environmental assumptions the program relies on, with a best-effort
    ``enforcedInCode`` flag.

Each trust boundary and invariant references a taxonomy category id so the
artefact carries the same stable category tags the detectors emit. Detection
is heuristic (regex over the recovered source); every "present"/evidence
signal is a lead, not ground truth.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from audit_core.ton import source, taxonomy
from audit_core.ton.checks._common import EQUAL_SLICES, has_auth_guard
from audit_core.ton.detectors import SourceFile
from audit_core.ton.source import TonFn

# ── signal patterns (heuristic) ──────────────────────────────────────────────

_OWNER = re.compile(r"\b(owner|admin|authority|governance|guardian)\b", re.IGNORECASE)

# Reading the incoming message body: op/payload extraction (FunC) or a `msg.`
# field access (Tact).
_MSG_BODY_READ = re.compile(
    r"in_msg_body\s*~\s*load_\w+\s*\(|in_msg_body\s*\.\s*load_\w+\s*\(|\bmsg\s*\.\s*\w+\b"
)

# Outbound message construction / dispatch.
_SEND_CALL = re.compile(
    r"\bsend_raw_message\s*\(|self\s*\.\s*(?:send|reply|forward)\s*\(|\bsend\s*\("
)

# Sender-identity extraction/verification (the FunC low-level idiom).
_SENDER_SIGNAL = re.compile(
    r"sender_address\b|" + EQUAL_SLICES + r"|\bsender\s*\(\s*\)"
)

# Bounce / failure handling.
_BOUNCE_SIGNAL = re.compile(r"flags\s*&\s*1\b|\bbounced\b", re.IGNORECASE)

_CHECKED_ARITH = re.compile(r"\bmuldiv\w*\s*\(")

_SEQNO = re.compile(r"\bseqno\b|\bnonce\b", re.IGNORECASE)


def _hay(fn: TonFn) -> str:
    """All searchable text for one function."""
    return f"{fn.name}\n{fn.params}\n{fn.body}"


def _matching(fns: list[TonFn], pat: re.Pattern[str]) -> list[TonFn]:
    """Functions whose name / params / body match *pat*, in source order."""
    return [fn for fn in fns if pat.search(_hay(fn))]


def _evidence(fns: list[TonFn], *, limit: int = 12) -> list[dict[str, Any]]:
    """Deterministic evidence rows for *fns* (enclosing fn + location)."""
    rows = [
        {"context": fn.name, "file": fn.file, "line": fn.line} for fn in fns
    ]
    rows.sort(key=lambda r: (r["file"], r["line"], r["context"]))
    return rows[:limit]


def _boundary(
    name: str,
    description: str,
    category: str,
    fns: list[TonFn],
    *,
    present: bool | None = None,
) -> dict[str, Any]:
    """One trust boundary, tied to a taxonomy category."""
    cat = taxonomy.get(category)
    return {
        "name": name,
        "description": description,
        "category": category,
        "categoryTitle": cat.title,
        "severity": cat.default_severity,
        "present": bool(fns) if present is None else present,
        "evidence": _evidence(fns),
    }


def _invariant(inv_id: str, statement: str, category: str) -> dict[str, Any]:
    """One invariant, tied to a taxonomy category (severity/rationale reused)."""
    cat = taxonomy.get(category)
    return {
        "id": inv_id,
        "statement": statement,
        "category": category,
        "categoryTitle": cat.title,
        "severity": cat.default_severity,
        "rationale": cat.summary,
    }


def _actors(fns: list[TonFn], text: str, upgrade_fns: list[TonFn]) -> list[dict[str, Any]]:
    """Actors: message sender, owner/admin, upgrade authority."""
    entrypoints = sorted({fn.name for fn in fns if fn.kind in source.ENTRY_KINDS})
    owner_gated = sorted({fn.name for fn in fns if has_auth_guard(fn.body)})
    upgrade_names = sorted({fn.name for fn in upgrade_fns})

    return [
        {
            "name": "message sender",
            "description": (
                "Any account (or contract) that can send this contract an "
                "internal message. Untrusted unless an explicit sender/owner "
                "check gates the entrypoint."
            ),
            "trust": "untrusted",
            "category": "access-control",
            "powers": entrypoints,
        },
        {
            "name": "contract owner / admin",
            "description": (
                "The privileged principal gated by owner/admin/authority "
                "checks; can drive owner-only entrypoints."
            ),
            "trust": "trusted-privileged",
            "category": "access-control",
            "present": bool(_OWNER.search(text)),
            "powers": owner_gated,
        },
        {
            "name": "code-replacement (upgrade) authority",
            "description": (
                "The principal permitted to call set_code()/setCode() and "
                "replace the contract's logic for future transactions. Full "
                "control over the contract going forward."
            ),
            "trust": "trusted-privileged",
            "category": "upgrade-authority",
            "present": bool(upgrade_fns),
            "powers": upgrade_names,
        },
    ]


def _trust_boundaries(fns: list[TonFn]) -> list[dict[str, Any]]:
    """Trust boundaries: incoming message body, recv_external, outbound
    sends, sender identity, and bounce/failure handling."""
    external_fns = [fn for fn in fns if fn.kind == "recv_external"]
    return [
        _boundary(
            "incoming message body",
            "The opcode + payload of an inbound message (FunC "
            "in_msg_body/Tact message struct fields). Attacker-influenced "
            "and must be validated before use.",
            "input-validation",
            _matching(fns, _MSG_BODY_READ),
        ),
        _boundary(
            "external message handling (recv_external)",
            "Messages with no on-chain sender at all -- trust is entirely a "
            "function of what the contract checks (typically a seqno/nonce) "
            "before calling accept_message().",
            "replay-seqno",
            external_fns,
        ),
        _boundary(
            "outbound message construction",
            "Every send_raw_message()/self.send(...) site: the destination, "
            "value, and mode bits chosen here determine whether a failed "
            "delivery is tolerated or bricks the contract.",
            "improper-message-mode",
            _matching(fns, _SEND_CALL),
        ),
        _boundary(
            "sender identity extraction",
            "Where the message sender's address is parsed out of "
            "in_msg_full (FunC) or read via sender() (Tact) and compared "
            "against an expected/stored address.",
            "unchecked-sender",
            _matching(fns, _SENDER_SIGNAL),
        ),
        _boundary(
            "bounce / failure handling",
            "Whether a failed outbound delivery (the bounced flag on a "
            "returned message, or Tact's bounced() receiver) is ever "
            "examined.",
            "missing-bounce-handling",
            _matching(fns, _BOUNCE_SIGNAL),
        ),
    ]


def _invariants() -> list[dict[str, Any]]:
    """Invariants tied to taxonomy categories."""
    return [
        _invariant(
            "inv-value-conservation",
            "Total TON value accounted by the contract equals the sum of "
            "credited positions: no path mints or burns value implicitly, "
            "and every accepted deposit (msg_value) has a matching "
            "withdrawal path.",
            "native-value-accounting",
        ),
        _invariant(
            "inv-state-committed-before-send",
            "Persistent storage is committed (set_data()/self.field = ...) "
            "before any outbound message is sent, so a subsequent inbound "
            "message (including a bounce) never observes stale state.",
            "reentrancy",
        ),
        _invariant(
            "inv-arithmetic-bounds",
            "Amount-like arithmetic uses muldiv/an explicit range guard; an "
            "unguarded add/sub/mul on value must not silently produce a "
            "logically wrong result.",
            "unchecked-arithmetic",
        ),
        _invariant(
            "inv-bounded-iteration",
            "Iteration over caller-controlled collections (repeat/while/"
            "foreach) is length-bounded, so no caller can grief an "
            "entrypoint into exceeding the transaction's gas limit.",
            "dos-griefing",
        ),
        _invariant(
            "inv-replay-protection",
            "Every recv_external handler checks a seqno/nonce and rejects "
            "an out-of-order or already-seen value before calling "
            "accept_message().",
            "replay-seqno",
        ),
        _invariant(
            "inv-bounce-handled",
            "Every entrypoint that sends a message also handles the case "
            "where delivery bounces back, so a failure is never silently "
            "swallowed.",
            "missing-bounce-handling",
        ),
    ]


def _assumptions(fns: list[TonFn], text: str) -> list[dict[str, Any]]:
    """Environmental assumptions with a best-effort enforced-in-code flag."""
    external_fns = [fn for fn in fns if fn.kind == "recv_external"]
    return [
        {
            "assumption": (
                "Amount arithmetic uses muldiv/an explicit range guard "
                "rather than bare +/-/* on value-carrying operands."
            ),
            "rationale": (
                "The TVM traps raw word-width overflow, but a plain "
                "'+'/'-'/'*' gives no guarantee the *logical* result "
                "(fee/share math) is correct."
            ),
            "enforcedInCode": bool(_CHECKED_ARITH.search(text)),
        },
        {
            "assumption": (
                "The message sender's identity is extracted and verified "
                "(equal_slices()/sender()) before a state change or send is "
                "made on its behalf."
            ),
            "rationale": (
                "recv_internal gets no ambient caller identity; an "
                "unverified sender means the message could have come from "
                "anyone."
            ),
            "enforcedInCode": bool(_SENDER_SIGNAL.search(text)),
        },
        {
            "assumption": (
                "Entrypoints are callable by anyone unless an explicit "
                "owner/admin authorization check gates them."
            ),
            "rationale": (
                "There is no ambient access control; a missing guard on a "
                "state-mutating entrypoint is exploitable."
            ),
            "enforcedInCode": any(
                fn.kind in source.ENTRY_KINDS and has_auth_guard(fn.body) for fn in fns
            ),
        },
        {
            "assumption": (
                "recv_external checks a seqno/nonce before calling "
                "accept_message(); otherwise any external message is "
                "accepted and can be replayed."
            ),
            "rationale": (
                "accept_message() commits the transaction's gas to the "
                "message; past that point a throw no longer reverts it for "
                "free, so the check must happen first."
            ),
            "enforcedInCode": any(_SEQNO.search(fn.body) for fn in external_fns),
        },
    ]


def run_threat_model(
    program_dir: Path,
    *,
    sources: list[SourceFile] | None = None,
) -> dict[str, Any]:
    """Build the TON p2 threat model for the program at *program_dir*.

    Reads every ``.fc``/``.func``/``.tact`` file under *program_dir* (or uses
    *sources* when provided, e.g. from tests) and returns a dict with
    ``actors``, ``trustBoundaries``, ``invariants``, and ``assumptions``.
    """
    program_dir = Path(program_dir)
    if sources is None:
        sources = source.load_program(program_dir)
    fns = source.exported_functions(sources)
    text = source.joined_text(sources)
    upgrade_fns = _matching(fns, source.UPGRADE_SIGNAL_RE)

    return {
        "actors": _actors(fns, text, upgrade_fns),
        "trustBoundaries": _trust_boundaries(fns),
        "invariants": _invariants(),
        "assumptions": _assumptions(fns, text),
    }
