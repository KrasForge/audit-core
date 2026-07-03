"""Parse an Anchor IDL into a structured model.

The Anchor IDL is a JSON description of a Solana program: its instructions,
the accounts each instruction touches, the on-chain account (state) types, and
any user-defined types. It is the Solana analog of an EVM ABI, and it is the
starting point for almost every Anchor-aware check (selector/discriminator
overlap, signer/writable analysis, PDA seed review).

Anchor has shipped two account-metadata spellings over its lifetime:

* legacy (<= 0.29): ``{"name": ..., "isMut": bool, "isSigner": bool}``
* current (0.30+): ``{"name": ..., "writable": bool, "signer": bool}``

This parser normalizes both into a single :class:`IdlAccountMeta` shape so
downstream code never has to branch on the source version. It is pure stdlib
and reuses :mod:`audit_core.solana.keys` for discriminator derivation, so a
discriminator absent from the IDL is still filled in deterministically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from audit_core.solana.keys import account_discriminator, instruction_discriminator


@dataclass(frozen=True)
class IdlAccountMeta:
    """One account slot referenced by an instruction."""

    name: str
    writable: bool
    signer: bool
    optional: bool = False
    pda: bool = False


@dataclass(frozen=True)
class IdlField:
    """A named field of an account type, argument list, or user type."""

    name: str
    type: Any


@dataclass(frozen=True)
class IdlInstruction:
    """An Anchor instruction handler."""

    name: str
    discriminator: str
    accounts: list[IdlAccountMeta] = field(default_factory=list)
    args: list[IdlField] = field(default_factory=list)


@dataclass(frozen=True)
class IdlAccount:
    """An on-chain account (state) type declared by the program."""

    name: str
    discriminator: str
    fields: list[IdlField] = field(default_factory=list)


@dataclass(frozen=True)
class IdlType:
    """A user-defined type (struct or enum) declared by the program."""

    name: str
    kind: str
    fields: list[IdlField] = field(default_factory=list)


@dataclass(frozen=True)
class Idl:
    """A parsed Anchor IDL."""

    name: str
    version: str
    program_id: str | None
    instructions: list[IdlInstruction] = field(default_factory=list)
    accounts: list[IdlAccount] = field(default_factory=list)
    types: list[IdlType] = field(default_factory=list)


def _account_meta(entry: dict[str, Any]) -> IdlAccountMeta:
    """Normalize one instruction account entry across IDL versions."""
    writable = bool(entry.get("writable", entry.get("isMut", False)))
    signer = bool(entry.get("signer", entry.get("isSigner", False)))
    optional = bool(entry.get("optional", entry.get("isOptional", False)))
    pda = "pda" in entry or "seeds" in entry
    return IdlAccountMeta(
        name=str(entry.get("name", "")),
        writable=writable,
        signer=signer,
        optional=optional,
        pda=pda,
    )


def _fields(entries: list[dict[str, Any]]) -> list[IdlField]:
    return [IdlField(name=str(e.get("name", "")), type=e.get("type")) for e in entries]


def _type_fields(type_def: dict[str, Any]) -> tuple[str, list[IdlField]]:
    """Return ``(kind, fields)`` for a struct/enum type definition body."""
    kind = str(type_def.get("kind", "struct"))
    if kind == "struct":
        return kind, _fields(type_def.get("fields", []) or [])
    # Enums carry ``variants`` rather than ``fields``; expose variant names as
    # fields with no payload type so callers get a uniform shape.
    variants = type_def.get("variants", []) or []
    return kind, [IdlField(name=str(v.get("name", "")), type=v.get("fields")) for v in variants]


def _hex_discriminator(raw: Any) -> str | None:
    """Convert an IDL-provided discriminator (byte list) to hex, if present."""
    if isinstance(raw, list) and raw:
        try:
            return bytes(int(b) & 0xFF for b in raw).hex()
        except (TypeError, ValueError):
            return None
    if isinstance(raw, str) and raw:
        return raw
    return None


def parse_idl(data: dict[str, Any]) -> Idl:
    """Parse a decoded Anchor IDL ``dict`` into an :class:`Idl` model.

    Handles both the legacy and 0.30+ account-metadata conventions and both
    the ``metadata.address`` (0.30+) and top-level program-id placements.
    Discriminators present in the IDL are used verbatim; those missing are
    derived deterministically from the name.
    """
    metadata = data.get("metadata", {}) or {}
    program_id = data.get("address") or metadata.get("address") or data.get("programId")

    instructions: list[IdlInstruction] = []
    for ix in data.get("instructions", []) or []:
        name = str(ix.get("name", ""))
        disc = _hex_discriminator(ix.get("discriminator")) or instruction_discriminator(name)
        instructions.append(
            IdlInstruction(
                name=name,
                discriminator=disc,
                accounts=[_account_meta(a) for a in ix.get("accounts", []) or []],
                args=_fields(ix.get("args", []) or []),
            )
        )

    accounts: list[IdlAccount] = []
    for acc in data.get("accounts", []) or []:
        name = str(acc.get("name", ""))
        disc = _hex_discriminator(acc.get("discriminator")) or account_discriminator(name)
        # In 0.30+ IDLs the account's fields live in the shared ``types`` table
        # rather than inline; fall back to that when no inline type is present.
        type_def = acc.get("type")
        if not type_def:
            type_def = _lookup_type(data, name)
        fields = _fields((type_def or {}).get("fields", []) or [])
        accounts.append(IdlAccount(name=name, discriminator=disc, fields=fields))

    types: list[IdlType] = []
    for t in data.get("types", []) or []:
        name = str(t.get("name", ""))
        kind, fields = _type_fields(t.get("type", {}) or {})
        types.append(IdlType(name=name, kind=kind, fields=fields))

    return Idl(
        name=str(metadata.get("name") or data.get("name", "")),
        version=str(metadata.get("version") or data.get("version", "")),
        program_id=program_id,
        instructions=instructions,
        accounts=accounts,
        types=types,
    )


def _lookup_type(data: dict[str, Any], name: str) -> dict[str, Any] | None:
    for t in data.get("types", []) or []:
        if t.get("name") == name:
            type_def = t.get("type")
            return type_def if isinstance(type_def, dict) else None
    return None
