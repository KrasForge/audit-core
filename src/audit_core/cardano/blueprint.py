"""Parse the CIP-57 Plutus blueprint (``plutus.json``) emitted by ``aiken build``.

``aiken build`` writes a CIP-57 *blueprint* — the machine-readable interface for
a Cardano/Aiken project: its validators (each with a datum / redeemer / compiled
hash and optional parameters) plus a ``definitions`` schema table. This module
parses it into a structured shape so fingerprinting and detection can reason
about the real on-chain interface (validators, their datum/redeemer schemas, and
parameterisation) rather than only the source. Offline and defensive: malformed
or partial input yields an empty/partial blueprint, never a raise.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class BlueprintValidator:
    title: str
    has_datum: bool = False
    datum_schema: str = ""
    has_redeemer: bool = False
    redeemer_schema: str = ""
    parameters: list[str] = field(default_factory=list)
    hash: str = ""


@dataclass(frozen=True)
class Blueprint:
    title: str = ""
    version: str = ""
    plutus_version: str = ""
    validators: list[BlueprintValidator] = field(default_factory=list)
    definitions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _schema_ref(arg: object) -> tuple[bool, str]:
    """Return ``(present, rendered_schema_ref)`` for a datum/redeemer arg."""
    if not isinstance(arg, dict):
        return False, ""
    schema = arg.get("schema")
    if isinstance(schema, dict):
        ref = schema.get("$ref") or schema.get("dataType") or ""
        return True, str(ref).rsplit("/", 1)[-1]
    return True, str(arg.get("title", ""))


def parse_blueprint(data: dict[str, Any]) -> Blueprint:
    """Parse a CIP-57 ``plutus.json`` object into a :class:`Blueprint`."""
    if not isinstance(data, dict):
        return Blueprint()
    preamble = data.get("preamble")
    preamble = preamble if isinstance(preamble, dict) else {}

    validators: list[BlueprintValidator] = []
    for v in data.get("validators") or []:
        if not isinstance(v, dict):
            continue
        has_d, d_schema = _schema_ref(v.get("datum"))
        has_r, r_schema = _schema_ref(v.get("redeemer"))
        params = [
            str(p.get("title", "")) for p in (v.get("parameters") or [])
            if isinstance(p, dict)
        ]
        validators.append(BlueprintValidator(
            title=str(v.get("title", "")),
            has_datum=has_d,
            datum_schema=d_schema,
            has_redeemer=has_r,
            redeemer_schema=r_schema,
            parameters=params,
            hash=str(v.get("hash", "")),
        ))

    defs = data.get("definitions")
    definitions = sorted(defs.keys()) if isinstance(defs, dict) else []

    return Blueprint(
        title=str(preamble.get("title", "")),
        version=str(preamble.get("version", "")),
        plutus_version=str(preamble.get("plutusVersion", "")),
        validators=validators,
        definitions=[str(d) for d in definitions],
    )


def find_blueprint(program_dir: Path) -> Path | None:
    """Locate the ``plutus.json`` blueprint emitted by ``aiken build``."""
    for pattern in ("plutus.json", "*/plutus.json", "**/plutus.json"):
        hits = sorted(program_dir.glob(pattern))
        if hits:
            return hits[0]
    return None


def load_blueprint(program_dir: Path, path: Path | None = None) -> Blueprint | None:
    """Load + parse the blueprint from a built project, or ``None`` if absent."""
    p = path or find_blueprint(program_dir)
    if p is None or not p.is_file():
        return None
    try:
        return parse_blueprint(json.loads(p.read_text()))
    except (json.JSONDecodeError, OSError, ValueError):
        return None
