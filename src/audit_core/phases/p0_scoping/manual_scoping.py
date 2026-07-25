"""
Phase 0C — Manual Scoping Sign-Off

Records the auditor/client agreement on the engagement boundary:
  0C.1 — Client scope sign-off       (agreed in-scope set, commit, date)
  0C.2 — Out-of-scope acknowledgements + assumptions

→ writes ``scope-signoff.json``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import OutOfScopeAck, ScopeSignoff
from audit_core.runner import log, save_raw

PHASE = "0C"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── untrusted-JSON coercion ────────────────────────────────────────────────
# scope.json / scope-conflicts.json are hand-written or platform-exported and
# reach us straight from ``json.loads`` (the CLI and MCP loaders annotate the
# result ``-> dict`` but never check it), so every read below has to survive an
# arbitrary JSON shape. Mirrors the helpers the sibling 0A/0B modules use.


def _as_dict(value: object) -> dict:
    """Coerce an untrusted JSON value to a dict — ``{}`` for null/non-object."""
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list:
    """Coerce an untrusted JSON value to a list — ``[]`` for null/non-array."""
    return value if isinstance(value, list) else []


def _as_str(value: object) -> str:
    """Coerce an untrusted JSON value to a str — ``""`` for null/non-string."""
    return value if isinstance(value, str) else ""


def _as_str_list(value: object) -> list[str]:
    """The string members of an untrusted JSON array — ``[]`` for a non-array.

    A bare string is rejected, *not* treated as a one-element list: iterating
    one yields its characters.
    """
    return [s for s in value if isinstance(s, str)] if isinstance(value, list) else []


def _render_summary(signoff: ScopeSignoff, missing: list[str]) -> str:
    """A human-readable digest for ``raw/`` — deliberately *not* the JSON
    artefact (the caller owns the canonical ``scope-signoff.json`` write).

    ``raw/`` used to receive a byte-identical re-serialisation of that artefact,
    which wasted the one slot meant to hold the readable view and broke the
    convention the 0B sibling establishes. (#3081)
    """
    def _field(value: str) -> str:
        return value or "(unspecified)"

    lines = [
        "Phase 0C — manual scoping sign-off",
        "",
        f"client   : {_field(signoff.client)}",
        f"auditor  : {_field(signoff.auditor)}",
        f"date     : {_field(signoff.date)}",
        f"commit   : {_field(signoff.commit)}",
        f"signed   : {'yes' if signoff.signed else 'no'}",
    ]
    if missing:
        # Name the blanks so an unsigned record explains itself. (#3123)
        lines.append(f"  unsigned — missing: {', '.join(missing)}")
    lines += [
        "",
        f"agreed in-scope           : {len(signoff.agreedInScope)}",
    ]
    for path in signoff.agreedInScope:
        lines.append(f"  - {path}")
    lines.append(
        f"out-of-scope acks         : {len(signoff.outOfScopeAcknowledgements)}"
    )
    for ack in signoff.outOfScopeAcknowledgements:
        lines.append(f"  - {ack.item}" + (f"  ({ack.reason})" if ack.reason else ""))
    lines.append(f"assumptions               : {len(signoff.assumptions)}")
    for assumption in signoff.assumptions:
        lines.append(f"  - {assumption}")
    return "\n".join(lines) + "\n"


def run_manual_scoping(
    repo: Path,
    scope: dict,
    *,
    conflicts: dict | None = None,
    client: str = "",
    auditor: str = "",
    date: str = "",
    commit: str = "",
    agreed_in_scope: list[str] | None = None,
    assumptions: list[str] | None = None,
    out_of_scope_acks: list[dict] | None = None,
    output_dir: Path | None = None,
) -> ScopeSignoff:
    """Phase 0C — assemble the client scope sign-off record → ScopeSignoff."""
    _log("assembling scope sign-off record")

    # ``scope or {}`` only rescued *falsy* values, so a scope.json holding a
    # top-level array — or a scope-conflicts.json that is one — raised
    # AttributeError out of the phase instead of degrading the way 0B does.
    # (#2841)
    scope = _as_dict(scope)
    conflicts = _as_dict(conflicts)

    # Default the agreed in-scope set to the auto-derived scope. An explicit
    # list wins even when empty ("the auditor agreed to nothing"); anything
    # else — absent, or malformed — falls back. ``inScope`` written as a bare
    # string used to be iterated character-by-character, signing off
    # "src/Vault.sol" as 13 single-character entries. (#2838)
    agreed = (
        _as_str_list(agreed_in_scope) if isinstance(agreed_in_scope, list)
        else _as_str_list(scope.get("inScope"))
    )

    # Default the verified commit from scope.target — which is only a commit
    # when it is an object; a bare ``"target": "0xdeadbeef"`` string is truthy
    # and used to blow up on ``.get``. (#2841)
    resolved_commit = commit or _as_str(_as_dict(scope.get("target")).get("commit"))

    # Default assumptions from scope; keep any explicit ones first.
    combined_assumptions: list[str] = list(_as_str_list(assumptions))
    for a in _as_str_list(scope.get("assumptions")):
        if a not in combined_assumptions:
            combined_assumptions.append(a)

    # Out-of-scope acknowledgements: explicit + scope.outOfScope +
    # dependencies the reconciliation recommended excluding.
    acks: list[OutOfScopeAck] = []
    seen: set[str] = set()

    def _add_ack(item: str, reason: str = "", assumption: str = "") -> None:
        if not item or item in seen:
            return
        seen.add(item)
        acks.append(OutOfScopeAck(item=item, reason=reason, assumption=assumption))

    for a in _as_list(out_of_scope_acks):
        if isinstance(a, dict):
            _add_ack(
                _as_str(a.get("item")), _as_str(a.get("reason")),
                _as_str(a.get("assumption")),
            )
        elif isinstance(a, str):
            _add_ack(a)

    # ``outOfScope`` as a bare string used to acknowledge one carve-out per
    # character ("test/" → four acks). (#2838)
    for item in _as_str_list(scope.get("outOfScope")):
        _add_ack(item, reason="declared out-of-scope in scope.json")

    for dep in _as_list(conflicts.get("dependencyReconciliation")):
        if isinstance(dep, dict) and dep.get("recommendation") == "exclude":
            # The ack was keyed on ``name`` alone, so a dependency declared by
            # path only (hand-written or SBOM-derived) reduced to the empty
            # item ``_add_ack`` drops — the reconciliation said "exclude" and
            # the client signed off never having seen it. Fall back to the
            # path, and to the default reason when it is present-but-empty.
            # (#3057)
            _add_ack(
                _as_str(dep.get("name")) or _as_str(dep.get("path")),
                reason=(_as_str(dep.get("reason"))
                        or "dependency excluded from scope"),
            )

    resolved_client = client or _as_str(
        _as_dict(scope.get("engagement")).get("client")
    )
    # The gate was ``auditor and resolved_client`` alone, so a record with no
    # commit, no date and nothing agreed in scope was still emitted as
    # ``signed: true`` — a sign-off on an empty surface at an unspecified
    # revision on an unspecified date. ``signed`` is documented as "gate
    # satisfied", and the commit is the field that actually freezes the
    # reviewed surface, so every field that makes the record mean something is
    # part of the gate now; the blanks are named in the log and the raw/ digest
    # so an incomplete record reads as incomplete rather than as a signature.
    # (#3123)
    missing = [
        name for name, value in (
            ("client", resolved_client),
            ("auditor", auditor),
            ("date", date),
            ("commit", resolved_commit),
            ("agreedInScope", agreed),
        ) if not value
    ]
    signoff = ScopeSignoff(
        client=resolved_client,
        auditor=auditor,
        date=date,
        commit=resolved_commit,
        agreedInScope=agreed,
        outOfScopeAcknowledgements=acks,
        assumptions=combined_assumptions,
        signed=not missing,
    )

    if output_dir:
        save_raw(
            output_dir, "scope-signoff-summary", _render_summary(signoff, missing),
        )

    _log(
        f"sign-off: inScope={len(signoff.agreedInScope)} "
        f"acks={len(signoff.outOfScopeAcknowledgements)} "
        f"signed={signoff.signed}"
        + (f" (missing: {', '.join(missing)})" if missing else "")
    )
    return signoff
