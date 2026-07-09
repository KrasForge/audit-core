"""
Phase 0C — Manual Scoping Sign-Off

Records the auditor/client agreement on the engagement boundary:
  0C.1 — Client scope sign-off       (agreed in-scope set, commit, date)
  0C.2 — Out-of-scope acknowledgements + assumptions

→ writes ``scope-signoff.json``
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import OutOfScopeAck, ScopeSignoff
from audit_core.runner import log, save_raw

PHASE = "0C"


def _log(msg: str) -> None:
    log(PHASE, msg)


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

    scope = scope or {}
    conflicts = conflicts or {}

    # Default the agreed in-scope set to the auto-derived scope.
    agreed = agreed_in_scope
    if agreed is None:
        agreed = [s for s in (scope.get("inScope") or []) if isinstance(s, str)]

    # Default the verified commit from scope.target.
    resolved_commit = commit or (scope.get("target", {}) or {}).get("commit", "")

    # Default assumptions from scope; keep any explicit ones first.
    combined_assumptions: list[str] = list(assumptions or [])
    for a in scope.get("assumptions") or []:
        if isinstance(a, str) and a not in combined_assumptions:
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

    for a in out_of_scope_acks or []:
        if isinstance(a, dict):
            _add_ack(a.get("item", ""), a.get("reason", ""), a.get("assumption", ""))
        elif isinstance(a, str):
            _add_ack(a)

    for item in scope.get("outOfScope") or []:
        if isinstance(item, str):
            _add_ack(item, reason="declared out-of-scope in scope.json")

    for dep in conflicts.get("dependencyReconciliation") or []:
        if isinstance(dep, dict) and dep.get("recommendation") == "exclude":
            _add_ack(
                dep.get("name", ""),
                reason=dep.get("reason", "dependency excluded from scope"),
            )

    resolved_client = client or (scope.get("engagement", {}) or {}).get("client", "")
    signoff = ScopeSignoff(
        client=resolved_client,
        auditor=auditor,
        date=date,
        commit=resolved_commit,
        agreedInScope=agreed,
        outOfScopeAcknowledgements=acks,
        assumptions=combined_assumptions,
        signed=bool(auditor and resolved_client),
    )

    if output_dir:
        save_raw(
            output_dir, "scope-signoff-summary",
            json.dumps(signoff.to_dict(), indent=2),
        )

    _log(
        f"sign-off: inScope={len(signoff.agreedInScope)} "
        f"acks={len(signoff.outOfScopeAcknowledgements)} "
        f"signed={signoff.signed}"
    )
    return signoff
