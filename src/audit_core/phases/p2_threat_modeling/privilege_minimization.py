"""Phase 2.13 — least-privilege minimization over the p1/p2 role model.

"Which granted privileges are excessive" is a core threat-model deliverable, and
the solver for it — ``logic/privilege.py`` (#2091) — was written and then
imported by nothing. p2 already had both halves of its input and never joined
them: p1's ``control_plane_scan`` records, per power, the modifier or role check
that ties the power to the actor (``Actor.enforcedBy``), and p2's privilege
matrix records what each power reaches (``canSteal`` / ``canFreeze`` /
``canBrick``). This orchestrator joins them and runs the minimization. (#3377)

The mapping onto ``minimize_role(role, actions, granted, escalation)`` is:

* **granted** — everything in ``Actor.powers``.
* **actions** — the powers that carry an ``enforcedBy`` guard. A guard is the
  observable fact that some code path requires *this role* for that capability,
  so the union of those is the least-privilege grant the role must keep.
* **escalation** — the powers whose privilege-matrix row can steal, freeze or
  brick, plus the ones whose name is an upgrade or ownership handover. These are
  the highest-value removals, which is what "ranked by blast radius" means.

The honest edge case is a role with **no** enforced power at all, which happens
when the role came from ``scope.json``'s actor declarations rather than from a
guard in the source. Minimizing it would report its entire grant set as
excessive, which is a detection gap wearing the costume of a finding. Such roles
are separated into ``unverifiedRoles`` and contribute no excess.

Functional core / imperative shell: :func:`build_privilege_minimization` is pure
and :func:`run_privilege_minimization` does the I/O. Pure Python throughout, so
there is no optional solver binary to degrade on; what degrades is an absent or
actor-less control-plane scan, which records ``status="skipped"``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.logic.privilege import minimize_all
from audit_core.models import (
    ExcessiveGrant,
    PrivilegeMinimization,
    RoleGrant,
    RoleMinimization,
)
from audit_core.runner import log

PHASE = "2.13"

#: A capability whose *name* is an upgrade or an ownership handover. Those two
#: reach further than anything the privilege matrix flags: an upgrade rewrites
#: the code that every other guard lives in, and an ownership transfer hands over
#: every other grant at once. The matrix keywords do not cover either, so a
#: name test carries them.
_UPGRADE_NAME = re.compile(
    r"upgrade|setimplementation|upgradeto|initialize\b|transferownership"
    r"|renounceownership|setadmin|grantrole",
    re.IGNORECASE,
)

#: Privilege-matrix flag to the blast-radius label it contributes.
_MATRIX_REACH: tuple[tuple[str, str], ...] = (
    ("canSteal", "value"),
    ("canFreeze", "freeze"),
    ("canBrick", "brick"),
)

#: Blast-radius label to its rank. Value and upgrade are the losses an audit
#: reports as Critical, so they share the top rank.
_REACH_RANK = {"value": 3, "upgrade": 3, "freeze": 2, "brick": 2}


def _log(msg: str) -> None:
    log(PHASE, msg)


def _rows(payload: object, key: str) -> list[dict]:
    """The well-formed dict rows under ``payload[key]``."""
    if not isinstance(payload, dict):
        return []
    items = payload.get(key)
    if not isinstance(items, list):
        return []
    return [i for i in items if isinstance(i, dict)]


def _powers(actor: dict) -> list[str]:
    """The actor's granted capabilities, as strings, order-preserving and unique."""
    out: list[str] = []
    for p in actor.get("powers") or []:
        text = str(p).strip()
        if text and text not in out:
            out.append(text)
    return out


def _enforced_by(actor: dict) -> dict[str, str]:
    """``power -> guard`` for the powers this role is code-attributed to."""
    raw = actor.get("enforcedBy")
    if not isinstance(raw, dict):
        return {}
    return {
        str(k): str(v).strip()
        for k, v in raw.items()
        if str(v).strip()
    }


def blast_radius(
    capability: str,
    matrix_rows: list[dict] | None = None,
) -> list[str]:
    """What *capability* reaches: ``value`` / ``freeze`` / ``brick`` / ``upgrade``.

    Pure. The privilege matrix supplies the first three (it already classified
    every power when it was built); the name test supplies ``upgrade``, which the
    matrix has no flag for.

    Keyed on the **capability**, not on ``(actor, capability)``, because
    ``_build_privilege_matrix`` derives ``canSteal``/``canFreeze``/``canBrick``
    from the function name alone. Keying it per role would let two roles holding
    the same power disagree about what that power reaches, and the escalation set
    ``logic.privilege`` is handed is global, so the report and the minimization
    would then contradict each other.
    """
    reach: list[str] = []
    for row in matrix_rows or []:
        for flag, label in _MATRIX_REACH:
            if row.get(flag) and label not in reach:
                reach.append(label)
    if _UPGRADE_NAME.search(capability) and "upgrade" not in reach:
        reach.append("upgrade")
    return reach


def _reach_rank(reach: list[str]) -> int:
    return max((_REACH_RANK.get(r, 1) for r in reach), default=1)


def build_privilege_minimization(
    actors: dict | None,
    threat_model: dict | None = None,
) -> PrivilegeMinimization:
    """The whole ``privilege-minimization.json`` payload. Pure.

    *actors* is an ``actors.json`` payload (the role to capability map);
    *threat_model* is a ``threat-model.json`` payload, read only for its
    ``privilegeMatrix`` (what each capability reaches).
    """
    actor_rows = _rows(actors, "actors")
    if not actor_rows:
        reason = (
            "actors.json is absent. Run control-plane-scan first; the role to "
            "capability map is what gets minimized"
            if not actors else
            "the control-plane scan recorded no actor, so there is no role to "
            "minimize. This is UNKNOWN about the target's privileges, not a "
            "least-privilege pass"
        )
        return PrivilegeMinimization(
            status="skipped", skippedReason=reason,
            notes="no least-privilege minimization computed",
        )

    # capability -> its matrix rows, so a capability's reach is looked up rather
    # than re-derived. Re-deriving it would let this tool and the report disagree
    # about what the same power can do.
    matrix: dict[str, list[dict]] = {}
    for row in _rows(threat_model, "privilegeMatrix"):
        matrix.setdefault(str(row.get("function") or ""), []).append(row)

    # `privilegeMatrix` has exactly one producer — `threat_outputs`, the p2
    # CONSOLIDATION step, which runs LAST. So in the documented run order this
    # tool always reads a `threat-model.json` that exists but carries no matrix,
    # every `blastRadius` comes back `[]`, and the gate does not fire because it
    # checks file presence and the file is present. On the Mochi target the
    # matrix written 72 seconds later flagged 7 of 37 rows, `gov | changeMinter`
    # (canSteal) among them. Same family as #3520: the run order guarantees a
    # degraded result and the degradation is invisible. (#3569)
    matrix_absent = not matrix

    #: role -> {"actions": {capability: [capability]}, "granted": [...]}, the
    #: shape ``logic.privilege.minimize_all`` consumes.
    spec: dict[str, dict] = {}
    granted_by_role: dict[str, list[str]] = {}
    enforced_by_role: dict[str, dict[str, str]] = {}
    escalation: set[str] = set()
    reach: dict[str, list[str]] = {}
    meta: dict[str, dict] = {}

    for actor in actor_rows:
        role = str(actor.get("name") or "").strip()
        if not role or role in spec:
            continue
        granted = _powers(actor)
        enforced = {p: g for p, g in _enforced_by(actor).items() if p in granted}
        granted_by_role[role] = granted
        enforced_by_role[role] = enforced
        meta[role] = {
            "trustLevel": str(actor.get("trustLevel") or ""),
            "instant": bool(actor.get("instant")),
            "timelocked": bool(actor.get("timelocked")),
        }
        # One legitimate action per code-enforced power, requiring exactly that
        # power. The union is then the least-privilege grant, which is what
        # `minimize_role` computes.
        spec[role] = {
            "actions": {p: [p] for p in enforced},
            "granted": granted,
        }
        for capability in granted:
            if capability not in reach:
                reach[capability] = blast_radius(capability, matrix.get(capability))
            if reach[capability]:
                escalation.add(capability)

    results = {r.role: r for r in minimize_all(spec, escalation=escalation)}

    roles: list[RoleMinimization] = []
    unverified: list[str] = []
    excess_candidates: list[tuple[int, str, str, list[str]]] = []

    for role in sorted(spec):
        result = results[role]
        granted = granted_by_role[role]
        enforced = enforced_by_role[role]
        info = meta[role]
        verified = bool(enforced)
        if not verified:
            unverified.append(role)
        grants = [
            RoleGrant(
                capability=capability,
                enforcedBy=enforced.get(capability, ""),
                needed=capability in result.needed,
                blastRadius=reach[capability],
                instant=bool(info["instant"]),
                timelocked=bool(info["timelocked"]),
            )
            for capability in granted
        ]
        # With no matrix, "needed" is a fixed point by construction: the action
        # model is synthesised one-to-one from the role's own code-enforced
        # powers, so `needed == enforced`, `overBroad` is empty and
        # `isLeastPrivilege` is forced true for exactly the normal case — a role
        # whose powers are all modifier-guarded. Mochi's `gov` is a single
        # un-timelocked EOA holding 35 instant powers including `changeMinter`
        # (unlimited USDM mint authority in one call) and `changeCSSR` (replaces
        # every price the protocol borrows against), and the pass built to find
        # over-privilege reported it as already minimal. (#3569, #3510)
        decidable = verified and not matrix_absent
        over_broad = sorted(result.over_broad) if decidable else []
        if decidable:
            for capability in over_broad:
                excess_candidates.append((
                    _reach_rank(reach[capability]), role, capability,
                    reach[capability],
                ))
        note = ""
        if not verified:
            note = (
                "every power of this role is declared rather than code-enforced, "
                "so no observed path requires any of them and the whole grant set "
                "would read as excessive. That is a gap in the control-plane scan, "
                "not a least-privilege result, so no excess is reported here"
            )
        elif matrix_absent:
            note = (
                "threat-model.json carries no privilegeMatrix, so no grant's "
                "blast radius could be read and no excess can be computed. The "
                "matrix is written by threat_outputs, which runs after this tool "
                "in the documented p2 order, so re-run this after it. UNDECIDED, "
                "not least privilege"
            )
        elif not over_broad:
            note = "every granted capability is required by a code-enforced path"
        roles.append(RoleMinimization(
            role=role,
            trustLevel=str(info["trustLevel"]),
            evidence="code-enforced" if verified else "declared-only",
            grantedCount=len(granted),
            neededCount=len(result.needed),
            grants=grants,
            overBroad=over_broad,
            removableEscalation=(
                sorted(result.removable_escalation) if verified else []),
            isLeastPrivilege=decidable and not over_broad,
            note=note,
        ))

    # Rank by reach first: an excess grant that can move value or rewrite the
    # implementation is the one to remove, and an alphabetical list buries it.
    excess_candidates.sort(key=lambda e: (-e[0], e[1], e[2]))
    excessive = [
        ExcessiveGrant(
            id=f"LP-{i + 1:03d}",
            role=role,
            capability=capability,
            blastRadius=capability_reach,
            blastRank=rank,
            instant=bool(meta[role]["instant"]),
            timelocked=bool(meta[role]["timelocked"]),
            rationale=(
                f"{role} holds {capability} and no code path was found that "
                f"requires {role} for it"
                + (f"; it reaches {', '.join(capability_reach)}"
                   if capability_reach else "")
            ),
        )
        for i, (rank, role, capability, capability_reach)
        in enumerate(excess_candidates)
    ]

    verified_roles = [r for r in roles if r.evidence == "code-enforced"]
    notes = (
        f"{len(excessive)} excessive grant(s) across {len(verified_roles)} "
        f"code-enforced role(s) of {len(roles)} analysed"
    )
    if unverified:
        notes += (
            f". {len(unverified)} role(s) carry only declared powers, so their "
            f"grants are UNKNOWN rather than least-privilege: "
            + ", ".join(unverified)
        )
    # That sentence is correct engineering practice applied to an UN-COMPUTED
    # field when the matrix is absent, which converts a missing input into an
    # affirmative safety claim about the most over-privileged thing in the
    # target. It is only said when the verdict was actually decidable. (#3569)
    if verified_roles and not excessive and not matrix_absent:
        notes += (
            ". Every code-enforced role is already at least privilege, which is "
            "a result and not an absence"
        )
    limitation = ""
    if matrix_absent:
        limitation = (
            "threat-model.json carries no privilegeMatrix, so every grant's "
            "blastRadius is empty and no excess could be computed. The matrix is "
            "written by threat_outputs, which runs after this tool in the "
            "documented p2 order. Re-run privilege_minimization after "
            "threat_outputs. Until then every role is UNDECIDED, not least "
            "privilege"
        )
        notes += ". " + limitation

    return PrivilegeMinimization(
        status="run",
        rolesAnalyzed=len(roles),
        roles=roles,
        excessiveGrants=excessive,
        unverifiedRoles=unverified,
        coverageLimitation=limitation,
        notes=notes,
    )


def run_privilege_minimization(
    actors: dict | None = None,
    threat_model: dict | None = None,
    *,
    output_dir: Path | None = None,
) -> PrivilegeMinimization:
    """Minimize every role and write ``privilege-minimization.json``. The shell."""
    _log("minimizing role privileges against the code-enforced action set")
    result = build_privilege_minimization(actors, threat_model)
    if result.status == "skipped":
        _log(f"skipped: {result.skippedReason}")
    else:
        _log(
            f"{len(result.excessiveGrants)} excessive grant(s) across "
            f"{result.rolesAnalyzed} role(s)"
        )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "privilege-minimization.json",
            json.dumps(result.to_dict(), indent=2) + "\n",
        )
    return result
