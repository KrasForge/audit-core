"""Typed-decision questions asked in more than one phase. (#3710)

Several rows of ``docs/jev-integration.md`` §3 ask the same question in two or
three phases: whether a file is audited target code (0.2, 1.1, 3.3), which
upgrade families a contract uses (0.1, 1.4), whether a token deviates from
ERC-20 transfer semantics (0.14, 2.6), which trust level an actor holds (1.7,
0.15). Defined once here, so the question text, the labels and the reader of a
recorded answer cannot drift apart between the phases that share them. A
decision id is deterministic over (state, question, consumer), so a phase that
re-asks an identical question about an identical state gets the same cached
answer; a phase that only *reads* another phase's answer uses the readers below
and carries the original decision id.

Each section is self-contained and names the rows that share it.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core.jev import CHOICE_MIN_CONFIDENCE, MAX_STATE_CHARS, Choice, Noul

# ── source as state (p0) ───────────────────────────────────────────────────

#: Above this many characters a file is sent as its skeleton (declarations and
#: signatures, bodies elided) instead of its full text. Leaves room in the
#: request for the other keys of the state.
_FULL_SOURCE_BUDGET = MAX_STATE_CHARS // 2


def source_view(repo: Path | str, rel: str, *, budget: int = _FULL_SOURCE_BUDGET,
                skeleton_only: bool = False) -> dict:
    """``{file, source}`` or ``{file, skeleton}`` for one repo file. Never raises.

    The p0 consumers ask about a whole file (is it target code, which upgrade
    families does it use), which :func:`audit_core.jev_state.function_state`
    does not assemble. The full text is sent when it fits, the skeleton when it
    does not, and a file whose skeleton is still over the cap carries a
    ``skippedReason`` instead of a truncated body. Redaction happens in
    :func:`audit_core.jev.ask`, before anything is digested or sent.
    """
    path = Path(repo) / rel
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"file": rel, "skippedReason": f"{rel} could not be read."}
    if not skeleton_only and len(text) <= budget:
        return {"file": rel, "source": text}
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize

    try:
        skel = skeletonize(text, path.suffix or ".sol")
    except Exception:  # noqa: BLE001 - a parser failure degrades to a skip
        skel = ""
    if not skel or len(skel) > budget:
        return {"file": rel, "skippedReason": (
            f"{rel} is over the {budget}-character state budget even as a "
            f"skeleton, so it was not sent.")}
    return {"file": rel, "skeleton": skel}


def recorded_label(record: Any, *, min_confidence: float = CHOICE_MIN_CONFIDENCE) -> str:
    """The label a recorded Choice answer (an ``Answer.record()`` dict) gives.

    ``""`` when there is no record, or its confidence is under the bar: a
    reader of another phase's answer applies the same "low confidence is
    unknown" rule :func:`audit_core.jev.choice_label` applies to a live one.
    """
    if not isinstance(record, Mapping) or not record.get("decisionId"):
        return ""
    try:
        conf = float(record.get("confidence", record.get("probability", 0.0)))
    except (TypeError, ValueError):
        return ""
    if conf < min_confidence:
        return ""
    ans = record.get("answer")
    return ans if isinstance(ans, str) and ans != "unknown" else ""


# ── 0.2 / 1.1 / 3.3: is this file audited target code ──────────────────────

IN_SCOPE_FILE = Noul(
    "Is this file audited target code, rather than a test, a mock, a deploy or "
    "helper script, a vendored copy of a third-party library, or generated "
    "output? Judge from the file's path and its declarations.",
    true="audited target code",
    false="test, mock, script, vendored or generated code",
)

#: Where p0 writes the per-file answer, so p1 and p3 read it instead of asking
#: again: ``scope.json`` → ``jev.inScope.files[<rel>]``.
SCOPE_JEV_KEY = "inScope"


def in_scope_record(scope: Mapping | None, rel: str) -> dict | None:
    """p0's recorded answer for *rel* (one decision id, shared by p1 and p3)."""
    files = (((scope or {}).get("jev") or {}).get(SCOPE_JEV_KEY) or {}).get("files") or {}
    rec = files.get(rel) if isinstance(files, Mapping) else None
    return rec if isinstance(rec, Mapping) and rec.get("decisionId") else None


# ── 0.1 / 1.4: upgrade families ────────────────────────────────────────────

#: The nine families of ``scope_recon._UPGRADE_PATTERNS``, in its report order.
UPGRADE_FAMILIES: dict[str, str] = {
    "UUPS": "a UUPS (ERC-1822) upgradeable implementation: upgrade logic and "
            "_authorizeUpgrade live in the implementation",
    "TransparentProxy": "a transparent upgradeable proxy administered by a "
                        "ProxyAdmin",
    "Beacon": "a beacon proxy, or an upgradeable beacon that many proxies read "
              "their implementation from",
    "Diamond": "an ERC-2535 diamond: facets added, replaced or removed by a "
               "diamondCut",
    "MinimalProxy": "EIP-1167 minimal-proxy clones of an implementation "
                    "(Clones / LibClone / cloneDeterministic)",
    "MetaProxy": "ERC-3448 meta-proxies",
    "ERC1967Storage": "the ERC-1967 implementation, admin or beacon storage "
                      "slots, read or written directly",
    "NamespacedStorage": "ERC-7201 namespaced storage kept for upgrade-safe "
                         "layouts",
    "MutableImplementation": "a hand-rolled dispatcher whose implementation or "
                             "logic address a privileged caller can replace",
}


def upgrade_family_questions() -> dict[str, Noul]:
    """One Noul per family, all asked about one contract in one request."""
    return {
        fam: Noul(
            f"Does this contract implement or depend on {desc}? Answer from the "
            f"code, not from comments or from an import that is never used.")
        for fam, desc in UPGRADE_FAMILIES.items()
    }


# ── 0.14 / 2.6: non-standard token semantics ───────────────────────────────

NON_STANDARD_TOKEN = Noul(
    "Does this token deviate from standard ERC-20 transfer semantics, for "
    "example a fee on transfer, rebasing balances, a blocklist or pause that "
    "can block a transfer, or a transfer hook that calls out?",
    true="non-standard transfer semantics",
    false="standard ERC-20 transfer semantics",
)


# ── 1.7 / 0.15: actor trust level ──────────────────────────────────────────

ACTOR_TRUST_LEVELS: dict[str, str] = {
    "trusted": "a privileged role the protocol relies on to act honestly",
    "semi-trusted": "a role with bounded powers, a timelock or a check on it",
    "untrusted": "anyone, or a role whose holder may act adversarially",
}

ACTOR_TRUST = Choice.of(
    "Given this actor's powers and how they are granted, which trust level "
    "does the protocol place in it?",
    {**ACTOR_TRUST_LEVELS, "unknown": "the code does not settle it"},
)


def actor_trust_record(actor: Mapping | None) -> dict | None:
    """The p1 actor answer (``actors.json`` → ``actors[].jev.trustLevel``)."""
    rec = ((actor or {}).get("jev") or {}).get("trustLevel")
    return rec if isinstance(rec, Mapping) and rec.get("decisionId") else None
