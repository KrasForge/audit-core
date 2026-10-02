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

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from audit_core import jev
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


# ── protocol type and category: rows 0.7, 1.2, 2.8 ─────────────────────────
#
# Row 0.7 (``target_profile``) asks the Choice and row 1.2 (``jev_p1``) asks
# one Noul per bucket, with the definitions below. Row 2.8
# (``threat_tooling._detect_protocol_types``) asks nothing: it reads both
# answers from ``jev-decisions.json`` by the question text, which is why the
# text lives here rather than in either producer.
#
# The vocabularies are spelled out rather than imported: ``target_profile`` and
# ``surface_scan`` are the modules that ask these questions, so importing them
# here would make this module part of their import cycle. A test holds the two
# copies equal (tests/test_jev_p2.py).

#: ``target_profile._OBJECTIVE_MAP`` keys: the whole p0 protocol-type vocabulary.
PROTOCOL_TYPES: tuple[str, ...] = (
    "vault", "asset-management", "yield-aggregator", "yield-tokenization",
    "lending", "stablecoin", "amm", "orderbook-dex", "aggregator-router",
    "intents-solver", "perpetuals", "options-derivatives", "prediction-market",
    "staking", "liquid-staking", "restaking", "bridge", "governance",
    "dao-treasury", "wallet-multisig", "account-abstraction", "upgradeable",
    "hooks-plugins", "launchpad", "airdrop-distribution", "payments-streaming",
    "escrow", "token", "nft", "nft-marketplace", "rwa", "gaming", "oracle",
    "insurance", "zk", "new-deployment",
)

#: ``surface_scan.BUCKET_SIGNALS`` keys: the p1 protocol-category buckets.
PROTOCOL_CATEGORIES: tuple[str, ...] = (
    "vault-erc4626", "lending-cdp", "amm-dex", "staking-rewards",
    "bridge-messaging", "governance-timelock", "oracle-adapter",
    "account-abstraction", "hooks-plugins", "upgradeable-modular",
)

PROTOCOL_TYPE_NAME = "protocolType"

#: Row 0.7: one Choice over the taxonomy plus ``unknown``.
PROTOCOL_TYPE = Choice.of(
    "Which protocol type best describes this codebase as a whole?",
    [*PROTOCOL_TYPES, "unknown"],
)

#: What each p1 bucket means, as row 1.2's Noul names it.
BUCKET_MEANINGS: dict[str, str] = {
    "vault-erc4626": "a tokenised vault that issues shares against deposited assets",
    "lending-cdp": "a lending market or collateralised-debt protocol",
    "amm-dex": "an automated market maker or exchange that swaps tokens",
    "staking-rewards": "a staking protocol that accrues and pays rewards",
    "bridge-messaging": "a cross-chain bridge or messaging protocol",
    "governance-timelock": "on-chain governance (proposals, votes) or a timelock",
    "oracle-adapter": "a price-oracle adapter or aggregator",
    "account-abstraction": "an ERC-4337 smart account, paymaster or related module",
    "hooks-plugins": "a hook or plugin that a host protocol calls back into",
    "upgradeable-modular": "an upgradeable or modular contract system",
}


def protocol_category_question(bucket: str) -> Noul:
    """Row 1.2's Noul for one bucket."""
    meaning = BUCKET_MEANINGS.get(bucket, bucket)
    return Noul(
        f"Is this protocol a {bucket}, i.e. {meaning}? Judge from what the code "
        f"implements and exposes, not from words it happens to use.")


PROTOCOL_CATEGORY: dict[str, Noul] = {
    bucket: protocol_category_question(bucket) for bucket in PROTOCOL_CATEGORIES
}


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


def upgrade_family_question(family: str) -> Noul:
    """Row 0.1's per-family Noul. One wording, shared by p0 and p1 (row 1.4)."""
    return Noul(
        f"Does this contract implement or depend on {UPGRADE_FAMILIES[family]}? "
        f"Answer from the code, not from comments or from an import that is "
        f"never used.")


def upgrade_family_questions() -> dict[str, Noul]:
    """One Noul per family, all asked about one contract in one request."""
    return {fam: upgrade_family_question(fam) for fam in UPGRADE_FAMILIES}


#: The upgrade-surface claim values, identical to p0's
#: ``scope_recon.UPGRADE_SURFACE_*`` constants.
SURFACE_DETECTED = "detected"
SURFACE_NONE_FOUND = "none-found"
SURFACE_UNKNOWN = "unknown"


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


# ── 1.8 / 2.9 / 4.2: can an unprivileged caller reach the state write ──────

#: Row 1.8 of docs/jev-integration.md, read by rows 2.9 (leaf feasibility) and
#: 4.2 (guarded by what) through the decision id p1 records in actors.json.
UNPRIVILEGED_REACH = Noul(
    "Can an unprivileged caller reach the state write in this function body? "
    "Count a guard wherever it is written: a modifier, an inline check on "
    "msg.sender, a call to an internal guard helper, a role library, or a "
    "record keyed on the caller. A pause check is not access control.",
    true="any caller can reach the state write",
    false="only a privileged or specific caller can reach the state write",
)


def unprivileged_reach_consumer(listing: str, function: str) -> str:
    """The consumer row 1.8's answer is recorded under, per listed function."""
    return f"p1_fingerprinting/actors.json#{listing}.{function}"


# ── the shared per-file request (0.1 / 0.2 / 1.1 / 1.4) ────────────────────

#: Where p0 records the two per-file answers. p1 asks with the SAME state,
#: questions and consumer, so the request cache returns p0's answer and the
#: decision id is p0's: one decision, read by two phases.
SCOPE_CONSUMER = "p0_scoping/scope.json#jev"


def in_scope_request(repo: Path | str, rel: str) -> tuple[dict, dict, str] | None:
    """The row 0.2 request for *rel*: ``(state, questions, consumer)``, or None."""
    view = source_view(repo, rel, skeleton_only=True)
    if "skippedReason" in view:
        return None
    return ({"file": rel, "skeleton": view["skeleton"]},
            {SCOPE_JEV_KEY: IN_SCOPE_FILE},
            f"{SCOPE_CONSUMER}.{SCOPE_JEV_KEY}.files[{rel}]")


def upgrade_request(repo: Path | str, rel: str) -> tuple[dict, dict, str] | None:
    """The row 0.1 request for *rel*: ``(state, questions, consumer)``, or None."""
    view = source_view(repo, rel)
    if "skippedReason" in view:
        return None
    return (view, upgrade_family_questions(),
            f"{SCOPE_CONSUMER}.upgradeSurface.files[{rel}]")


def ask_file_facts(
    repo: Path | str,
    rels: Iterable[str],
    *,
    output_dir: Path | str | None,
    phase: str,
) -> dict[str, jev.JevResult]:
    """The shared per-file answers for every path in *rels*.

    Each file's result carries ``inScope`` and ``upgrade.<family>``. Off (no
    key) returns ``{}`` without reading a file. A file whose state could not
    be assembled is absent from the result, which every consumer reads as "no
    answer", never as "no".
    """
    if not jev.enabled():
        return {}
    rels = list(dict.fromkeys(rels))
    reqs: list[tuple[dict, dict, str]] = []
    keys: list[tuple[str, str]] = []
    for rel in rels:
        for kind, build in (("scope", in_scope_request), ("upgrade", upgrade_request)):
            req = build(repo, rel)
            if req is not None:
                reqs.append(req)
                keys.append((rel, kind))
    results = jev.ask_many(reqs, output_dir=output_dir, phase=phase)
    merged: dict[str, dict[str, jev.Answer]] = {}
    for (rel, kind), res in zip(keys, results, strict=True):
        if not res:
            continue
        bucket = merged.setdefault(rel, {})
        for name, a in (res.answers or {}).items():
            bucket[name if kind == "scope" else f"upgrade.{name}"] = a
    return {rel: jev.JevResult(ans) for rel, ans in merged.items() if ans}


def upgrade_claim(
    answers: Mapping[str, jev.JevResult],
) -> tuple[list[str], str, dict[str, Any]]:
    """``(families, surface, records)`` from the per-file upgrade answers.

    A family is detected when any file answers it ``yes``. The surface is
    ``none-found`` only when every file answered every family ``no``; any
    unknown answer with nothing detected is ``unknown``, never the more
    probable ``none-found``, because "empty is not clean" holds for a model
    answer too. ``records`` maps family to the decision records that decided
    it (the ``yes`` files when detected, else every file's answer).
    """
    families: list[str] = []
    records: dict[str, Any] = {}
    any_unknown = not answers
    for fam in UPGRADE_FAMILIES:
        name = f"upgrade.{fam}"
        yes: dict[str, dict] = {}
        for rel, res in answers.items():
            a = res.get(name)
            state = jev.noul_state(a)
            if state == "yes" and a is not None:
                yes[rel] = a.record()
            elif state == "unknown":
                any_unknown = True
        if yes:
            families.append(fam)
            records[fam] = yes
    if families:
        surface = SURFACE_DETECTED
    elif any_unknown:
        surface = SURFACE_UNKNOWN
    else:
        surface = SURFACE_NONE_FOUND
    return families, surface, records
