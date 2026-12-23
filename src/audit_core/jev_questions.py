"""Typed-decision questions asked in more than one phase. (#3710)

Several rows of ``openwiki/integrations/jev.md`` §3 ask the same question in two or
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

import re
import threading
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import CHOICE_MIN_CONFIDENCE, MAX_STATE_CHARS, Choice, Noul, Question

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
    return dict(rec) if isinstance(rec, Mapping) and rec.get("decisionId") else None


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
    return dict(rec) if isinstance(rec, Mapping) and rec.get("decisionId") else None


# ── 1.8 / 2.9 / 4.2: can an unprivileged caller reach the state write ──────

#: Row 1.8 of openwiki/integrations/jev.md, read by rows 2.9 (leaf feasibility) and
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


# ── Phase 2, rows 2.16 to 2.30 (#3714) ─────────────────────────────────────
#
# Shared with Phase 4: the lane routing (2.16, read by 4.16's briefing routes),
# the terminal-state signal (2.28, read by 4.11's lifecycle review), and the
# expression-encodability triage (2.30, read by 4.21's untested-invariant
# tasks). The privilege danger flags (2.23) feed privilege minimisation and the
# escalation hypotheses, and Phase 7 asks the same three about a power.

#: The ten p4 review lanes, each with the proposition the lane Noul asks. The
#: order is ``review_allocation.P4_LANES``; a test holds the two together.
LANE_QUESTIONS: dict[str, str] = {
    "access-control": (
        "Does reviewing this function belong to the access-control lane: who "
        "may call it, which role or modifier guards it, and whether that guard "
        "is sufficient?"),
    "accounting": (
        "Does this function move, mint, burn or account for value (balances, "
        "shares, debt, fees) so that its bookkeeping must be checked?"),
    "oracle-pricing": (
        "Does this function read, set or depend on a price, rate or oracle "
        "value?"),
    "reentrancy-composition": (
        "Does this function make an external call or callback while state it "
        "relies on is mid-update, so reentrancy or composition must be checked?"),
    "upgradeability": (
        "Does this function concern proxy upgrades, implementation slots, "
        "initializers or storage layout?"),
    "cross-chain": (
        "Does this function send, receive or verify a cross-chain or bridged "
        "message?"),
    "mev-ordering": (
        "Is this function's outcome sensitive to transaction ordering, front-"
        "running, sandwiching or liquidation races?"),
    "business-logic": (
        "Does this function implement protocol-specific rules whose "
        "correctness can only be judged against the protocol's intent?"),
    "spec-conformance": (
        "Does this function implement a documented policy or formula that the "
        "review must diff against the specification?"),
    "account-abstraction": (
        "Is this function part of an account-abstraction surface: ERC-4337 "
        "validation or execution, a paymaster, a modular-account hook, or "
        "smart-account signature validation?"),
}


def lane_key(lane: str) -> str:
    """The request-local question name for *lane*."""
    return "lane_" + lane.replace("-", "_")


def lane_questions() -> dict[str, Question]:
    """One Noul per p4 lane, plus a Choice of the primary lane. (2.16)"""
    qs: dict[str, Question] = {lane_key(lane): Noul(text) for lane, text in LANE_QUESTIONS.items()}
    qs["primaryLane"] = Choice.of(
        "Which single review lane is most likely to find a bug in this function?",
        dict(LANE_QUESTIONS),
    )
    return qs


#: The rubric for a locus's review risk (2.17), lowest first.
LOCUS_RISK_LEVELS: tuple[str, ...] = (
    "negligible: a view, an event or a constant; nothing an attacker can use",
    "low: touches state, but no value and no privilege",
    "moderate: moves or accounts for value behind a sound guard",
    "high: moves value, reads a price or makes an external call with weak or "
    "unclear guarding",
    "critical: an unprivileged caller can reach value movement, a price or an "
    "upgrade path",
)

#: The rubric for a locus's review effort (2.17), one level per reviewer-hour
#: up to the allocator's per-locus ceiling.
LOCUS_HOURS_LEVELS: tuple[str, ...] = (
    "about 1 hour: short, self-contained body",
    "about 2 hours: a few branches or one external call",
    "about 3 hours: several internal calls or state variables",
    "about 4 hours: a call chain across contracts",
    "about 5 hours: dense arithmetic or several external calls",
    "6 hours or more: long, stateful, cross-contract logic",
)


#: canSteal / canFreeze / canBrick per privileged power (2.23).
DANGER_FLAG_QUESTIONS: dict[str, str] = {
    "canSteal": (
        "Can the holder of this power, by calling it, move or redirect user or "
        "protocol value to an address it chooses, directly or by changing a "
        "price, fee, oracle or recipient that value later flows through?"),
    "canFreeze": (
        "Can the holder of this power, by calling it, stop users from "
        "withdrawing, transferring or otherwise using their funds?"),
    "canBrick": (
        "Can the holder of this power, by calling it, leave the contract "
        "permanently unusable or unrecoverable?"),
}


def danger_flag_questions() -> dict[str, Question]:
    return {k: Noul(v) for k, v in DANGER_FLAG_QUESTIONS.items()}


def terminal_state_question(enum_name: str, state: str) -> Noul:
    """Is a dead-end state a terminal state by design? (2.28, read by 4.11)"""
    return Noul(
        f"The state machine {enum_name} has no transition out of {state}. Is "
        f"{state} a terminal state by design (the lifecycle is meant to end "
        f"there), rather than a missing transition?")


#: Encodability labels for a blank invariant expression (2.30, read by 4.21).
ENCODABILITY_LABELS: dict[str, str] = {
    "predicate": "encodable as a boolean predicate over one contract's state",
    "scenario": "needs a call sequence (a scenario test) to state",
    "not-encodable": "cannot be stated as a Solidity check",
}


def encodability_question() -> Choice:
    return Choice.of(
        "How can this invariant be written as a machine-checkable Solidity "
        "check?", ENCODABILITY_LABELS)


def expression_question(description: str, expression: str) -> Noul:
    """Does an invariant expression state its description? (2.20)

    Asked by spec reconstruction over its own expressions and by
    ``apply_invariant_expressions`` over an agent's proposal. A validator
    only: nothing that asks it writes an expression.
    """
    return Noul(
        f"Does the expression `{expression}` state the property described as "
        f"{description!r}, with the same variables in the same relation?")


def run_skeleton(output_dir: Path | str | None, *, max_chars: int = 60_000) -> str:
    """The run's p1 ``skeleton.md`` when it exists and fits, else ``""``."""
    from audit_core.jev import audit_root

    root = audit_root(output_dir)
    if root is None:
        return ""
    path = root / "p1_fingerprinting" / "skeleton.md"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text if len(text) <= max_chars else ""


# ── locating code from a name ──────────────────────────────────────────────
#
# From p2 onward a producer holds a name (``Vault.withdraw``, ``withdraw()``),
# not a ``file:line``; :mod:`audit_core.jev_state` wants the file. One index of
# the in-scope sources per repo, built once.

_DECL_RE = r"\b(?:function|modifier)\s+{name}\s*\("
_index: dict[str, list[tuple[str, str]]] = {}
_index_lock = threading.Lock()


def reset_index() -> None:
    """Forget the per-repo source index (tests, and between runs)."""
    with _index_lock:
        _index.clear()


def _sources(repo: Path | str) -> list[tuple[str, str]]:
    key = str(Path(repo))
    with _index_lock:
        hit = _index.get(key)
    if hit is not None:
        return hit
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    try:
        srcs = gather_sources(Path(repo))
    except OSError:
        srcs = []
    with _index_lock:
        _index[key] = srcs
    return srcs


def split_name(name: str) -> tuple[str, str]:
    """``(contract, function)`` from ``Contract.fn(args)`` / ``fn`` / ``File.sol:fn``."""
    text = str(name or "").strip()
    text = text.split("(", 1)[0].strip()
    if ":" in text:
        text = text.rsplit(":", 1)[-1]
    if "." in text:
        contract, fn = text.rsplit(".", 1)
        contract = contract.rsplit("/", 1)[-1]
        return (contract if contract.lower() != "sol" else ""), fn
    return "", text


def locate(repo: Path | str, name: str) -> tuple[str, int] | None:
    """``(relative file, 1-based line)`` of the declaration *name* names, or ``None``.

    A ``Contract.fn`` name binds only inside a file that declares that
    contract; a bare name takes the first declaration in source order. A name
    that is not an identifier (prose, a path) locates nothing rather than
    matching something by accident.
    """
    contract, fn = split_name(name)
    if not re.fullmatch(r"[A-Za-z_]\w*", fn or ""):
        return None
    pat = re.compile(_DECL_RE.format(name=re.escape(fn)))
    con = re.compile(rf"\b(?:contract|library|abstract\s+contract)\s+{re.escape(contract)}\b") \
        if contract else None
    for rel, text in _sources(repo):
        if con is not None and not con.search(text):
            continue
        m = pat.search(text)
        if m:
            return rel, text.count("\n", 0, m.start()) + 1
    return None


def code_state(repo: Path | str | None, name: str,
               context: Mapping[str, Any] | None = None) -> dict:
    """The :func:`audit_core.jev_state.function_state` for the function *name* names.

    Carries a ``skippedReason`` when there is no repo or the name locates
    nothing, so a caller treats it exactly like an over-cap state.
    """
    from audit_core import jev_state

    if repo is None:
        return {"skippedReason": "no repository to read the code from"}
    loc = locate(repo, name)
    if loc is None:
        return {"skippedReason": f"no declaration found for {name!r}"}
    return jev_state.function_state(repo, loc[0], loc[1], context=context)


def bodies(repo: Path | str | None, names: list[str], *, limit: int = 12) -> dict[str, str]:
    """``{name: body}`` for up to *limit* names that locate; the rest are omitted."""
    out: dict[str, str] = {}
    for n in names:
        if len(out) >= limit:
            break
        s = code_state(repo, n)
        if "function" in s:
            out[n] = s["function"]
    return out


def signatures(repo: Path | str | None, *, limit: int = 400) -> list[str]:
    """``Contract.fn`` for the in-scope functions, in source order, up to *limit*."""
    if repo is None:
        return []
    out: list[str] = []
    seen: set[str] = set()
    con_re = re.compile(r"\b(?:contract|library|abstract\s+contract)\s+(\w+)")
    fn_re = re.compile(r"\bfunction\s+(\w+)\s*\(")
    for _rel, text in _sources(repo):
        marks = [(m.start(), m.group(1)) for m in con_re.finditer(text)]
        for m in fn_re.finditer(text):
            owner = ""
            for pos, nm in marks:
                if pos <= m.start():
                    owner = nm
            q = f"{owner}.{m.group(1)}" if owner else m.group(1)
            if q not in seen:
                seen.add(q)
                out.append(q)
                if len(out) >= limit:
                    return out
    return out


def contract_skeleton(repo: Path | str | None, contract: str) -> str:
    """The skeleton (bodies elided) of *contract*, or ``""``."""
    if repo is None or not contract:
        return ""
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity
    from audit_core.source_bodies import match_brace

    pat = re.compile(
        rf"\b(?:abstract\s+contract|contract|interface|library)\s+{re.escape(contract)}\b[^{{;]*\{{")
    for _rel, text in _sources(repo):
        m = pat.search(text)
        if m:
            close = match_brace(text, m.end() - 1)
            return skeletonize_solidity(text[m.start():close + 1]).strip()
    return ""


def contract_names(repo: Path | str | None, *, limit: int = 200) -> list[str]:
    """The in-scope contract and library names, in source order."""
    if repo is None:
        return []
    out: list[str] = []
    for _rel, text in _sources(repo):
        for m in re.finditer(r"\b(?:abstract\s+contract|contract|library)\s+(\w+)", text):
            if m.group(1) not in out:
                out.append(m.group(1))
                if len(out) >= limit:
                    return out
    return out


def safe_key(text: str, prefix: str = "q") -> str:
    """A request-local question name derived from *text*."""
    return prefix + "_" + re.sub(r"\W+", "_", str(text)).strip("_")[:60]


# ── Rounding beneficiary: 5.12 (reference differential), shared with the p3
# rounding scan's own classifier (rounding_scan.classify_function) and 1.10's
# rounding strategy. ─────────────────────────────────────────────────────────

#: The labels map one-to-one onto ``rounding_scan.Credits``: ``undetermined`` is
#: ``Credits.UNKNOWN``. Kept as the issue spells them so the decision record
#: reads the same as the question.
ROUNDING_FAVOURS_LABELS: dict[str, str] = {
    "caller": "the value this function computes is paid or credited TO the "
              "caller (shares minted, assets paid out, a refund)",
    "protocol": "the value this function computes is owed BY the caller to the "
                "protocol (assets pulled in, shares burned, a fee charged)",
    "undetermined": "the body does not settle who the value is credited to",
}

ROUNDING_FAVOURS = Choice.of(
    "Read the function body. The rounding step it performs computes an amount. "
    "Is that amount credited to the caller, or owed by the caller to the "
    "protocol? Answer from what the body does with the amount, not from the "
    "function's name.",
    ROUNDING_FAVOURS_LABELS,
)

# ── DoS recovery: 5.13 (gas/DoS hotspots), shared with 7.11's "DoS has a
# recovery path?" calibration predicate. ───────────────────────────────────

DOS_RECOVERABLE = Noul(
    "Once this loop or collection has grown too large to process in one "
    "transaction, can a caller still recover: is there a paginated, bounded or "
    "per-item path that removes entries or processes them in parts, so that "
    "the affected funds or functions are not stuck for good?",
    true="a recovery path exists in the code",
    false="once stuck, nothing in the code can unstick it",
)


# ── Phase 4, rows 4.1 to 4.11: contract source and the calls a body makes ───
#
# The p4 review producers hold a contract name (an attack-checklist row, a
# cross-contract chain) or a function name and its file. Two questions in that
# range need more than one function body: the attack-objective Nouls (4.4) read
# a contract's fund-moving functions, and the MEV-protection and spec-item
# questions (4.6, 4.9) must see a guard that lives in an internal function the
# body calls, which a body-only state hides.

_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")

#: Words that open a call-shaped token but are never a declared function.
_NOT_A_CALL = frozenset({
    "if", "for", "while", "require", "assert", "revert", "return", "returns",
    "emit", "new", "function", "modifier", "event", "error", "mapping", "keccak256",
    "abi", "type", "payable", "address", "uint256", "int256", "bytes32", "bool",
})


def contract_source(repo: Path | str | None, contract: str) -> str:
    """The full text of *contract*'s declaration (bodies included), or ``""``."""
    if repo is None or not contract:
        return ""
    from audit_core.source_bodies import match_brace

    pat = re.compile(
        rf"\b(?:abstract\s+contract|contract|library)\s+{re.escape(contract)}\b[^{{;]*\{{")
    for _rel, text in _sources(repo):
        m = pat.search(text)
        if m:
            return text[m.start():match_brace(text, m.end() - 1) + 1]
    return ""


def called_bodies(source: str, body: str, *, limit: int = 6,
                  budget: int = MAX_STATE_CHARS // 4) -> dict[str, str]:
    """``{name: body}`` for the functions and modifiers *body* calls that *source* declares.

    A check that sits in an internal helper (``_checkDeadline(deadline)``) is
    invisible to a question asked about the caller's body alone, and reading
    its absence as "unprotected" is the false positive rows 4.6 and 4.9 exist
    to remove. Bounded by *limit* and a character *budget*; the first
    declaration with a body wins.
    """
    from audit_core.source_bodies import function_body_span, match_brace

    out: dict[str, str] = {}
    used = 0
    for name in dict.fromkeys(_CALL_RE.findall(body or "")):
        if len(out) >= limit or name in _NOT_A_CALL:
            continue
        span = function_body_span(source, name)
        if span is not None:
            text = source[span[0]:span[2] + 1]
        else:
            m = re.search(rf"\bmodifier\s+{re.escape(name)}\b[^{{;]*\{{", source)
            if m is None:
                continue
            text = source[m.start():match_brace(source, m.end() - 1) + 1]
        if text in (body or "") or used + len(text) > budget:
            continue
        out[name] = text
        used += len(text)
    return out


# ── Phase 10, rows 10.1 to 10.13 (#3722) ───────────────────────────────────
#
# Shared with Phase 9: the pause-coverage Noul (10.5) is row 9.4's "exercisable
# emergency stop" question, worded once here so the operational-readiness
# consumer and the incident-response consumer record the same proposition. The
# same-issue Noul is asked by the re-audit delta pairing (10.12) and the bounty
# submission dedup (10.13). The declared-event index feeds 10.2, 10.3, 10.4 and
# 10.10, which all need "which events can this target emit".

PAUSE_COVERS_FUNDS = Noul(
    "Does this contract have an emergency stop (a pause, circuit breaker or "
    "freeze) that a privileged caller can actually exercise, AND does that stop "
    "guard every function here that moves funds out or in (withdraw, redeem, "
    "transfer, borrow, claim, swap)? A Pausable import or a pause() function "
    "that no fund-moving function checks does not count.",
    true="an exercisable stop covers the fund-moving functions",
    false="no stop, or the stop leaves a fund-moving function unguarded",
)


def same_issue_question(other_id: str) -> Noul:
    """Is the record in the state the same issue as finding *other_id*? (10.12, 10.13)"""
    return Noul(
        f"Is the issue described in the state the same issue as finding "
        f"{other_id}: the same root cause at the same code location, even if it "
        f"is worded differently or carries a different id?",
        true="the same issue",
        false="a different issue",
    )


_EVENT_DECL_RE = re.compile(r"\bevent\s+(\w+)\s*\(([^)]*)\)")


def event_params(params: str) -> list[str]:
    """Parameter names of an event declaration's parameter list, in order."""
    out: list[str] = []
    for raw in params.split(","):
        toks = [t for t in raw.split() if t not in ("indexed", "memory", "calldata")]
        if len(toks) >= 2 and re.fullmatch(r"[A-Za-z_]\w*", toks[-1]):
            out.append(toks[-1])
    return out


def declared_events(repo: Path | str | None, *, contract: str = "",
                    limit: int = 80) -> dict[str, str]:
    """``{EventName: "EventName(type name, ...)"}`` over the in-scope sources.

    With *contract*, only the files that declare that contract (an event is
    usually declared in the contract or an interface it imports, so the file is
    the right grain). Vendored and test files are not in the index, so a
    library's events (an ENS resolver's ``AddrChanged``) never appear here
    unless the target declares them itself.
    """
    if repo is None:
        return {}
    con = re.compile(
        rf"\b(?:contract|library|abstract\s+contract|interface)\s+{re.escape(contract)}\b"
    ) if contract else None
    out: dict[str, str] = {}
    for _rel, text in _sources(repo):
        if con is not None and not con.search(text):
            continue
        for m in _EVENT_DECL_RE.finditer(text):
            if m.group(1) not in out:
                out[m.group(1)] = f"{m.group(1)}({' '.join(m.group(2).split())})"
                if len(out) >= limit:
                    return out
    return out


def emitting_bodies(repo: Path | str | None, event: str, *, limit: int = 4) -> dict[str, str]:
    """``{file:function: body}`` of the in-scope functions that emit *event*."""
    if repo is None:
        return {}
    from audit_core import jev_state
    from audit_core.source_bodies import function_at_line

    pat = re.compile(rf"\bemit\s+{re.escape(event)}\s*\(")
    out: dict[str, str] = {}
    for rel, text in _sources(repo):
        for m in pat.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            loc = function_at_line(text, line)
            if loc is None:
                continue
            key = f"{rel}:{loc[0]}"
            if key in out:
                continue
            s = jev_state.function_state(repo, rel, line)
            if "function" in s:
                out[key] = s["function"]
            if len(out) >= limit:
                return out
    return out


def target_skeleton(repo: Path | str | None, output_dir: Path | str | None = None,
                    *, max_chars: int = 60_000) -> str:
    """The p1 skeleton when the run has one, else the in-scope skeleton built here.

    Over *max_chars* returns ``""``: the caller then has no state and asks
    nothing, rather than asking about a cut-off view of the target.
    """
    text = run_skeleton(output_dir, max_chars=max_chars)
    if text or repo is None:
        return text
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity

    parts: list[str] = []
    size = 0
    for rel, src in _sources(repo):
        try:
            sk = skeletonize_solidity(src).strip()
        except Exception:  # noqa: BLE001 - a parser failure degrades to a skip
            return ""
        chunk = f"// {rel}\n{sk}\n"
        size += len(chunk)
        if size > max_chars:
            return ""
        parts.append(chunk)
    return "\n".join(parts)


# ── Phase 3, the true-positive answer: rows 3.8, read by 3.9, 3.11, 3.14,
# 3.15, 3.16 and 3.19 (#3715) ───────────────────────────────────────────────
#
# The true-positive Noul is asked once, by the p3 triage workflow, about every
# static-analysis hit, and recorded on the triage row under
# ``jev.truePositive``. Every later reader (cross-referencing, the correlation
# ruleset, the review-queue additions, the synthesis queue, and any later phase
# that reads ``triage.json``) reads that record rather than asking again, so
# one decision id stands behind every use of the answer.

TRUE_POSITIVE_KEY = "truePositive"


def true_positive_question(key: str, detector: str, line: int) -> Noul:
    """Row 3.8's Noul about the finding the state lists under *key*."""
    return Noul(
        f"Finding {key} ({detector or 'a detector'} at line {line}): does the "
        f"code at that line have the defect the detector reports? Judge from "
        f"the code in this state, not from the detector's name or the severity "
        f"it assigned.",
        true="the reported defect is present in this code",
        false="the code does not have the reported defect",
    )


def _jev_of(row: Any) -> Mapping:
    if isinstance(row, Mapping):
        block = row.get("jev")
    else:
        block = getattr(row, "jev", None)
    return block if isinstance(block, Mapping) else {}


def true_positive_record(row: Any) -> dict | None:
    """The recorded row 3.8 answer on a triage row (dict or dataclass), or None."""
    rec = _jev_of(row).get(TRUE_POSITIVE_KEY)
    return dict(rec) if isinstance(rec, Mapping) and rec.get("decisionId") else None


def recorded_noul_state(record: Any) -> str:
    """``yes`` / ``no`` / ``unknown`` from a recorded Noul (an ``Answer.record()``).

    The same thresholds :func:`audit_core.jev.noul_state` applies to a live
    answer, so a reader of another step's answer cannot read it more boldly.
    """
    if not isinstance(record, Mapping) or not record.get("decisionId"):
        return "unknown"
    try:
        p = float(record.get("probability", 0.5))
    except (TypeError, ValueError):
        return "unknown"
    if p >= jev.NOUL_YES:
        return "yes"
    if p <= jev.NOUL_NO:
        return "no"
    return "unknown"


#: The machine-readable form row 3.19 writes into ``llmReasoning``.
LLM_REASONING_RE = re.compile(r"\bjev:(JEV-[0-9a-f]{16})\b")


def llm_reasoning_line(answer: jev.Answer) -> str:
    """``jev:<id> truePositive p=<p> model=<version>`` for one recorded answer."""
    return (f"jev:{answer.decisionId} {TRUE_POSITIVE_KEY} "
            f"p={answer.probability:.4f} model={answer.modelVersion}")


def with_llm_reasoning(existing: str, line: str) -> str:
    """*line* in front of *existing*, never replacing it (the never-clobber rule)."""
    existing = str(existing or "")
    if not line or line in existing:
        return existing
    return f"{line}; {existing}" if existing else line


def strip_llm_reasoning(text: str) -> str:
    """*text* without the row 3.19 provenance line, for code that reads prose."""
    return re.sub(r"jev:JEV-[0-9a-f]{16} \S+ p=[0-9.]+ model=\S+(; )?", "", str(text or ""))


# ── Phase 9, row 9.4 (operational readiness), read by 10.5 ("pause covers the
# fund paths") (#3721). Asked once per contract in 9A.3 and recorded under
# remediation.json operationalReadiness.jev; p10 reads the record rather than
# re-asking. ─────────────────────────────────────────────────────────────────

#: Rows 9.4 and 10.5 ask one proposition, so they share one wording: the
#: Phase 10 pause-coverage Noul above.
EMERGENCY_STOP = PAUSE_COVERS_FUNDS

KEY_CONTROL = Noul(
    "Do this contract's privileged functions sit behind meaningful key control: "
    "a multisig, a timelock or a governance delay, rather than one externally "
    "owned key that can act at once?",
    true="the privileged paths need several keys or a delay",
    false="one key can call the privileged paths immediately",
)

READINESS_QUESTIONS = {"emergencyStop": EMERGENCY_STOP, "keyControl": KEY_CONTROL}


def readiness_record(remediation: Mapping | None, contract: str, name: str) -> dict | None:
    """9.4's recorded answer *name* (``emergencyStop`` / ``keyControl``) for *contract*."""
    op = (remediation or {}).get("operationalReadiness") if isinstance(remediation, Mapping) else None
    rows = ((op or {}).get("jev") or {}).get(name) if isinstance(op, Mapping) else None
    rec = rows.get(contract) if isinstance(rows, Mapping) else None
    return rec if isinstance(rec, dict) else None


# ── Phase 4, rows 4.20 and 4.22: "same bug?" (#3918, #3920) ────────────────
#
# Asked about two write-ups of a possible bug: a proposal against an existing
# finding (4.20, the apply step's dedup) and two lane findings (4.22, lane
# convergence). One wording, so a pair judged by both reads the same on the
# record. A dedup hint only: a "yes" never sets a status or `verified`.


def same_bug_question(a: str, b: str) -> Noul:
    """Do write-ups *a* and *b* (keys into the state) report the same bug?"""
    return Noul(
        f"Do write-ups {a} and {b} report the same bug: the same root cause in "
        f"the same code, so that one fix closes both? Two different bugs in one "
        f"function are not the same bug, and the same bug described in "
        f"different words, or cited a few lines apart, is.",
        true="one bug, reported twice",
        false="two separate bugs",
    )
