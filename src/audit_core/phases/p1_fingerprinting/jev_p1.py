"""Phase 1 consumers of the typed-decision model (Jev). (#3713)

Every function here runs only when :func:`audit_core.jev.enabled` is true; the
producers call them behind that gate, so a run without ``TYPESAFE_API_KEY``
takes exactly the code path it took before this module existed and writes the
same bytes. Each one follows the consumer pattern of
``docs/jev-integration.md`` §2.8:

* the heuristic runs first, unchanged, and its value is kept beside the answer
  as ``heuristicValue``;
* every question about one state goes in one request, recorded through
  :func:`audit_core.jev.ask` under the artifact field it feeds;
* a low-confidence answer lands as ``unknown`` and changes nothing, because
  "empty is not clean" holds for a model answer as much as for a regex;
* a probability is a ranking signal: it may fill a blank, reorder a queue,
  flag a row, or override a keyword guess when it clears the bar, and never
  drops a row, sets a status, or overrides a measurement.

The question wordings live here (or in :mod:`audit_core.jev_questions` when
another phase shares the answer), so a reviewer reads one file to see what
Phase 1 asks.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from audit_core import jev, jev_questions, jev_state
from audit_core.jev import Choice, Noul, Score

PHASE = "p1"
FP = "p1_fingerprinting/fingerprint.json"


def _rel(repo: Path, f: Path) -> str:
    try:
        return str(f.relative_to(repo))
    except ValueError:
        return str(f)


def _named(rel: str, entries: Iterable[str]) -> bool:
    return any(e and e in rel for e in entries)


# ── 1.1 source / test / dependency per file (#3801) ─────────────────────────


def reclassify_sol_files(
    repo: Path,
    source_files: list[Path],
    test_files: list[Path],
    dep_files: list[Path],
    *,
    in_scope: list[str],
    out_scope: list[str],
    output_dir: Path | None,
) -> tuple[list[Path], list[Path], list[Path], dict, str]:
    """Move a ``test``-classified file the shared in-scope answer calls target code.

    The path-segment classifier put all 25 contracts of a project that keeps
    its audited code under ``test/`` into ``test_files`` and the fingerprint
    came back empty (#3499). The answer is row 0.2's, asked once and shared with
    p0 under one decision id (:mod:`audit_core.jev_questions`).

    Only the ``test`` bucket is reconsidered: a ``yes`` above the bar moves the
    file to source, a ``no`` leaves the path class standing, and a missing or
    low-confidence answer leaves it standing too but says so in the returned
    limitation, so an excluded file is never silently dropped on a guess.
    Vendored (``lib``/``node_modules``) files are not asked about: they are the
    one class a path decides soundly, and there can be thousands of them.
    A file scope.json names, in either direction, is never reclassified.

    Returns ``(source, test, dep, records, limitation)``.
    """
    asked = [f for f in [*source_files, *test_files]
             if not _named(_rel(repo, f), in_scope) and not _named(_rel(repo, f), out_scope)]
    answers = jev_questions.ask_file_facts(
        repo, [_rel(repo, f) for f in asked], output_dir=output_dir, phase=PHASE)
    records: dict[str, dict] = {}
    promoted: list[Path] = []
    unsure: list[str] = []
    test_set = set(test_files)
    for f in asked:
        rel = _rel(repo, f)
        heuristic = "test" if f in test_set else "source"
        a = answers.get(rel).get("inScope") if rel in answers else None
        if a is not None:
            records[rel] = a.record(heuristicValue=heuristic)
        if heuristic != "test":
            continue
        state = jev.noul_state(a)
        if state == "yes":
            promoted.append(f)
        elif state == "unknown":
            unsure.append(rel)
    keep = set(promoted)
    limitation = ""
    if unsure:
        shown = ", ".join(sorted(unsure)[:8]) + (" …" if len(unsure) > 8 else "")
        limitation = (
            f"{len(unsure)} file(s) the path classifier excluded as tests got no "
            f"confident in-scope answer from the typed model, so they stay "
            f"excluded on the path guess alone: {shown}. Confirm them in "
            f"scope.json inScope")
    return (
        source_files + promoted,
        [f for f in test_files if f not in keep],
        dep_files,
        records,
        limitation,
    )


# ── shared state: the in-scope skeleton ─────────────────────────────────────


def target_skeleton(repo: Path, files: Iterable[Path]) -> str:
    """Every in-scope file's skeleton, comments and strings stripped first.

    The protocol-class questions are about what the code IMPLEMENTS, and a
    comment cannot evidence that: all four signals that put a Cosmos bridge in
    ``governance-timelock`` were comment text (#3311). Bodies are elided, so
    the whole control surface fits the state cap on a mid-size target; over
    the cap the client refuses rather than truncates.
    """
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity
    from audit_core.phases.p3_automated_triage._solparse import strip_noncode

    parts: list[str] = []
    for f in sorted(files):
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        parts.append(f"// file: {_rel(repo, f)}\n"
                     f"{skeletonize_solidity(strip_noncode(text)).strip()}")
    return "\n\n".join(parts)


# ── 1.2 protocol category, one Noul per bucket (#3806) ──────────────────────

#: What each p1 bucket means, for the question text.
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


def _bucket_question(bucket: str) -> Noul:
    meaning = BUCKET_MEANINGS.get(bucket, bucket)
    return Noul(
        f"Is this protocol a {bucket}, i.e. {meaning}? Judge from what the code "
        f"implements and exposes, not from words it happens to use.")


def ask_categories(
    repo: Path, files: list[Path], buckets: list[str], profile: dict, *,
    output_dir: Path | None,
) -> jev.JevResult | None:
    """Every bucket, one request per target. ``None`` when nothing was answered."""
    skeleton = target_skeleton(repo, files)
    if not skeleton:
        return None
    state: dict[str, Any] = {"skeleton": skeleton}
    if profile.get("protocolType"):
        # Row 0.7's answer is an upstream fact, not the answer: the question is
        # still asked of the code. (#3806)
        state["phase0"] = {"protocolType": profile.get("protocolType"),
                           **({"jev": profile["jev"]} if profile.get("jev") else {})}
    qs = {f"bucket.{b}": _bucket_question(b) for b in buckets}
    r = jev.ask(state, qs, output_dir=output_dir, phase=PHASE,
                consumer={k: f"{FP}#category.{k[len('bucket.'):]}" for k in qs})
    return r if r else None


def apply_categories(
    buckets: list[str], heuristic: list[str], heuristic_value: str,
    answers: jev.JevResult,
) -> tuple[list[str], dict]:
    """The bucket list: a confident answer decides, an unsure one keeps the keyword verdict."""
    out: list[str] = []
    recs: dict[str, dict] = {}
    for b in buckets:
        a = answers.get(f"bucket.{b}")
        state = jev.noul_state(a)
        if a is not None:
            recs[b] = a.record()
        if state == "yes" or (state == "unknown" and b in heuristic):
            out.append(b)
    return out, {"buckets": recs, "heuristicValue": heuristic_value}


def resolve_disagreement(
    current: str, heuristic: str, declared: str, expected: str, category: str,
    answers: jev.JevResult,
) -> tuple[str, dict]:
    """Settle ``categoryDisagreement`` when the deciding bucket is answered with confidence.

    Resolved toward p0 when p0's bucket is a confident yes, toward p1 when it is
    a confident no and some other bucket is a confident yes. Anything less keeps
    the disagreement with both values and the decision id beside it: a
    low-confidence answer never picks the more probable side. Returns
    ``(categoryDisagreement, record)``; the record is ``{}`` when there was no
    disagreement to settle.
    """
    if not (current or heuristic) or not expected:
        return current, {}
    a = answers.get(f"bucket.{expected}")
    state = jev.noul_state(a)
    others_yes = [b for b, ans in (answers.answers or {}).items()
                  if b != f"bucket.{expected}" and jev.noul_state(ans) == "yes"]
    rec: dict[str, Any] = {"phase0": declared, "phase1": category,
                           "heuristicValue": heuristic}
    if a is not None:
        rec.update(a.record())
    if state == "yes":
        rec["resolvedTo"] = "phase0"
        return "", rec
    if state == "no" and others_yes:
        rec["resolvedTo"] = "phase1"
        return "", rec
    rec["resolvedTo"] = "unresolved"
    return current, rec


# ── 1.3 the ERC set, one Noul per ERC per contract (#3818) ──────────────────

#: What each ERC is, and the functions whose bodies show whether a contract
#: implements it rather than calls it.
ERC_FACTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "ERC-20": ("the ERC-20 fungible-token interface",
               ("totalSupply", "balanceOf", "transfer", "transferFrom", "approve", "allowance")),
    "ERC-721": ("the ERC-721 non-fungible-token interface",
                ("ownerOf", "safeTransferFrom", "setApprovalForAll", "getApproved", "tokenURI")),
    "ERC-1155": ("the ERC-1155 multi-token interface",
                 ("balanceOfBatch", "safeBatchTransferFrom", "safeTransferFrom")),
    "ERC-4626": ("the ERC-4626 tokenised-vault interface",
                 ("deposit", "mint", "withdraw", "redeem", "totalAssets",
                  "convertToShares", "convertToAssets")),
    "ERC-2771": ("ERC-2771 meta-transactions through a trusted forwarder",
                 ("isTrustedForwarder", "_msgSender", "_msgData")),
    "ERC-1967": ("the ERC-1967 proxy storage-slot layout",
                 ("upgradeTo", "upgradeToAndCall", "_getImplementation", "_setImplementation")),
    "ERC-2612": ("ERC-2612 permit (signed approvals) on its own token",
                 ("permit", "nonces", "DOMAIN_SEPARATOR")),
    "ERC-4337": ("an ERC-4337 account or paymaster",
                 ("validateUserOp", "validatePaymasterUserOp")),
    "ERC-1271": ("ERC-1271 contract-signature validation",
                 ("isValidSignature",)),
}

#: Cap on the bodies one ERC request carries, so a large contract's state
#: stays well inside the client cap.
_MAX_BODY_CHARS = 60_000


def _erc_question(erc: str) -> Noul:
    what = ERC_FACTS.get(erc, (erc, ()))[0]
    return Noul(
        f"Does this contract implement (not merely call or import) {erc}, "
        f"i.e. {what}?",
        true=f"the contract itself implements {erc}",
        false=f"the contract only calls, imports or mentions {erc}, or has nothing to do with it",
    )


def _bodies(code: str, names: Iterable[str]) -> dict[str, str]:
    from audit_core.source_bodies import function_body_span

    out: dict[str, str] = {}
    used = 0
    for n in dict.fromkeys(names):
        span = function_body_span(code, n)
        if span is None:
            continue
        body = code[span[0]:span[2] + 1]
        if used + len(body) > _MAX_BODY_CHARS:
            break
        out[n] = body
        used += len(body)
    return out


def decide_ercs(
    repo: Path, files: list[Path], patterns: dict[str, re.Pattern], heuristic: list[str],
    *, output_dir: Path | None,
) -> tuple[list[str], dict, str] | None:
    """The ERC set, with the per-contract answer arbitrating the regex.

    ``safeTransferFrom`` read as ERC-721 under SafeERC20 (#2920), a plain
    ``_msgSender`` read as ERC-2771 (#2922), a permit implementation was missed
    (#3257). Asked per file, of its comment-stripped skeleton plus the bodies of
    the functions the ERC defines. A confident yes adds the ERC, a confident no
    removes the regex hit for that file, and an unsure answer keeps the regex
    value for that file and names it in the returned limitation.

    Returns ``(ercs, record, limitation)``, or ``None`` when nothing was answered.
    """
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity
    from audit_core.phases.p3_automated_triage._solparse import strip_noncode

    names = [e for e in patterns if e in ERC_FACTS]
    reqs: list[tuple[Any, dict, dict]] = []
    meta: list[tuple[str, set[str]]] = []
    for f in sorted(files):
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        rel = _rel(repo, f)
        code = strip_noncode(text)
        hits = {e for e, p in patterns.items() if p.search(text)}
        fn_names = [fn for e in names for fn in ERC_FACTS[e][1]]
        state = {"file": rel, "skeleton": skeletonize_solidity(code).strip(),
                 "bodies": _bodies(code, fn_names)}
        qs = {f"erc.{e}": _erc_question(e) for e in names}
        reqs.append((state, qs, {k: f"{FP}#ercsDetected.{k[4:]}" for k in qs}))
        meta.append((rel, hits))
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)
    if not any(results):
        return None
    found: set[str] = set()
    per_file: dict[str, dict] = {}
    unsure: list[str] = []
    for (rel, hits), res in zip(meta, results, strict=True):
        for e in patterns:
            a = res.get(f"erc.{e}") if res else None
            state = jev.noul_state(a)
            if a is not None:
                per_file.setdefault(rel, {})[e] = a.record(heuristicValue=e in hits)
            if state == "yes" or (state == "unknown" and e in hits):
                found.add(e)
            if state == "unknown" and e in hits:
                unsure.append(f"{e} in {rel}")
    ercs = sorted(found)
    limitation = ""
    if unsure:
        shown = ", ".join(unsure[:8]) + (" …" if len(unsure) > 8 else "")
        limitation = (
            f"the typed model was unsure whether {len(unsure)} regex ERC hit(s) "
            f"are implementations, so the regex value is kept for them: {shown}")
    return ercs, {"heuristicValue": list(heuristic), "perFile": per_file}, limitation


# ── 1.4 upgrade model, sharing row 0.1's answer (#3823) ─────────────────────


def decide_upgrade_model(
    repo: Path, files: list[Path], heuristic: str, *, output_dir: Path | None,
) -> tuple[str, str, dict] | None:
    """``(upgradeModel, upgradeSurface, record)`` from the shared family answers.

    p1 used to run its own regex with different rules from p0's, count a bare
    ``Initializable`` as an upgrade pattern, and have no claim field, so the
    two phases could report different models for one checkout. The answers are
    row 0.1's, asked once per file and shared with p0 under one decision id;
    the model string is built exactly as p0 builds it (families in report
    order, ``InitializerBased`` appended only beside a proxy family), so an
    initializer alone sets no upgrade model. An unsure answer reports the
    surface ``unknown`` and leaves the regex string in place rather than
    blanking it.
    """
    from audit_core.phases.p0_scoping.scope_recon import _INITIALIZER_PATTERN

    rels = [_rel(repo, f) for f in files]
    answers = jev_questions.ask_file_facts(repo, rels, output_dir=output_dir, phase=PHASE)
    if not answers:
        return None
    families, surface, records = jev_questions.upgrade_claim(answers)
    rec = {"heuristicValue": heuristic, "surface": surface, "families": records}
    if surface == jev_questions.SURFACE_DETECTED:
        init = False
        for f in files:
            try:
                init = init or bool(_INITIALIZER_PATTERN.search(f.read_text(errors="replace")))
            except OSError:
                continue
        model = ", ".join([*families, *(["InitializerBased"] if init else [])])
        return model, surface, rec
    if surface == jev_questions.SURFACE_NONE_FOUND:
        return "", surface, rec
    return heuristic, surface, rec


# ── 1.5 composition model: a primary Choice and a Noul per mix-in (#3827) ───


def decide_composition(
    repo: Path, files: list[Path], primaries: list[str], mixins: list[str],
    h_primary: str, h_mixins: list[str], upstream: dict, *, output_dir: Path | None,
) -> tuple[str, list[str], dict] | None:
    """``(primary, mixins, record)`` from typed answers, or ``None`` with none.

    The primary is the Choice's label when it clears the bar, ``""`` when the
    confident answer is ``none``, and the keyword primary when the Choice is
    unsure: a low-confidence Choice never names the most probable class. A
    mix-in is in on a confident yes, out on a confident no, and on its keyword
    verdict otherwise.
    """
    skeleton = target_skeleton(repo, files)
    if not skeleton:
        return None
    opts = {p: None for p in primaries}
    opts["none"] = "none of these describes the system"
    opts["unknown"] = "the code does not show which"
    qs: dict[str, Any] = {"primary": Choice.of(
        "Which of these is the system's primary class?", opts)}
    for m in mixins:
        qs[f"mixin.{m}"] = Noul(
            f"Does the system implement the {m} capability itself (not merely "
            f"use a constant, library or name that resembles it)?")
    cons = {k: f"{FP}#compositionModel.{k}" for k in qs}
    r = jev.ask({"skeleton": skeleton, "upstream": upstream}, qs,
                output_dir=output_dir, phase=PHASE, consumer=cons)
    if not r:
        return None
    a = r.get("primary")
    label = jev.choice_label(a)
    primary = h_primary if label == "unknown" else ("" if label == "none" else label)
    recs: dict[str, Any] = {}
    if a is not None:
        recs["primary"] = a.record(heuristicValue=h_primary)
    chosen: list[str] = []
    for m in mixins:
        am = r.get(f"mixin.{m}")
        state = jev.noul_state(am)
        if am is not None:
            recs.setdefault("mixins", {})[m] = am.record(heuristicValue=m in h_mixins)
        if state == "yes" or (state == "unknown" and m in h_mixins):
            chosen.append(m)
    return primary, chosen, recs


# ── control plane helpers ───────────────────────────────────────────────────

ACTORS = "p1_fingerprinting/actors.json"
_POWER_RE = re.compile(r"^(\w+) \((.+)\)$")


def _file_declaring(repo: Path, files: list[Path], fn: str) -> tuple[str, str]:
    """``(file, declared name)`` of the first declaration of *fn*, or ``("", "")``.

    Case-insensitive: the emergency-function list is lowercased at collection,
    and the declaration keeps source case.
    """
    pat = re.compile(r"\bfunction\s+(" + re.escape(fn) + r")\s*\(", re.IGNORECASE)
    for f in sorted(files):
        try:
            m = pat.search(f.read_text(errors="replace"))
        except OSError:
            continue
        if m:
            return _rel(repo, f), m.group(1)
    return "", ""


def _read(repo: Path, rel: str) -> str:
    try:
        return (repo / rel).read_text(errors="replace")
    except OSError:
        return ""


# ── 1.6 which discovered actor holds each power (#3831) ─────────────────────


def assign_powers(
    repo: Path, actors: list, files: list[Path], rescue_fns: list[str], *,
    output_dir: Path | None,
) -> tuple[list, str]:
    """Move each per-function power to the actor the function body says holds it.

    The modifier table attributed a rescue power to the first non-scope actor,
    or invented a ``_rescuer`` (#2801, #3631). The Choice is over the actors
    already discovered plus ``anyone`` and ``unknown``, a closed vocabulary, so
    no new actor name can appear. A confident answer naming another discovered
    actor moves the power there; ``anyone`` and an unsure answer leave it where
    the table put it, the unsure ones named in the returned limitation. A
    scope-defined (auditor-set) actor's powers are never re-asked. An invented
    ``_rescuer`` left with no power after its rescue power moves is removed.

    Returns ``(actors, limitation)``.
    """
    discovered = [a.name for a in actors if not a.name.startswith("_")]
    if not discovered:
        return actors, ""
    by_name = {a.name: a for a in actors}
    opts: dict[str, str | None] = {n: None for n in discovered}
    opts["anyone"] = "any caller, no access control"
    opts["unknown"] = "the code does not show who"
    question = Choice.of(
        "Which of these actors holds the power to call this function, judging "
        "from its modifiers and the role or sender checks in its body?", opts)

    # (holder, power, fn, rel) per question.
    asks: list[tuple[Any, str, str, str]] = []
    for a in actors:
        if a.type == "scope-defined":
            continue
        for power in a.powers:
            m = _POWER_RE.match(power)
            if m and not power.startswith("upgrade implementation"):
                asks.append((a, power, m.group(1), m.group(2)))
    rescue_power = next(
        ((a, p) for a in actors if a.type != "scope-defined"
         for p in a.powers if p.startswith("emergency fund movement:")), None)
    if rescue_power is not None:
        holder, power = rescue_power
        for fn in rescue_fns:
            rel, declared = _file_declaring(repo, files, fn)
            if rel:
                asks.append((holder, power, declared, rel))

    reqs = []
    kept: list[tuple[Any, str, str, str]] = []
    for holder, power, fn, rel in asks:
        state = jev_state.function_state(repo, rel, fn, context={"actors": discovered})
        if "skippedReason" in state:
            continue
        reqs.append((state, {"holder": question}, f"{ACTORS}#actors.powers[{power}]"))
        kept.append((holder, power, fn, rel))
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)

    unsure: list[str] = []
    rescue_votes: dict[str, dict] = {}
    rescue_unsure = False
    for (holder, power, fn, rel), res in zip(kept, results, strict=True):
        ans = res.get("holder") if res else None
        if ans is None:
            continue
        label = jev.choice_label(ans)
        rec = ans.record(heuristicValue=holder.name)
        if rescue_power is not None and power == rescue_power[1]:
            rescue_votes.setdefault(label, {})[fn] = rec
            rescue_unsure = rescue_unsure or label == "unknown"
            continue
        target = by_name.get(label) if label in discovered else None
        if label == "unknown":
            unsure.append(power)
        if target is not None and target is not holder and power in holder.powers:
            holder.powers.remove(power)
            if power not in target.powers:
                target.powers.append(power)
            if power in holder.enforcedBy:
                target.enforcedBy[power] = holder.enforcedBy.pop(power)
            target.jev.setdefault("powers", {})[power] = rec
        else:
            holder.jev.setdefault("powers", {})[power] = rec

    if rescue_power is not None and rescue_votes:
        holder, power = rescue_power
        named = [lab for lab in rescue_votes if lab in discovered]
        if len(named) == 1 and not rescue_unsure and set(rescue_votes) == set(named):
            target = by_name[named[0]]
            if target is not holder:
                holder.powers.remove(power)
                if power not in target.powers:
                    target.powers.append(power)
            target.jev.setdefault("powers", {})[power] = rescue_votes[named[0]]
        else:
            holder.jev.setdefault("powers", {})[power] = {
                lab: recs for lab, recs in rescue_votes.items()}
            if rescue_unsure or len(named) > 1:
                unsure.append(power)
    if "_rescuer" in by_name and not by_name["_rescuer"].powers:
        actors = [a for a in actors if a.name != "_rescuer"]

    limitation = ""
    if unsure:
        shown = ", ".join(unsure[:6]) + (" …" if len(unsure) > 6 else "")
        limitation = (
            f"the typed model could not say which actor holds {len(unsure)} "
            f"power(s), so the modifier-table attribution stands for them: {shown}")
    return actors, limitation


# ── 1.7 actor trustLevel (#3835) ────────────────────────────────────────────

TRUST_LEVELS: dict[str, str] = {
    "trusted": "a fixed, privileged party the protocol relies on (deployer-set "
               "owner or admin, a governance timelock)",
    "semi-trusted": "a party with bounded, operational power (a keeper, a "
                    "relayer, an operator that can be replaced)",
    "untrusted": "any caller can hold the role, or obtain it without a "
                 "privileged grant",
    "unknown": "the code does not show how the role is granted",
}

_GRANT_NAME_RE = re.compile(
    r"^(?:_?grantRole|_?revokeRole|renounceRole|_?setupRole|_?transferOwnership|"
    r"acceptOwnership|initialize)$")
_CTOR_RE = re.compile(r"\bconstructor\s*\(")
_FN_NAME_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


def _granting_bodies(texts: dict[str, str], actor: str) -> dict[str, str]:
    """Bodies of the functions that grant or transfer *actor*'s role.

    The role-management calls by name, any ``set``/``add``/``remove``/``update``
    function naming the actor, and the constructor (a deploy-time assignment).
    Capped so one actor's state stays inside the client cap.
    """
    from audit_core.source_bodies import match_brace

    token = actor.replace("-", "").lower()
    out: dict[str, str] = {}
    used = 0
    for rel, text in sorted(texts.items()):
        spans: list[tuple[str, int]] = []
        for m in _FN_NAME_RE.finditer(text):
            name = m.group(1)
            low = name.lower()
            if _GRANT_NAME_RE.match(name) or (
                    token and token in low
                    and low.startswith(("set", "add", "remove", "update", "change"))):
                spans.append((name, m.start()))
        for m in _CTOR_RE.finditer(text):
            spans.append(("constructor", m.start()))
        for name, start in spans:
            brace = text.find("{", start)
            semi = text.find(";", start)
            if brace == -1 or (semi != -1 and semi < brace):
                continue
            body = text[start:match_brace(text, brace) + 1]
            if used + len(body) > _MAX_BODY_CHARS:
                return out
            out[f"{rel}:{name}"] = body
            used += len(body)
    return out


def assign_trust_levels(
    repo: Path, actors: list, files: list[Path], *, output_dir: Path | None,
) -> None:
    """Fill a blank ``trustLevel`` from the actor's powers and how it is granted.

    Blank today, and the value seeds the p2 boundaries and the p7 access level,
    so a blank propagated into every platform cap downstream. One Choice per
    actor; a confident answer fills the blank, an unsure one leaves it ``""``,
    never the most probable level. A value from scope.json (intake or the
    auditor) is never clobbered, and the synthetic ``_pauser``/``_rescuer``
    placeholders are not asked about.
    """
    texts: dict[str, str] = {}
    for f in files:
        try:
            texts[_rel(repo, f)] = f.read_text(errors="replace")
        except OSError:
            continue
    question = Choice.of(
        "How far can the protocol trust whoever holds this role, judging from "
        "the role's powers and how it is granted?", TRUST_LEVELS)
    reqs, kept = [], []
    for a in actors:
        if a.trustLevel or a.type == "scope-defined" or a.name.startswith("_"):
            continue
        state = {
            "actor": a.name, "discoveredBy": a.type, "powers": list(a.powers),
            "enforcedBy": dict(a.enforcedBy), "timelocked": a.timelocked,
            "grantingFunctions": _granting_bodies(texts, a.name),
        }
        reqs.append((state, {"trustLevel": question},
                     f"{ACTORS}#actors[{a.name}].trustLevel"))
        kept.append(a)
    for a, res in zip(kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE),
                      strict=True):
        ans = res.get("trustLevel") if res else None
        if ans is None:
            continue
        label = jev.choice_label(ans)
        a.jev["trustLevel"] = ans.record(heuristicValue=a.trustLevel)
        if label != "unknown":
            a.trustLevel = label


# ── 1.8 is a listed function reachable by an unprivileged caller (#3840) ────

_HELPER_CALL_RE = re.compile(r"\b(_\w+)\s*\(")
_MODIFIER_DECL_RE = re.compile(r"\bmodifier\s+(\w+)")


def _guard_context(text: str, fn: str) -> dict[str, str]:
    """The bodies of the guard helpers *fn* calls and the modifiers it carries.

    A guard behind a helper call (``_requireOwner()``) or a role library is
    invisible to the modifier-and-``msg.sender`` check, and a pause modifier
    reads as auth. The model can only tell them apart if their bodies are in
    the state.
    """
    from audit_core.source_bodies import function_body_span, match_brace

    span = function_body_span(text, fn)
    if span is None:
        return {}
    header = text[span[0]:span[1]]
    body = text[span[1]:span[2] + 1]
    out: dict[str, str] = {}
    for name in dict.fromkeys(_HELPER_CALL_RE.findall(body)):
        hs = function_body_span(text, name)
        if hs is not None:
            out[name] = text[hs[0]:hs[2] + 1]
    for m in _MODIFIER_DECL_RE.finditer(text):
        name = m.group(1)
        if re.search(rf"\b{re.escape(name)}\b", header):
            brace = text.find("{", m.end())
            if brace != -1:
                out[f"modifier {name}"] = text[m.start():match_brace(text, brace) + 1]
    return out


def rank_unguarded(
    repo: Path, candidates: list[tuple[str, str, str]], *, output_dir: Path | None,
) -> dict[str, dict]:
    """Row 1.8's Noul for each listed function, as ``{listing: {key: record}}``.

    *candidates* are ``(listing, function, file)`` with ``listing`` one of
    ``missingAuthFunctions`` / ``unprotectedSetters``. The answer is a ranking
    signal: a function stays listed whatever it says, with the probability
    beside it, and rows 2.9 and 4.2 read the same decision id. The heuristic's
    verdict ("unguarded") is kept as ``heuristicValue``.
    """
    reqs, kept = [], []
    texts: dict[str, str] = {}
    for listing, fn, rel in candidates:
        if rel not in texts:
            texts[rel] = _read(repo, rel)
        state = jev_state.function_state(
            repo, rel, fn, context={"guards": _guard_context(texts[rel], fn)})
        if "skippedReason" in state:
            continue
        reqs.append((state, {"reachable": jev_questions.UNPRIVILEGED_REACH},
                     {"reachable": jev_questions.unprivileged_reach_consumer(listing, fn)}))
        kept.append((listing, fn, rel))
    out: dict[str, dict] = {}
    for (listing, fn, rel), res in zip(
            kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        ans = res.get("reachable") if res else None
        if ans is None:
            continue
        key = fn if listing == "missingAuthFunctions" else f"{fn} ({rel})"
        out.setdefault(listing, {})[key] = ans.record(heuristicValue="unguarded", file=rel)
    return out


# ── value-flow helpers ──────────────────────────────────────────────────────

VF = "p1_fingerprinting/value-flow.json"


def _helper_bodies(texts: dict[str, str], calls: Iterable[str]) -> dict[str, str]:
    """Bodies of the library/helper functions value moves through.

    ``LibAsset.transferAsset`` resolves to ``transferAsset`` in any in-scope
    file; the first declaration with a body wins. Capped.
    """
    from audit_core.source_bodies import function_body_span

    out: dict[str, str] = {}
    used = 0
    for call in dict.fromkeys(calls):
        name = call.rsplit(".", 1)[-1].strip("() ")
        if not name:
            continue
        for rel, text in sorted(texts.items()):
            span = function_body_span(text, name)
            if span is None:
                continue
            body = text[span[0]:span[2] + 1]
            if used + len(body) <= _MAX_BODY_CHARS:
                out[call] = body
                used += len(body)
            break
    return out


def _texts(repo: Path, files: Iterable[Path]) -> dict[str, str]:
    out: dict[str, str] = {}
    for f in files:
        try:
            out[_rel(repo, f)] = f.read_text(errors="replace")
        except OSError:
            continue
    return out


# ── 1.9 the token-compatibility unknown rows (#3846) ────────────────────────

#: The seven weird-token behaviours, as each Noul names them.
TOKEN_BEHAVIOURS: dict[str, str] = {
    "feeOnTransfer": "a fee-on-transfer token (it credits the received amount, "
                     "not the nominal one)",
    "rebasing": "a rebasing token whose balances change without a transfer",
    "erc777Callback": "a token that calls back into the receiver or sender "
                      "during a transfer (ERC-777 hooks), i.e. reentrancy",
    "zeroDecimals": "a token with 0 or unusual decimals",
    "noReturnTransfer": "a token whose transfer returns no bool or returns false "
                        "instead of reverting",
    "pausable": "a token that can be paused so a transfer reverts",
    "blocklist": "a token with a blocklist that makes a transfer to some "
                 "address revert",
}


def answer_token_compat_unknowns(
    repo: Path, matrix: list, files: list[Path], ercs: list[str], *,
    output_dir: Path | None,
) -> int:
    """Decide the ``unknown`` rows with the helper body in the state.

    The pass reports ``unknown`` when value leaves through a library or helper
    it cannot follow (Connext's ``LibAsset.transferAsset``). Only those rows
    are asked; rows the pass decided are not. A confident yes writes ``safe``,
    a confident no ``unsafe``, and anything between stays ``unknown``, so the
    four-state shape holds and a low-confidence answer never becomes the more
    probable verdict. ``notApplicable`` stays a deterministic precondition.

    Returns how many rows were asked about.
    """
    texts = _texts(repo, files)
    reqs, kept = [], []
    for entry in matrix:
        dims = [d for d in TOKEN_BEHAVIOURS if getattr(entry, d).status == "unknown"]
        if not dims:
            continue
        state = jev_state.function_state(
            repo, entry.file, entry.function,
            context={"helpers": _helper_bodies(texts, entry.indirectCalls),
                     "tokens": list(ercs)})
        if "skippedReason" in state:
            continue
        qs = {d: Noul(f"Is this function safe against {TOKEN_BEHAVIOURS[d]}, "
                      f"following the value through the helper bodies given?")
              for d in dims}
        cons = {d: f"{VF}#tokenCompatibilityMatrix[{entry.file}:{entry.function}].{d}.status"
                for d in dims}
        reqs.append((state, qs, cons))
        kept.append((entry, dims))
    for (entry, dims), res in zip(
            kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        for d in dims:
            a = res.get(d) if res else None
            if a is None:
                continue
            check = getattr(entry, d)
            state = jev.noul_state(a)
            if state == "yes":
                check.status, check.safe = "safe", True
            elif state == "no":
                check.status, check.safe = "unsafe", False
            check.jev = a.record(heuristicValue="unknown")
    return len(kept)


# ── 1.10 custody role, rounding, MEV per function; accounting model (#3852) ─

CUSTODY_ROLES: dict[str, str] = {
    "direct": "the contract holds the value at its own address",
    "external": "the function routes the value into an external protocol",
    "accountingOnly": "the function records value it does not hold",
    "none": "the function moves no value the protocol custodies",
    "unknown": "the code does not show which",
}
ROUNDING: dict[str, str] = {
    "up": "results round up (ceil), in the protocol's favour on a payout",
    "down": "results round down (floor / truncation)",
    "mixed": "some paths round up and others down",
    "none": "the function does no rounding division",
    "unknown": "the code does not show which",
}
MEV_VECTORS: dict[str, str] = {
    "sandwich": "a sandwich attack (price moved before and after the call)",
    "frontrun": "front-running (an observer acting first on the pending call)",
    "backrun": "back-running (an observer profiting right after the call)",
    "jit": "just-in-time liquidity around the call",
}
_MEV_LIST = {"sandwich": "sandwichTargets", "frontrun": "frontrunTargets",
             "backrun": "backrunTargets"}
ACCOUNTING_MODELS: tuple[str, ...] = (
    "ERC-4626 vault", "share-based", "debt-tracking", "reward-index",
    "balance-tracking", "none detected", "unknown")
_ARITH_CALL_RE = re.compile(r"\b(\w*(?:[Mm]ul|[Dd]iv|[Rr]ound|[Cc]eil|[Ff]loor)\w*)\s*\(")
_ROUNDING_TEXT = {"up": "up (ceil)", "down": "down (floor)", "mixed": "mixed (up and down)"}


def _custody_heuristic(custody: Any, rel: str) -> str:
    for role, entries in (("direct", custody.direct), ("external", custody.external),
                          ("accountingOnly", custody.accountingOnly)):
        if any(e == rel or e.startswith(f"{rel} ") or e.startswith(f"{rel}:") for e in entries):
            return role
    return ""


def decide_value_flow_roles(
    repo: Path, vf: Any, files: list[Path], ercs: list[str], *,
    output_dir: Path | None,
) -> None:
    """Typed answers for custody role, rounding direction and MEV exposure.

    Helper-name heuristics guessed each of these: the custody role is "a
    category guess" (#3323), and the MEV summary emitted "NOT DETECTED: review
    needed" whenever nothing matched. One request per value-moving function (the
    token-compatibility matrix's functions), over its body, its arithmetic
    helpers and the ERC set. Every answer lands under ``vf.jev`` beside the
    heuristic value. A confident MEV yes adds the function to that vector's
    target list (a flag, never a removal); an unsure one leaves it unflagged.
    The rounding direction fills only a blank, and only when the confident
    answers agree. The accounting model is a target-level Choice fed by the
    per-function custody answers; a confident one replaces the keyword label,
    which stays as ``heuristicValue``.
    """
    from audit_core.source_bodies import function_body

    texts = _texts(repo, files)
    q_custody = Choice.of("Which custody role does this function play for the value it moves?",
                          CUSTODY_ROLES)
    q_round = Choice.of("Which way do this function's divisions round?", ROUNDING)
    seen: set[str] = set()
    reqs, kept = [], []
    for entry in vf.tokenCompatibilityMatrix:
        key = f"{entry.file}:{entry.function}"
        if key in seen:
            continue
        seen.add(key)
        body = function_body(texts.get(entry.file, ""), entry.function) or ""
        helpers = _helper_bodies(texts, _ARITH_CALL_RE.findall(body))
        state = jev_state.function_state(
            repo, entry.file, entry.function,
            context={"arithmeticHelpers": helpers, "tokens": list(ercs)})
        if "skippedReason" in state:
            continue
        qs: dict[str, Any] = {"custodyRole": q_custody, "rounding": q_round}
        for v, what in MEV_VECTORS.items():
            qs[f"mev.{v}"] = Noul(f"Is this function exposed to {what}?")
        cons = {k: f"{VF}#jev.functions[{key}].{k}" for k in qs}
        reqs.append((state, qs, cons))
        kept.append((entry, key))
    if not reqs:
        return
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)

    functions: dict[str, dict] = {}
    custody_labels: dict[str, str] = {}
    directions: set[str] = set()
    sandwich_answered: dict[str, dict] = {}
    for (entry, key), res in zip(kept, results, strict=True):
        if not res:
            continue
        loc = f"{entry.function} ({entry.file})"
        out: dict[str, Any] = {}
        a = res.get("custodyRole")
        if a is not None:
            out["custodyRole"] = a.record(heuristicValue=_custody_heuristic(vf.valueCustody, entry.file))
            custody_labels[key] = jev.choice_label(a)
        a = res.get("rounding")
        if a is not None:
            out["rounding"] = a.record(heuristicValue=vf.roundingStrategy.direction)
            label = jev.choice_label(a)
            if label in _ROUNDING_TEXT:
                directions.add(label)
        for v in MEV_VECTORS:
            a = res.get(f"mev.{v}")
            if a is None:
                continue
            listed = _MEV_LIST.get(v)
            targets = getattr(vf.mevExposure, listed) if listed else None
            out.setdefault("mev", {})[v] = a.record(
                heuristicValue=bool(targets is not None and loc in targets))
            state = jev.noul_state(a)
            if state == "yes" and targets is not None and loc not in targets:
                targets.append(loc)
            if v == "sandwich" and state != "unknown":
                sandwich_answered[loc] = out["mev"][v]
        if out:
            functions[key] = out
    if not functions:
        return
    vf.jev["functions"] = functions

    if not vf.roundingStrategy.direction and directions:
        if directions == {"up"} or directions == {"down"}:
            vf.roundingStrategy.direction = _ROUNDING_TEXT[next(iter(directions))]
        else:
            vf.roundingStrategy.direction = _ROUNDING_TEXT["mixed"]
        vf.jev["roundingDirection"] = {"heuristicValue": "",
                                       "from": sorted(directions)}

    old = vf.mevExposure.slippageProtection
    targets = list(vf.mevExposure.sandwichTargets)
    if old == "NOT DETECTED: review needed" and targets and all(
            t in sandwich_answered for t in targets):
        exposed = [t for t in targets if sandwich_answered[t]["probability"] >= jev.NOUL_YES]
        vf.mevExposure.slippageProtection = (
            f"model-assessed: {len(exposed)} of {len(targets)} sandwich target(s) "
            f"exposed with no slippage parameter detected")
        vf.jev["slippageProtection"] = {
            "heuristicValue": old, "answers": {t: sandwich_answered[t] for t in targets}}

    q_acct = Choice.of("Which accounting model does this system use?", ACCOUNTING_MODELS)
    involved = [f for f in files if _rel(repo, f) in {k.split(":", 1)[0] for k in functions}]
    r = jev.ask({"custody": custody_labels, "skeleton": target_skeleton(repo, involved)},
                {"accountingModel": q_acct}, output_dir=output_dir, phase=PHASE,
                consumer={"accountingModel": f"{VF}#accountingModel"})
    a = r.get("accountingModel") if r else None
    if a is not None:
        vf.jev["accountingModel"] = a.record(heuristicValue=vf.accountingModel)
        label = jev.choice_label(a)
        if label != "unknown":
            vf.accountingModel = label


# ── 1.11 dependency families at the call site (#3857) ───────────────────────

_IMPORT_RE = re.compile(r"^\s*import\b[^;]*;", re.MULTILINE)


def _file_header(text: str) -> dict[str, str]:
    """What identifies an integration: the imports and the declared interfaces."""
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity
    from audit_core.phases.p3_automated_triage._solparse import strip_noncode

    return {"imports": "\n".join(m.group(0).strip() for m in _IMPORT_RE.finditer(text)),
            "skeleton": skeletonize_solidity(strip_noncode(text)).strip()}


def _is_integration_question(protocol: str) -> Noul:
    return Noul(
        f"Is this file really integrating {protocol} (the external protocol), "
        f"rather than declaring or using a same-named local interface?")


def rank_integration_hazards(
    repo: Path, hazards: list, *, output_dir: Path | None,
) -> list:
    """Two Nouls per hazard row, one request per file, and the list re-ranked.

    Every matched pack attached its whole hazard list, and a generic ``IPool``
    read as an Aave dependency (#2821). Per row: is this really the integration,
    and is the hazard's guard present at this call site? Both land on the row
    with their decision ids beside ``guardFound``. A guard the model observes
    above the bar marks the row ``guardObserved`` and sorts it below the
    unguarded rows of the same risk, and nothing is removed from the list:
    a probability is a ranking signal, not a verdict.
    """
    from audit_core.source_bodies import function_at_line

    by_file: dict[str, list[tuple[int, Any]]] = {}
    for i, h in enumerate(hazards):
        by_file.setdefault(h.file, []).append((i, h))
    reqs, kept = [], []
    for rel, rows in sorted(by_file.items()):
        text = _read(repo, rel)
        if not text:
            continue
        facts, qs, cons = [], {}, {}
        for i, h in rows:
            loc = function_at_line(text, h.line)
            facts.append({"row": i, "protocol": h.protocol, "version": h.version,
                          "line": h.line, "hazard": h.hazard,
                          "requiredGuard": h.requiredGuard,
                          "function": text[loc[1]:loc[3] + 1] if loc else ""})
            qs[f"h{i}.isIntegration"] = _is_integration_question(h.protocol)
            qs[f"h{i}.guardPresent"] = Noul(
                f"Row {i}: is the guard for this hazard present at this call site? "
                f"Hazard: {h.hazard}. Guard: {h.requiredGuard}.")
            cons[f"h{i}.isIntegration"] = (
                f"p1_fingerprinting/integration-hazards.json#integrationHazards[{rel}:{h.line}]"
                f".isIntegration")
            cons[f"h{i}.guardPresent"] = (
                f"p1_fingerprinting/integration-hazards.json#integrationHazards[{rel}:{h.line}]"
                f".guardFound")
        state = {"file": rel, **_file_header(text), "hazards": facts}
        reqs.append((state, qs, cons))
        kept.append(rows)
    for rows, res in zip(kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE),
                         strict=True):
        if not res:
            continue
        for i, h in rows:
            a_int, a_guard = res.get(f"h{i}.isIntegration"), res.get(f"h{i}.guardPresent")
            rec: dict[str, Any] = {}
            if a_int is not None:
                rec["isIntegration"] = a_int.record()
            if a_guard is not None:
                rec["guardPresent"] = a_guard.record(heuristicValue=h.guardFound)
                if jev.noul_state(a_guard) == "yes":
                    rec["guardObserved"] = True
            if rec:
                h.jev = rec
    from audit_core.phases.p1_fingerprinting.integration_version_packs import _hazard_order

    return sorted(hazards, key=lambda h: (_hazard_order(h)[0],
                                          bool((h.jev or {}).get("guardObserved")),
                                          *_hazard_order(h)[1:]))


def check_dependency_integrations(
    repo: Path, deps: list, *, output_dir: Path | None,
) -> None:
    """Per (dependency, file): is the import really that dependency? (#2821)

    The answer sits on the dependency under ``jev.isIntegration`` keyed by
    file, beside the regex match that put it there. A dependency is never
    removed on the answer alone.
    """
    by_file: dict[str, list[Any]] = {}
    for d in deps:
        for rel in d.files:
            by_file.setdefault(rel, []).append(d)
    reqs, kept = [], []
    for rel, ds in sorted(by_file.items()):
        text = _read(repo, rel)
        if not text:
            continue
        qs = {f"dep.{d.name}": _is_integration_question(d.name) for d in ds}
        cons = {f"dep.{d.name}": f"{FP}#dependencies[{d.name}].files[{rel}]" for d in ds}
        reqs.append(({"file": rel, **_file_header(text)}, qs, cons))
        kept.append((rel, ds))
    for (rel, ds), res in zip(kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE),
                              strict=True):
        for d in ds:
            a = res.get(f"dep.{d.name}") if res else None
            if a is not None:
                d.jev.setdefault("isIntegration", {})[rel] = a.record(heuristicValue=True)


# ── 1.12 spec drift per (claim, implementing function) (#3863) ──────────────

SPEC_DRIFT_LABELS: dict[str, str] = {
    "honoured": "the function does what the claim says",
    "violated": "the function does something the claim rules out",
    "n/a": "the function does not implement what the claim is about",
    "unknown": "the body does not settle it",
}
_SKIP_DIRS = {"lib", "node_modules", "test", "tests", "script", "mocks", "mock"}


def _policy_locus(repo: Path, policy: dict) -> tuple[str, str]:
    """``(file, function)`` a policy is about, or ``("", "")`` when unresolvable."""
    fn = str(policy.get("function") or "").strip()
    if not fn or not re.fullmatch(r"\w+", fn):
        return "", ""
    locus = str(policy.get("locus") or "")
    rel = locus.rsplit(":", 1)[0] if ":" in locus else locus
    if rel.endswith(".sol") and (repo / rel).is_file():
        return rel, fn
    files = [p for p in sorted(repo.rglob("*.sol"))
             if not _SKIP_DIRS & set(p.relative_to(repo).parts[:-1])]
    rel, declared = _file_declaring(repo, files, fn)
    return (rel, declared) if rel else ("", "")


def spec_drift(repo: Path, output_dir: Path | None) -> list:
    """``recon.specDrift`` entries, one per answered (claim, function) pair.

    ``specDrift`` was never written: the docs went to ``raw/collected-docs.txt``
    for the agent. The claims are the row 2.21 policy extraction's
    (``expected-policies.json``); this row does not extract claims, because
    that is the generative half. A policy with no resolvable implementing
    function is not asked. Each entry is a lead for the spec-conformance lane,
    not a finding: no status is set. An unsure answer is recorded as
    ``unknown``, never as ``honoured``.
    """
    import json

    from audit_core.models import SpecDriftItem

    root = jev.audit_root(output_dir)
    if root is None:
        return []
    path = root / "p2_threat_modeling" / "expected-policies.json"
    try:
        policies = json.loads(path.read_text(errors="replace")).get("policies") or []
    except (OSError, ValueError, AttributeError):
        return []
    question = Choice.of("Does this function honour the documented claim?", SPEC_DRIFT_LABELS)
    reqs, kept = [], []
    for p in policies:
        if not isinstance(p, dict) or not str(p.get("statement") or "").strip():
            continue
        rel, fn = _policy_locus(repo, p)
        if not rel:
            continue
        state = jev_state.function_state(
            repo, rel, fn, context={"claim": p["statement"], "claimSource": p.get("source", "")})
        if "skippedReason" in state:
            continue
        reqs.append((state, {"specDrift": question},
                     f"p1_fingerprinting/recon.json#specDrift[{p.get('id') or rel + ':' + fn}]"))
        kept.append((p, rel, fn))
    out = []
    for (p, rel, fn), res in zip(kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE),
                                 strict=True):
        a = res.get("specDrift") if res else None
        if a is None:
            continue
        out.append(SpecDriftItem(
            docSource=str(p.get("source") or ""), claim=str(p["statement"]),
            actual=jev.choice_label(a), location=f"{rel}:{fn}",
            jev=a.record(policyId=str(p.get("id") or ""))))
    return out


# ── 1.13 fork-delta hunk class and risk (#3867) ─────────────────────────────

#: The replacement classes ``fork_delta._classify_replace`` chooses between.
#: ``added``/``removed`` come from the diff opcodes and are not judged.
HUNK_CLASSES: dict[str, str] = {
    "modified-logic": "the change alters what the code does",
    "modified-constant": "only a numeric constant changed",
    "rename": "a consistent identifier rename, behaviour unchanged",
    "migration": "a mechanical compiler/library migration, behaviour unchanged",
    "cosmetic-string": "only a string literal (a message, a path) changed",
    "unknown": "the hunk does not show which",
}
HUNK_RISK_LEVELS: tuple[str, ...] = (
    "no security relevance", "low", "medium", "high", "critical")


def _signature_at(text: str, line: int) -> str:
    from audit_core.source_bodies import function_at_line

    loc = function_at_line(text, line)
    return text[loc[1]:loc[2]].strip() if loc else ""


def judge_fork_hunks(
    path: str, text: str, base: str, scored: list, *, output_dir: Path | None,
) -> tuple[list, dict]:
    """A Choice for each replacement hunk's class and a Score for every hunk's risk.

    The base match is measured and is not touched. The hunk class and the risk
    weights are heuristics (#2682), so ``reviewOrder`` was ranked by fixed
    weights rather than by what the hunk does. One request per contract. A
    confident class replaces the heuristic class (kept as ``heuristicValue``);
    an unsure one leaves it. The Score becomes the ordering key, with the
    weight score kept beside it as the fallback.

    Returns ``(scored, {ScoredHunk: record})`` with replaced hunks re-built.
    """
    from dataclasses import replace

    from audit_core.phases.p1_fingerprinting.fork_delta import ScoredHunk

    if not scored:
        return scored, {}
    hunks, qs, cons = [], {}, {}
    q_class = Choice.of("Which kind of change is hunk {i}?", HUNK_CLASSES)
    for i, s in enumerate(scored):
        h = s.hunk
        hunks.append({"id": i, "kind": h.kind, "lines": f"{h.start_line}-{h.end_line}",
                      "text": h.snippet, "function": _signature_at(text, h.start_line)})
        locus = f"p1_fingerprinting/fork-delta.json#forks[{path}].changedHunks[{h.start_line}]"
        if h.kind in HUNK_CLASSES:
            qs[f"h{i}.class"] = Choice(q_class.instructions.format(i=i), q_class.options)
            cons[f"h{i}.class"] = f"{locus}.kind"
        qs[f"h{i}.risk"] = Score(
            f"How much security risk does hunk {i} add to the fork?", HUNK_RISK_LEVELS)
        cons[f"h{i}.risk"] = f"{locus}.score"
    r = jev.ask({"file": path, "base": base, "hunks": hunks}, qs,
                output_dir=output_dir, phase=PHASE, consumer=cons)
    if not r:
        return scored, {}
    out: list = []
    recs: dict = {}
    for i, s in enumerate(scored):
        rec: dict[str, Any] = {}
        a = r.get(f"h{i}.class")
        if a is not None:
            rec["class"] = a.record(heuristicValue=s.hunk.kind)
            label = jev.choice_label(a)
            if label != "unknown" and label != s.hunk.kind:
                s = ScoredHunk(replace(s.hunk, kind=label), s.score, s.risk_tags)
        a = r.get(f"h{i}.risk")
        if a is not None:
            rec["risk"] = a.record(heuristicValue=s.score, level=a.level)
        out.append(s)
        if rec:
            recs[s] = rec
    return out, recs


def order_by_score(scored: list, recs: dict) -> list:
    """Sort by the Score when every hunk has one, by the weights when not.

    Noise kinds still sort strictly below every semantic hunk: a model answer
    is a ranking signal within that rule, not a way around it.
    """
    if scored and all("risk" in recs.get(s, {}) for s in scored):
        return sorted(scored, key=lambda s: (s.noise, -float(recs[s]["risk"]["answer"]),
                                             -s.score, s.hunk.file, s.hunk.start_line))
    return sorted(scored, key=lambda s: (s.noise, -s.score, s.hunk.file, s.hunk.start_line))


# ── 1.14 attack-surface top-5 order (#3870) ─────────────────────────────────

ENTRYPOINT_RISK_LEVELS: tuple[str, ...] = (
    "negligible", "low", "moderate", "high", "critical")


def rank_attack_surface(
    repo: Path, entries: list, scans: list, actors: dict, value_flow: dict, *,
    output_dir: Path | None,
) -> list:
    """Re-order the size-ranked top-5 files by a Score per entrypoint.

    The top-5 was ordered by ``lines + 50 * externalCalls``, a size proxy that
    ignores what a function does. One request per file, a Score per external
    entrypoint over its body, the file skeleton, and the row 1.8 reachability
    and row 1.10 custody answers when the run has them. A file's key is its
    highest expected level. Ordering only: the same entries in the same slots
    of the summary, the top-5 block re-ordered among itself, and the size
    proxy kept beside each as ``heuristicValue`` (and as the order when a file
    got no Score).
    """
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity
    from audit_core.phases.p3_automated_triage._solparse import strip_noncode

    by_path = {s.path: s for s in scans}
    top = [i for i, e in enumerate(entries)
           if e.target in by_path and e.rationale.endswith("external calls")]
    if len(top) < 2:
        return entries
    reach = ((actors or {}).get("jev") or {}).get("missingAuthFunctions") or {}
    custody = ((value_flow or {}).get("jev") or {}).get("functions") or {}
    reqs, kept = [], []
    for i in top:
        e = entries[i]
        code = strip_noncode(_read(repo, e.target))
        fns = list(dict.fromkeys(e.entryFunctions))
        if not code or not fns:
            continue
        names = {f: f.split("(", 1)[0] for f in fns}
        upstream = {
            "reachability": {f: reach[n].get("probability")
                             for f, n in names.items() if n in reach},
            "custodyRole": {f: custody[f"{e.target}:{n}"]["custodyRole"].get("answer")
                            for f, n in names.items()
                            if "custodyRole" in custody.get(f"{e.target}:{n}", {})},
        }
        qs = {f"fn.{f}": Score(f"How attractive a target is the entrypoint {f} for an "
                               f"attacker of this protocol?", ENTRYPOINT_RISK_LEVELS)
              for f in fns}
        cons = {k: f"p1_fingerprinting/attack-surface.json#attackSurface[{e.target}]"
                   f".entryFunctions.{k[3:]}" for k in qs}
        # `entryFunctions` carries `name(...)`; the body is found by the name.
        state = {"file": e.target, "skeleton": skeletonize_solidity(code).strip(),
                 "entrypoints": _bodies(code, [f.split("(", 1)[0] for f in fns]),
                 "upstream": upstream}
        reqs.append((state, qs, cons))
        kept.append(i)
    keys: dict[int, float] = {}
    for i, res in zip(kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE),
                      strict=True):
        if not res:
            continue
        e = entries[i]
        s = by_path[e.target]
        recs = {k[3:]: a.record() for k, a in (res.answers or {}).items()}
        if not recs:
            continue
        keys[i] = max(float(r["answer"]) for r in recs.values())
        e.jev = {"score": keys[i], "entrypoints": recs,
                 "heuristicValue": s.line_count + 50 * s.external_calls}
    if len(keys) != len(top):
        return entries  # a file without a Score: the size order stands
    ordered = sorted(top, key=lambda i: (-keys[i], top.index(i)))
    out = list(entries)
    for slot, i in zip(top, ordered, strict=True):
        out[slot] = entries[i]
    return out


# ── 1.15 intentional sink (#3875) ───────────────────────────────────────────

#: A sink is suppressed as intentional only above this bar. Asymmetric on
#: purpose: a positive answer hides a stuck-value finding, so it has to clear
#: far more than :data:`audit_core.jev.NOUL_YES` until the bench sets it.
INTENTIONAL_SINK_TAU = 0.9

INTENTIONAL_SINK = Noul(
    "Is this value sink intended to be non-recoverable (a burn, a permanent "
    "donation, protocol-owned value), so that no function draining it is "
    "a bug?",
    true="the protocol means this value never to leave",
    false="the value is meant to be recoverable, so a missing drain is a lock",
)


def confirm_intentional_sinks(
    states: dict[str, dict], *, output_dir: Path | None,
) -> tuple[set[str], dict[str, dict]]:
    """``(still suppressed, records)`` for the keyword-marked sink nodes.

    A keyword match over policy statements marked a sink intentional and
    suppressed its stuck-value finding (#1979). Each keyword-marked node is
    asked once; it stays suppressed only above :data:`INTENTIONAL_SINK_TAU`,
    and below it the node is a candidate again and is reported. A node the
    model did not answer keeps the keyword verdict. Every node asked carries
    the record, the bar and the keyword verdict, suppressed or not.
    """
    names = sorted(states)
    reqs = [(states[n], {"intentional": INTENTIONAL_SINK},
             f"p1_fingerprinting/value-flow-completeness.json#suppressed[{n}]")
            for n in names]
    keep: set[str] = set()
    recs: dict[str, dict] = {}
    for n, res in zip(names, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE),
                      strict=True):
        a = res.get("intentional") if res else None
        if a is None:
            keep.add(n)
            continue
        suppressed = a.probability >= INTENTIONAL_SINK_TAU
        if suppressed:
            keep.add(n)
        recs[n] = a.record(heuristicValue="intentional", threshold=INTENTIONAL_SINK_TAU,
                           suppressed=suppressed)
    return keep, recs


# ── 1.16 test categories from test bodies (#3878) ───────────────────────────

TEST_CATEGORIES: dict[str, str] = {
    "reentrancy": "a reentrant call back into the protocol",
    "replay": "replaying a signature, message or transaction",
    "rounding": "rounding, precision loss or dust",
    "upgrade": "upgrading the implementation or its storage",
    "access-control": "a caller without the right role or owner being refused",
    "overflow": "arithmetic overflow or underflow",
    "flash-loan": "a flash loan",
    "frontrun": "front-running, sandwiching or other MEV ordering",
}
_TEST_FN_RE = re.compile(r"\bfunction\s+((?:test|invariant|statefulFuzz)\w*)\s*\(")
_CALLED_RE = re.compile(r"\.(\w+)\s*\(")


def decide_test_categories(
    repo: Path, test_paths: list[str], heuristic: list[str], *,
    output_dir: Path | None,
) -> tuple[list[str], dict] | None:
    """``(categoriesTested, record)`` with the body-decided categories added.

    Categories were matched on test names only (#3169), so a category a test
    exercises under an unrelated name read as untested. One request per test
    file, a Noul per (test, category) over the test bodies and the target
    functions they call. A category is added only on a confident yes, and the
    addition carries its decision ids. Because "untested" is a claim about
    absence, nothing here removes a category: the name-matched set stays, as
    ``heuristicValue`` too. ``None`` when nothing was answered.
    """
    from audit_core.source_bodies import function_body_span

    reqs, kept = [], []
    for rel in test_paths:
        text = _read(repo, rel)
        tests: dict[str, str] = {}
        for m in _TEST_FN_RE.finditer(text):
            span = function_body_span(text, m.group(1))
            if span is not None:
                tests[m.group(1)] = text[span[0]:span[2] + 1]
        if not tests:
            continue
        called = sorted({c for b in tests.values() for c in _CALLED_RE.findall(b)})
        qs = {f"{t}.{c}": Noul(f"Does the test {t} exercise {what}?")
              for t in tests for c, what in TEST_CATEGORIES.items()}
        cons = {k: f"{FP}#testScan.categoriesTested.{k.split('.', 1)[1]}" for k in qs}
        reqs.append(({"file": rel, "tests": tests, "calledFunctions": called}, qs, cons))
        kept.append(rel)
    if not reqs:
        return None
    added: dict[str, dict] = {}
    answered = False
    for rel, res in zip(kept, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE),
                        strict=True):
        for name, a in (res.answers or {}).items() if res else ():
            answered = True
            test, cat = name.split(".", 1)
            if jev.noul_state(a) == "yes":
                added.setdefault(cat, {})[f"{rel}:{test}"] = a.record()
    if not answered:
        return None
    cats = sorted(set(heuristic) | set(added))
    return cats, {"heuristicValue": list(heuristic), "categoriesTested": added}
