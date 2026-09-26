"""Typed-model (Jev) answers for the surface scan: rows 1.1 to 1.5. (#3713)

``run_surface_scan`` calls these only when the model is available, so a run
without ``TYPESAFE_API_KEY`` never reaches them and its fingerprint is
byte-identical to one produced before they existed. The keyword answer is
always computed first, exactly as before, and kept in
``fingerprint.jev[<field>]["heuristicValue"]`` beside whatever the model changed.

Each ``jev_*`` function is the imperative half (it builds states and asks);
each ``apply``-style helper it leans on is pure.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.jev import Choice, JevAnswer, JevSession, Noul
from audit_core.phases.p1_fingerprinting import jev_p1
from audit_core.phases.p1_fingerprinting.surface_scan import (
    _DEP_PATH_PARTS,
    _INITIALIZER_TOKEN_RE,
    _SYSTEM_CLASS_MIXINS,
    _SYSTEM_CLASS_PRIMARY,
    BUCKET_SIGNALS,
    ERC_PATTERNS,
    _compose_system_class,
    _find_dep_dirs,
    _system_class_parts,
)

#: The functions whose bodies evidence each ERC, carried into the per-file
#: state so "implements, not merely calls" is judged from the body. (#3818)
ERC_FUNCTIONS: dict[str, tuple[str, ...]] = {
    "ERC-20": ("totalSupply", "balanceOf", "transfer", "transferFrom", "approve",
               "allowance"),
    "ERC-721": ("ownerOf", "safeTransferFrom", "setApprovalForAll", "getApproved",
                "isApprovedForAll", "tokenURI"),
    "ERC-1155": ("balanceOfBatch", "safeBatchTransferFrom", "safeTransferFrom",
                 "setApprovalForAll"),
    "ERC-4626": ("asset", "totalAssets", "convertToShares", "convertToAssets",
                 "deposit", "mint", "withdraw", "redeem"),
    "ERC-2771": ("isTrustedForwarder", "trustedForwarder", "_msgSender", "_msgData"),
    "ERC-1967": ("upgradeTo", "upgradeToAndCall", "_getImplementation",
                 "_setImplementation"),
    "ERC-2612": ("permit", "nonces", "DOMAIN_SEPARATOR"),
    "ERC-4337": ("validateUserOp", "validatePaymasterUserOp", "postOp"),
    "ERC-1271": ("isValidSignature",),
}
#: Body characters carried per file for the ERC question. The skeleton is the
#: load-bearing part; a body past this budget is left out, never truncated.
_ERC_BODY_BUDGET = 40_000

#: The four primary system classes, plus `none` so a target that is none of
#: them is not forced to pick one. (#3827)
PRIMARY_LABELS = [label for label, _ in _SYSTEM_CLASS_PRIMARY]
MIXIN_LABELS = [label for label, _ in _SYSTEM_CLASS_MIXINS]


def _rel(repo: Path, f: Path) -> str:
    return str(f.relative_to(repo)).replace("\\", "/")


# ── 1.1: source / test / dependency per file ────────────────────────────────


def jev_promote_sources(
    js: JevSession, repo: Path, out_scope: list[str],
    source_files: list[Path], test_files: list[Path], dep_files: list[Path],
) -> tuple[list[Path], list[Path], list[Path], dict, list[str]]:
    """Promote a path-excluded file the shared in-scope Noul calls audited source.

    The question is p0's (`jev_questions.in_scope_file_request`), so the answer
    is one decision with a p0 and a p1 consumer, and the two phases cannot
    classify a file differently (#3801). Only files the path test excludes are
    asked: the answer can promote to `source`, never demote. Vendored library
    code (`lib/`, `node_modules/` at any depth) is not asked about, nor is a
    file scope.json names out of scope. Returns the three lists, the per-file
    annotation and the files the model could not settle.
    """
    from audit_core import jev_questions as jq

    dep_dirs = _find_dep_dirs(repo)
    candidates: list[tuple[Path, str]] = []
    for f, cls in [*((f, "test") for f in test_files),
                   *((f, "dependency") for f in dep_files)]:
        rel = _rel(repo, f)
        if (any(f.is_relative_to(d) for d in dep_dirs)
                or any(part in _DEP_PATH_PARTS for part in Path(rel).parts[:-1])):
            continue
        if any(o and o in rel for o in out_scope):
            continue
        candidates.append((f, cls))
    if not candidates:
        return source_files, test_files, dep_files, {}, []
    items = [jq.in_scope_file_request(repo, str(f.relative_to(repo))) for f, _ in candidates]
    asks = [(st, qs) for st, qs in items if "skippedReason" not in st]
    results = iter(js.ask_many(asks, consumers=[
        jev_p1.consumer("fingerprint.json", "scope.contracts") for _ in asks]))
    promoted: set[Path] = set()
    files: dict[str, dict] = {}
    unsettled: list[str] = []
    for (f, cls), (st, _qs) in zip(candidates, items, strict=True):
        rel = _rel(repo, f)
        ans = None if "skippedReason" in st else next(results).get("inScope")
        p = jev_p1.prob(ans)
        if ans is not None and p is not None and p >= jev_p1.SCOPE_TAU:
            promoted.add(f)
            files[rel] = jev_p1.stamp(ans, value="source", heuristicValue=cls)
            continue
        if ans is not None:
            files[rel] = jev_p1.stamp(ans, value=cls, heuristicValue=cls)
        if p is None or p > 1.0 - jev_p1.SCOPE_TAU:
            unsettled.append(rel)
    return (
        source_files + [f for f, _ in candidates if f in promoted],
        [f for f in test_files if f not in promoted],
        [f for f in dep_files if f not in promoted],
        files,
        unsettled,
    )


def scope_limitation(unsettled: list[str]) -> str:
    """The coverage note for path-excluded files the model could not settle. Pure."""
    if not unsettled:
        return ""
    shown = ", ".join(unsettled[:5]) + (" …" if len(unsettled) > 5 else "")
    return (
        f"Jev could not decide whether {len(unsettled)} path-excluded file(s) are "
        f"audited source: {shown}. They stay classified by path (test or dependency), "
        f"which is a guess, not a measurement"
    )


# ── 1.2: protocol category ──────────────────────────────────────────────────


def jev_categories(js: JevSession, repo: Path, rels: list[str], heuristic: list[str]
                   ) -> tuple[list[str], dict, dict[str, JevAnswer]]:
    """One Noul per bucket over the in-scope skeletons. (#3806)

    A bucket the model is sure of is added or withdrawn; every bucket it is
    unsure of keeps the keyword answer, so a low-confidence answer never picks
    a side. Returns ``(categories, annotation, bucket answers)``.
    """
    from audit_core import jev_questions as jq

    state, qs = jq.protocol_category_request(repo, rels)
    res = js.ask(state, qs, consumer=jev_p1.consumer("fingerprint.json", "category"))
    if not res.ok:
        return heuristic, {"heuristicValue": ", ".join(heuristic),
                           "skippedReason": res.skippedReason}, {}
    answers = dict(res.answers or {})
    probs = {b: jev_p1.prob(a) for b, a in answers.items()}
    merged = jev_p1.merge_set(heuristic, probs, jev_p1.CATEGORY_TAU, order=list(BUCKET_SIGNALS))
    return merged, {
        "value": ", ".join(merged),
        "heuristicValue": ", ".join(heuristic),
        "buckets": {b: jev_p1.stamp(a) for b, a in answers.items()},
    }, answers


def resolve_category_disagreement(
    disagreement: str, heuristic_disagreement: str, declared: str, expected: str,
    category: str, bucket_answers: dict[str, JevAnswer],
) -> tuple[str, dict]:
    """Settle a p0/p1 category disagreement from the bucket answers. Pure. (#3806)

    Settled only when the most probable bucket is at or above
    ``CATEGORY_RESOLVE_TAU``. Otherwise the disagreement is kept, with both
    sides and the winning bucket's decision id on the record: a low-confidence
    answer never picks the more probable side.
    """
    if not (disagreement or heuristic_disagreement) or not bucket_answers:
        return disagreement, {}
    winner, ans = max(bucket_answers.items(), key=lambda kv: (float(kv[1].value), kv[0]))
    resolved = float(ans.value) >= jev_p1.CATEGORY_RESOLVE_TAU
    ann = jev_p1.stamp(
        ans, resolved=resolved, p0ProtocolType=declared, p0Bucket=expected,
        p1Category=category, winningBucket=winner, value="" if resolved else disagreement,
        heuristicValue=heuristic_disagreement,
    )
    return ("" if resolved else disagreement), ann


# ── 1.3: ERC set ────────────────────────────────────────────────────────────


def erc_state(repo: Path, rel: str, text: str) -> dict:
    """The file skeleton plus the bodies of the functions each ERC defines."""
    from audit_core.jev_state import function_body

    state = jev_p1.file_state(repo, rel)
    if "skippedReason" in state:
        return state
    bodies: dict[str, str] = {}
    used = 0
    for name in dict.fromkeys(n for names in ERC_FUNCTIONS.values() for n in names):
        fn = function_body(text, name)
        if fn is None or used + len(fn["source"]) > _ERC_BODY_BUDGET:
            continue
        bodies[name] = fn["source"]
        used += len(fn["source"])
    state["functions"] = bodies
    return state


def erc_questions() -> dict[str, Noul]:
    return {
        erc: Noul(f"Does this contract implement {erc} itself, rather than merely call, "
                  f"import or inherit an unused interface for it? Judge from the "
                  f"declarations and the function bodies, not from comments.")
        for erc in ERC_PATTERNS
    }


def jev_ercs(js: JevSession, repo: Path, files: list[Path], heuristic: list[str]
             ) -> tuple[list[str], dict, list[str]]:
    """One Noul per ERC per file, the single arbiter of the regex. (#3818)

    Per file, the regex hits are kept wherever the model is unsure and
    overridden where it is sure; the fingerprint's set is the union over files.
    Returns ``(ercs, annotation, files the model left unsettled)``.
    """
    texts: list[tuple[str, str]] = []
    for f in sorted(files):
        try:
            texts.append((_rel(repo, f), f.read_text(errors="replace")))
        except OSError:
            continue
    qs = erc_questions()
    states = [erc_state(repo, rel, text) for rel, text in texts]
    asks = [(st, qs) for st in states if "skippedReason" not in st]
    results = iter(js.ask_many(asks, consumers=[
        jev_p1.consumer("fingerprint.json", "ercsDetected") for _ in asks]))
    final: set[str] = set()
    contracts: dict[str, dict] = {}
    decided: dict[str, list[str]] = {}
    unsettled: list[str] = []
    for (rel, text), st in zip(texts, states, strict=True):
        hits = [erc for erc, pat in ERC_PATTERNS.items() if pat.search(text)]
        res = None if "skippedReason" in st else next(results)
        answers = dict(res.answers or {}) if res is not None else {}
        probs = {e: jev_p1.prob(a) for e, a in answers.items()}
        merged = jev_p1.merge_set(hits, probs, jev_p1.ERC_TAU, order=list(ERC_PATTERNS))
        final.update(merged)
        if answers:
            contracts[rel] = {e: jev_p1.stamp(a, value=e in merged, heuristicValue=e in hits)
                              for e, a in answers.items()}
            for e, a in answers.items():
                if jev_p1.tri(probs[e], jev_p1.ERC_TAU) is not None:
                    decided.setdefault(e, []).append(a.decisionId)
        if any(jev_p1.tri(probs.get(e), jev_p1.ERC_TAU) is None for e in hits):
            unsettled.append(rel)
    ercs = sorted(final)
    ann: dict = {"value": ercs, "heuristicValue": list(heuristic), "contracts": contracts}
    changed = {
        e: {"value": "added" if e in final else "withdrawn",
            "jevDecisionIds": sorted(set(decided.get(e, [])))}
        for e in sorted(set(heuristic) ^ final)
    }
    if changed:
        ann["changed"] = changed
    return ercs, ann, unsettled


def erc_limitation(unsettled: list[str]) -> str:
    """The coverage note for contracts whose regex ERC set Jev did not confirm. Pure."""
    if not unsettled:
        return ""
    shown = ", ".join(unsettled[:5]) + (" …" if len(unsettled) > 5 else "")
    return (
        f"the ERC set of {len(unsettled)} contract(s) is the regex answer that Jev could "
        f"not confirm or reject: {shown}"
    )


# ── 1.4: upgrade model ──────────────────────────────────────────────────────


def jev_upgrade(js: JevSession, repo: Path, files: list[Path], heuristic_model: str,
                heuristic_surface: str, upgrades: list[str]) -> tuple[str, str, dict]:
    """The p0 upgrade-family Nouls, shared, in p0's claim shape. (#3823)

    The request is `jev_questions.upgrade_family_request`, so p0 and p1 read one
    decision per file. A family is asserted when any file is sure of it; the
    surface is ``none-found`` only when every answer is a confident no, and
    ``unknown`` whenever an answer was missing or unsure. A bare initializer is
    never a family. Returns ``(upgradeModel, upgradeSurface, annotation)``.
    """
    from audit_core import jev_questions as jq
    from audit_core.phases.p0_scoping.scope_recon import _UPGRADE_PATTERNS

    rels = [_rel(repo, f) for f in sorted(files)]
    items = [jq.upgrade_family_request(repo, rel) for rel in rels]
    asks = [(st, qs) for st, qs in items if "skippedReason" not in st]
    results = iter(js.ask_many(asks, consumers=[
        jev_p1.consumer("fingerprint.json", "upgradeModel") for _ in asks]))
    families: set[str] = set()
    per_family: dict[str, dict] = {}
    unsettled = False
    for rel, (st, _qs) in zip(rels, items, strict=True):
        if "skippedReason" in st:
            unsettled = True
            continue
        answers = dict(next(results).answers or {})
        if not answers:
            unsettled = True
            continue
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            text = ""
        heur = [fam for fam, pat in _UPGRADE_PATTERNS if pat.search(text)]
        probs = {fam: jev_p1.prob(a) for fam, a in answers.items()}
        families.update(jev_p1.merge_set(heur, probs, jev_p1.UPGRADE_TAU))
        for fam, a in answers.items():
            if jev_p1.tri(probs[fam], jev_p1.UPGRADE_TAU) is None:
                unsettled = True
            row = per_family.setdefault(fam, {"jevDecisionIds": [], "maxProbability": 0.0})
            row["jevDecisionIds"].append(a.decisionId)
            row["maxProbability"] = round(max(row["maxProbability"], float(a.value)), 4)
    ordered = [fam for fam in jq.UPGRADE_FAMILIES if fam in families]
    for fam, row in per_family.items():
        row["present"] = fam in families
    model = ", ".join(ordered)
    if ordered and any(_INITIALIZER_TOKEN_RE.match(t) for t in upgrades):
        model += ", InitializerBased"
    if ordered:
        surface = "detected"
    elif not rels or unsettled:
        surface = "unknown"
    else:
        surface = "none-found"
    ann = {"value": model, "heuristicValue": heuristic_model, "families": per_family}
    return model, surface, ann


# ── 1.5: composition model ──────────────────────────────────────────────────


def composition_questions() -> dict:
    qs: dict = {"primary": Choice(
        "Which primary kind of system is this code? Judge from the interfaces it "
        "implements and its external functions, not from constant names or comments.",
        {**{lb: None for lb in PRIMARY_LABELS}, "none": "none of the listed kinds"})}
    for mixin in MIXIN_LABELS:
        qs[mixin] = Noul(f"Does this system implement the {mixin} capability itself, "
                         f"not merely name a constant or library that sounds like it?")
    return qs


def apply_composition(sys_tokens: set[str], answers: dict[str, JevAnswer]
                      ) -> tuple[str, dict]:
    """The composition model from the keyword parts and the answers. Pure. (#3827)

    The Choice replaces the primary class only when its confidence clears
    ``COMPOSITION_TAU``; a low-confidence Choice is recorded as ``unknown`` and
    the keyword primary stands. Mix-ins follow :func:`jev_p1.merge_set`.
    """
    primary_h, mixins_h = _system_class_parts(sys_tokens)
    heuristic = _compose_system_class(primary_h, mixins_h)
    ans = answers.get("primary")
    label = ans.label(jev_p1.COMPOSITION_TAU) if ans is not None else "unknown"
    primary = primary_h if label == "unknown" else ("" if label == "none" else label)
    probs = {m: jev_p1.prob(a) for m, a in answers.items() if m != "primary"}
    mixins = jev_p1.merge_set(mixins_h, probs, jev_p1.COMPOSITION_TAU, order=MIXIN_LABELS)
    value = _compose_system_class(primary, mixins)
    ann: dict = {"value": value, "heuristicValue": heuristic,
                 "mixins": {m: jev_p1.stamp(a) for m, a in answers.items() if m != "primary"}}
    if ans is not None:
        ann["primary"] = jev_p1.stamp(ans, value=label, heuristicValue=primary_h)
    return value, ann


def jev_composition(js: JevSession, repo: Path, rels: list[str], sys_tokens: set[str],
                    facts: dict) -> tuple[str | None, dict]:
    """A Choice for the primary class and a Noul per mix-in, one request. (#3827)

    State: the in-scope skeletons plus the 1.2 bucket probabilities and the 1.3
    ERC set as upstream facts. Returns ``(None, annotation)`` when skipped.
    """
    res = js.ask(jev_p1.target_state(repo, rels, facts), composition_questions(),
                 consumer=jev_p1.consumer("fingerprint.json", "compositionModel"))
    if not res.ok:
        return None, {"skippedReason": res.skippedReason}
    return apply_composition(sys_tokens, dict(res.answers or {}))
