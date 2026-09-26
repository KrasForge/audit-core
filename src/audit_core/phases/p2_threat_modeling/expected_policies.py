"""Phase 2 — reconstruct the *intended policy* from docs/NatSpec into checkable
expectations (``expected-policies.json``).

The hardest bug class is code that is internally consistent and plausible but
*wrong relative to intent*: the reward distributed on a cross-chain-inclusive
basis instead of this-chain borrows (LEND H-12), the redemption that ignores an
in-flight liquidation (LEND H-17), the NatSpec that says "owner" while the code
enforces an operator-chosen role (Karak F-002). No detector smell, no missing
check, no type error — the code faithfully implements the wrong policy, so the
only handle on it is the intent the developers wrote down.

The p3 ``spec_conformance_scan`` detector already surfaces the two narrowest,
line-anchored seeds (a NatSpec-vs-code *access* contradiction and a requirement
TODO). This producer does the complementary, broader job: it reconstructs a
structured, function-keyed catalog of *expected policies* from NatSpec, the
README/docs prose, and requirement comments — prioritising the value-affecting
ones (reward basis, loss allocation, fee routing, access intent) where a
divergence is a fund-loss bug — so the p4 spec-conformance review lane can locate
each policy's implementation and diff it. Deterministic: it extracts what was
*written*, and hands the conformance judgement to the review lane. (#1979)
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import ExpectedPolicies, ExpectedPolicy
from audit_core.phases.p1_fingerprinting.doc_recon import (
    _collect_docs,
    _detect_spec_drift_sources,
)
from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
from audit_core.phases.p3_automated_triage._solparse import line_of as _line_of
from audit_core.runner import log

PHASE = "2-expected-policies"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── policy categorisation ────────────────────────────────────────────────────
#
# Each category carries the keywords that place a statement in it. The first
# three are value-affecting: a divergence between the stated policy and the code
# moves funds to the wrong party. ``access-intent`` is who-may-call intent (a
# privilege-escalation seed); ``behavioral`` is everything else worth checking.
_CATEGORY_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("reward-basis", (
        "reward", "distribut", "emission", "incentive", "accru", "yield",
        "apr", "apy", "per share", "per token", "pro rata", "pro-rata",
    )),
    ("loss-allocation", (
        "loss", "liquidat", "seize", "socciali", "socializ", "bad debt",
        "insolven", "slash", "haircut", "shortfall", "writeoff", "write-off",
        "underwater", "redeem", "redemption",
    )),
    ("fee-routing", (
        "fee", "treasury", "protocol reward", "protocolreward", "sweep",
        "collect", "commission", "protocol-owned", "skim", "royalt",
    )),
    ("access-intent", (
        "only the owner", "only owner", "onlyowner", "only admin", "governance",
        "authorized", "authorised", "permission", "restricted to", "role",
        "may call", "can call", "callable by", "reserved for",
    )),
)

# Value words that make an otherwise-behavioral statement value-affecting.
_VALUE_WORDS = (
    "fund", "token", "asset", "collateral", "balance", "value", "amount",
    "share", "debt", "borrow", "repay", "withdraw", "deposit", "mint", "burn",
    "transfer", "payout", "principal", "interest",
)

# A doc/NatSpec sentence is a *policy* (a rule the code must uphold) only when it
# carries a normative modal or a distributive/quantitative claim — not a bare
# description ("returns the balance"). This is the noise gate that keeps the
# catalog to statements worth diffing against the implementation.
#
# Every *stem* alternative carries its own ``\w*``. The group used to close with a
# bare ``)\b`` while the stems were left truncated, which made them unmatchable:
# ``distribut``/``allocat``/``entitl`` can only be followed by a word character in
# real English ("distributed", "allocated", "entitled"), and ``proportional`` never
# matched "proportionally" — so the gate rejected exactly the reward-basis /
# loss-allocation / fee-routing sentences this producer exists to reconstruct, and
# handed the p4 spec-conformance lane an empty catalog. The whole-word
# alternatives still rely on the group-closing ``\b``. (#2503)
_POLICY_SIGNAL_RE = re.compile(
    r"\b(?:must|should|shall|always|never|only|each|every|per|pro[\s-]?rata"
    r"|distribut\w*|allocat\w*|proportional\w*|based on|according to"
    r"|is\s+calculated|is\s+computed|is\s+determined|entitl\w*"
    r"|is\s+credited|is\s+charged|is\s+minted|is\s+burned|requires?"
    r"|ensur\w*|enforc\w*|guarante\w*)\b",
    re.IGNORECASE,
)

# A *definitional* line — ``**Bonus Multiplier** = Math.min(100000, ((MyRatio *
# 10000) / (Global Ratio)) + 10000)`` — is the most checkable policy a protocol
# can publish, and the signal gate above cannot see one: every alternative in it
# is an English modal, verb or preposition, and a formula line has no verb. So
# the "distributive/quantitative claim" this producer says it reconstructs was
# reachable only through prose *about* a quantity, never through the quantity's
# own published definition. On the Datamine white-paper the whole reward system
# is five such lines and not one reached the catalog, leaving the p4
# spec-conformance lane nothing to diff the reward math against — while the
# implementation's additive bonus floor sat 10000x below the published one.
# Kept deliberately tight so general prose matching is untouched: a short label,
# an ``=``, a right-hand side that actually computes (a digit or an arithmetic
# operator), and a named value quantity. A README's ``Set FOO = bar`` has
# neither of the last two. (#3722)
_FORMULA_LINE_RE = re.compile(
    r"^\s*(?:[-*+]\s+)?(?:#{1,6}\s+)?[*_`]{0,2}\s*"
    r"(?P<label>[A-Za-z][\w .'\-/()]{0,59}?)\s*[*_`]{0,2}\s*"
    r"=\s*(?P<expr>[^=].*[\d+*/%()\-].*)$"
)

# The quantity a formula has to name before it counts as a policy, and the
# subset of those that make it reward-basis.
_FORMULA_QUANTITY_RE = re.compile(
    r"\b(?:reward|ratio|multiplier|bonus|rate|apr|apy|yield|emission|fee|"
    r"share|price|amount|supply|balance|weight|interest|principal|payout|"
    r"collateral|debt|penalt\w*|mint\w*|unminted|burn\w*|lock\w*|stak\w*)\b",
    re.IGNORECASE,
)
# A doc's fenced code blocks are full of assignment statements
# (``globalBurnedAmount = globalBurnedAmount.add(amount);``) that fit the
# formula shape exactly and are not policy statements — they are the
# implementation, which is the thing the policy gets diffed *against*. On the
# Datamine docs 11 of them came in alongside the 5 real formulas before this
# filter, which is the noise the formula gate exists not to add. Rejecting a
# statement terminator, a type declaration and a compound/comparison operator
# removes all 11 and keeps all 5: a published formula ends at its expression.
# (#3722)
_CODE_LINE_RE = re.compile(
    r"[;{},]\s*$"
    r"|^\s*(?:uint\d*|int\d*|address|bool|bytes\d*|string|mapping|struct|enum"
    r"|var|let|const|public|private|internal|external|memory|storage)\b"
    r"|(?:==|=>|\+=|-=|\*=|/=|//|/\*)",
    re.IGNORECASE,
)

_REWARD_QUANTITY_RE = re.compile(
    r"\b(?:reward|ratio|multiplier|bonus|rate|apr|apy|yield|emission"
    r"|mint\w*|unminted)\b",
    re.IGNORECASE,
)

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
# NatSpec tag lines whose prose states behaviour (skip @param/@return name noise
# only when they carry no policy signal — handled by the signal gate downstream).
_NATSPEC_TAG_RE = re.compile(r"@(notice|dev|param|return)\b\s*(.*)")

# Requirement-bearing inline markers — the same family the p3 detector seeds on,
# lifted here as project-level policy statements (source=comment-todo).
_REQUIREMENT_MARKER_RE = re.compile(
    r"//+\s*(?:TODO|FIXME|BUG|HACK|XXX|NOTE|INVARIANT|SPEC)\b[^\n]*"
    r"(?:must\b|should\b|always|never|only\b|require|enforce|ensure|"
    r"distribut|allocat|per\b|basis|compulsor|mandator|before|after|"
    r"snapshot|reward|fee|loss|liquidat|redeem)[^\n]*",
    re.IGNORECASE,
)


def _categorise(text: str) -> tuple[str, bool]:
    """(category, valueAffecting) for a policy statement."""
    low = text.lower()
    for cat, kws in _CATEGORY_KEYWORDS:
        if any(k in low for k in kws):
            value_affecting = cat in ("reward-basis", "loss-allocation", "fee-routing")
            if not value_affecting:
                value_affecting = any(w in low for w in _VALUE_WORDS)
            return cat, value_affecting
    return "behavioral", any(w in low for w in _VALUE_WORDS)


def _preceding_natspec(lines: list[str], func_idx: int) -> str:
    """The contiguous ``///`` / ``/** */`` block immediately above a function.

    Returns the natspec prose with tag markers folded to plain text, or "" when
    the line above is not documentation.
    """
    doc: list[str] = []
    k = func_idx - 1
    while k >= 0:
        s = lines[k].strip()
        if not s:
            break
        # NatSpec doc-comments only (``///`` or ``/** … */``). A plain ``//`` line
        # is not NatSpec; requirement TODOs in ``//`` comments are the
        # comment-todo extractor's job, so treating them as NatSpec here would
        # double-count them under a function key. ``*`` / ``*/`` continue a block.
        if s.startswith(("///", "/**", "*")) or s.endswith("*/"):
            cleaned = s.lstrip("/* ").rstrip("*/ ").strip()
            m = _NATSPEC_TAG_RE.search(cleaned)
            if m:
                cleaned = m.group(2).strip()
            if cleaned:
                doc.append(cleaned)
            if s.startswith("/**"):
                break
            k -= 1
            continue
        break
    return " ".join(reversed(doc)).strip()


def _split_sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.;!?])\s+|\n+", text)
    return [p.strip() for p in parts if p and p.strip()]


def _extract_natspec_policies(sources: list[tuple[str, str]]) -> list[ExpectedPolicy]:
    """One policy per function whose NatSpec states a normative/quantitative rule."""
    out: list[ExpectedPolicy] = []
    for path, raw in sources or ():
        if not isinstance(raw, str):
            continue
        lines = raw.splitlines()
        for i, line in enumerate(lines):
            fm = _FUNC_RE.search(line)
            if not fm:
                continue
            doc = _preceding_natspec(lines, i)
            if not doc or not _POLICY_SIGNAL_RE.search(doc):
                continue
            statement = doc[:400]
            cat, value_affecting = _categorise(statement)
            fn = fm.group(1)
            out.append(ExpectedPolicy(
                source="natspec",
                locus=f"{path}:{i + 1}",
                function=fn,
                statement=statement,
                category=cat,
                valueAffecting=value_affecting,
                checkHint=(
                    f"open {fn}() and confirm its implementation realises this "
                    f"stated policy. A faithful implementation of the *wrong* "
                    f"policy is the bug."
                ),
            ))
    return out


def _extract_comment_policies(sources: list[tuple[str, str]]) -> list[ExpectedPolicy]:
    """Requirement-bearing inline markers (INVARIANT/SPEC/TODO 'must …')."""
    out: list[ExpectedPolicy] = []
    for path, raw in sources or ():
        if not isinstance(raw, str):
            continue
        for m in _REQUIREMENT_MARKER_RE.finditer(raw):
            statement = m.group(0).strip()[:300]
            cat, value_affecting = _categorise(statement)
            out.append(ExpectedPolicy(
                source="comment-todo",
                locus=f"{path}:{_line_of(raw, m.start())}",
                statement=statement,
                category=cat,
                valueAffecting=value_affecting,
                checkHint="confirm the code actually enforces this stated requirement.",
            ))
    return out


def _formula_policy(sentence: str) -> tuple[str, bool] | None:
    """(category, valueAffecting) when *sentence* is a published formula line.

    ``None`` when it is not one, so the caller falls back to the prose gate. A
    formula that defines a named value quantity is value-affecting by
    construction: the reason to extract it at all is that its constants and its
    input quantities can differ from the ones in the code. (#3722)
    """
    if not _FORMULA_LINE_RE.match(sentence):
        return None
    if _CODE_LINE_RE.search(sentence) or not _FORMULA_QUANTITY_RE.search(sentence):
        return None
    cat, _ = _categorise(sentence)
    if cat == "behavioral" and _REWARD_QUANTITY_RE.search(sentence):
        cat = "reward-basis"
    return cat, True


def _extract_doc_policies(doc_text: str) -> list[ExpectedPolicy]:
    """Project-level policy sentences from README / spec prose."""
    out: list[ExpectedPolicy] = []
    seen: set[str] = set()
    for sent in _split_sentences(doc_text):
        if len(sent) < 20 or len(sent) > 300:
            continue
        formula = _formula_policy(sent)
        if formula is None and not _POLICY_SIGNAL_RE.search(sent):
            continue
        if formula is not None:
            cat = formula[0]
        else:
            cat, value_affecting = _categorise(sent)
            # Doc prose is noisy; keep only value-affecting policy sentences so
            # the catalog stays diff-worthy rather than echoing the whole README.
            if not value_affecting:
                continue
        key = sent.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(ExpectedPolicy(
            source="doc",
            locus="",
            statement=sent,
            category=cat,
            valueAffecting=True,
            checkHint=(
                "diff this published formula against the expression that "
                "implements it, constant by constant and input by input. A "
                "constant an order of magnitude off, or a different input "
                "quantity, is the bug."
                if formula is not None else
                "locate the code path that implements this documented rule and "
                "confirm it matches. Docs can be aspirational, so verify."
            ),
        ))
    return out


# ── doc policy → implementing function ──────────────────────────────────────
#
# A doc policy used to be written with `locus=""` and `function=""`, so
# `review_allocation.policy_targets` had nothing to route and the
# spec-conformance lane started empty for every target whose policies live in
# the README rather than in NatSpec -- the usual case. This is the deterministic
# candidate pass: identifier overlap between the sentence and function names,
# scoped to a contract the sentence names. It picks a function only when one
# shares a word with the sentence, and records the whole ranked list so the
# reviewer (or a model-assisted choice layered on top) can see the alternatives.
# (#3911)

_CONTRACT_DECL_RE = re.compile(
    r"\b(abstract\s+contract|contract|library|interface)\s+(\w+)")
_CAMEL_SPLIT_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_STEM_SUFFIXES = ("ations", "ation", "ings", "ing", "ed", "es", "s", "e")
#: Name fragments too generic to count as evidence of a match.
_NAME_NOISE = frozenset({
    "get", "set", "is", "has", "the", "to", "of", "and", "for", "all", "by",
    "on", "in", "at", "from", "with", "do", "can", "internal", "external",
    "total", "amount", "value", "address", "user", "account", "data", "info",
})
_MAX_CANDIDATES = 5


def _word_stem(word: str) -> str:
    w = word.lower()
    for suf in _STEM_SUFFIXES:
        if w.endswith(suf) and len(w) - len(suf) >= 4:
            return w[: -len(suf)]
    return w


def _name_stems(name: str) -> set[str]:
    return {
        _word_stem(p) for p in _CAMEL_SPLIT_RE.findall(name)
        if len(p) >= 3 and p.lower() not in _NAME_NOISE
    }


def function_index(sources: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """``(contract, function)`` for every implemented function. Pure.

    Interface members are skipped: a policy is implemented by the contract, not
    by the declaration it conforms to.
    """
    out: list[tuple[str, str]] = []
    for _path, raw in sources or ():
        if not isinstance(raw, str):
            continue
        decls = [(m.start(), m.group(1), m.group(2))
                 for m in _CONTRACT_DECL_RE.finditer(raw)]
        for fm in _FUNC_RE.finditer(raw):
            owner = next(((kind, name) for pos, kind, name in reversed(decls)
                          if pos < fm.start()), ("", ""))
            if owner[0] == "interface":
                continue
            pair = (owner[1], fm.group(1))
            if pair not in out:
                out.append(pair)
    return out


def resolve_policy_functions(
    sentence: str, index: list[tuple[str, str]],
) -> list[str]:
    """Ranked ``Contract.function`` candidates for a doc *sentence*. Pure.

    A function is a candidate when a word of its name (camelCase-split, lightly
    stemmed, generic fragments dropped) appears in the sentence. Ranked by the
    number of shared words, then by the share of the name they cover, then by
    name for stability. When the sentence names a contract that has a
    candidate, only that contract's functions are kept.
    """
    words = _WORD_RE.findall(sentence)
    sent_stems = {_word_stem(w) for w in words if len(w) >= 3}
    named = {w.lower() for w in words}

    scored: list[tuple[int, float, str, str]] = []
    for contract, fn in index:
        stems = _name_stems(fn)
        if not stems:
            continue
        hit = len(stems & sent_stems)
        if hit:
            scored.append((hit, hit / len(stems), contract, fn))
    scoped = [s for s in scored if s[2] and s[2].lower() in named]
    if scoped:
        scored = scoped
    scored.sort(key=lambda s: (-s[0], -s[1], s[2], s[3]))
    out: list[str] = []
    for _h, _c, contract, fn in scored:
        label = f"{contract}.{fn}" if contract else fn
        if label not in out:
            out.append(label)
    return out[:_MAX_CANDIDATES]


def _attach_doc_functions(
    policies: list[ExpectedPolicy], index: list[tuple[str, str]],
) -> None:
    """Fill ``function`` / ``candidates`` on each doc policy. Mutates."""
    for p in policies:
        if p.source != "doc" or p.function:
            continue
        p.candidates = resolve_policy_functions(p.statement, index)
        if p.candidates:
            p.function = p.candidates[0].rsplit(".", 1)[-1]


def run_expected_policies(
    repo: Path,
    *,
    fingerprint: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Phase 2 — reconstruct expected policies from NatSpec + docs + requirement
    comments into a function-keyed catalog. Deterministic — no LLM call. Writes
    ``expected-policies.json`` when *output_dir* is given.

    Value-affecting policies (reward basis, loss allocation, fee routing) are
    ordered first; the p4 spec-conformance lane diffs each against the code.
    """
    _log("reconstructing expected policies from NatSpec + docs")
    sources = gather_sources(Path(repo))

    policies: list[ExpectedPolicy] = []
    policies.extend(_extract_natspec_policies(sources))
    policies.extend(_extract_comment_policies(sources))

    try:
        sds = _detect_spec_drift_sources(Path(repo))
        doc_text = _collect_docs(Path(repo), sds)
    except OSError:
        doc_text = ""
    if doc_text:
        doc_policies = _extract_doc_policies(doc_text)
        _attach_doc_functions(doc_policies, function_index(sources))
        policies.extend(doc_policies)

    # Deduplicate on (source, locus, statement); then rank value-affecting first,
    # preserving discovery order within each rank so the catalog is stable.
    deduped: list[ExpectedPolicy] = []
    seen: set[tuple[str, str, str]] = set()
    for p in policies:
        key = (p.source, p.locus, p.statement.lower())
        if key in seen:
            continue
        seen.add(key)
        deduped.append(p)
    deduped.sort(key=lambda p: 0 if p.valueAffecting else 1)

    for idx, p in enumerate(deduped, 1):
        p.id = f"EP-{idx:03d}"

    value_affecting = sum(1 for p in deduped if p.valueAffecting)
    if deduped:
        note = (
            f"{len(deduped)} expected polic(y/ies) reconstructed "
            f"({value_affecting} value-affecting). Diff each against the code in "
            f"the p4 spec-conformance lane"
        )
    else:
        # Name what was searched. "No policy-bearing docs found" is an
        # authoritative-sounding claim that a reader cannot check, and it was
        # wrong on a target whose specification sat one directory above the
        # audited sub-project. A falsifiable statement invites the correction.
        # (#3313)
        from audit_core.phases.p1_fingerprinting.doc_recon import (
            _doc_files,
            doc_search_description,
        )
        n_docs = len(_doc_files(Path(repo)))
        note = (
            f"no expected policies reconstructed. Searched {n_docs} document(s) "
            f"({doc_search_description(Path(repo))}), plus NatSpec and "
            f"requirement comments in scope. If the protocol's specification "
            f"lives outside those roots, the p4 spec-conformance lane has "
            f"nothing to diff against and its result is UNKNOWN, not clean"
        )
    _log(note)
    result = ExpectedPolicies(
        status="run",
        policyCount=len(deduped),
        valueAffectingCount=value_affecting,
        policies=deduped,
        notes=note,
    )
    if output_dir is not None:
        import json

        out = output_dir / "expected-policies.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()
