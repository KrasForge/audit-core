"""One lint: a safety claim and a demonstration cannot both stand. (#3535)

Two records in the same ``triaged-findings.json`` directly contradicted each
other and nothing noticed:

- **F-051** asserted "``calculateReturn`` is unreachable with ``maturityRate ==
  0``", recorded as a refutation — a claim of *safety*.
- **F-006** carried a green, runnable PoC proving ``calculateReturn`` **is**
  reachable with ``maturityRate == 0`` and panics forever.

One of those is execution-backed and the other is prose. Read against the source
the refutation turns out to be half wrong, and had it been cited in the report it
would have argued a confirmed Medium out of existence.

**A wrong refutation is more dangerous than a wrong finding.** A false finding
wastes a reviewer's time; a false refutation deletes a real bug *and* supplies a
reason not to look again. Refutations are valuable — the same run correctly
refuted three other conclusions — which is exactly why the wrong ones have to be
caught rather than trusted.

The principle is the one the pipeline already relies on everywhere else: Phase 6
exists because a demonstration beats an argument. This is the one place it was
not enforced. So: **execution evidence outranks prose.** A safety claim whose
locus overlaps a PoC-backed finding's locus is contested, and the pair is
reported. Nothing is rewritten — which record is wrong is not decidable from
here, and only the reader can settle it.
"""

from __future__ import annotations

import re

__all__ = [
    "SAFETY_CLAIM_RE",
    "asserts_safety",
    "contradictions",
    "declared_functions",
    "discriminating",
    "poc_backed_loci",
    "safety_claims",
]

#: Prose that asserts a code path cannot be reached or cannot be exploited.
#: Deliberately narrow: these are *positive* safety claims, not hedges. A
#: finding that says "may be unreachable" is not asserting anything.
SAFETY_CLAIM_RE = re.compile(
    r"\b(?:is |are |remains? )?"
    r"(?:un-?reachable|not reachable|cannot be reached|never reached|"
    r"not exploitable|cannot be exploited|no attack path|not a (?:real )?bug|"
    r"is safe|proven safe|verified safe|no impact|benign|false positive)\b",
    re.IGNORECASE,
)

#: "Unreachable" is not a safety word on its own. In a CDP or vault audit it is
#: most often the IMPACT: an unreachable payout path, unreachable collateral, an
#: unreachable liquidation. "This code path is unreachable, so the bug cannot
#: happen" and "the withdrawal path is unreachable, so the funds are stuck" are
#: opposite polarities, and the regex saw one token. `CAND-079`'s "the collateral
#: tokens are unreachable through any code path" is the STATEMENT OF THE BUG and
#: was read as a claim that the protocol is safe. (#3618)
_IMPACT_CONTEXT_RE = re.compile(
    r"\b(?:funds?|collateral|tokens?|assets?|ether|eth|balances?|deposits?|"
    r"rewards?|payouts?|withdrawals?|redemptions?|liquidations?|fees?|"
    r"stuck|locked|frozen|trapped|bricked|lost|strand(?:ed)?|"
    r"never (?:paid|called|executed|liquidated))\b",
    re.IGNORECASE,
)

#: The claim words for which :data:`_IMPACT_CONTEXT_RE` is consulted. The rest
#: ("not a bug", "false positive", "proven safe") are unambiguous whatever they
#: sit beside.
_AMBIGUOUS_CLAIM_RE = re.compile(
    r"un-?reachable|not reachable|cannot be reached|never reached",
    re.IGNORECASE,
)

#: A hedge in front of the claim turns it into a question, not an assertion.
_HEDGE_RE = re.compile(
    r"\b(?:may|might|could|possibly|perhaps|unclear|unsure|appears?|seems?|"
    r"probably|likely|suspect)\b",
    re.IGNORECASE,
)

#: How much text before the claim is searched for a hedge.
_HEDGE_WINDOW = 48

#: Where a record's prose lives.
_PROSE_FIELDS = (
    "rationale", "refutationRationale", "notes", "description", "impact",
    "rootCause", "redTeamReason", "title", "reason",
)

#: Where a record's locus lives.
_LOCUS_FIELDS = (
    "location", "locus", "affectedCode", "source", "file", "sourceLocation",
)

#: A source locator: ``src/Vault.sol`` or ``src/Vault.sol:120-140``.
_LOCUS_RE = re.compile(
    r"([\w./\\-]+\.(?:sol|vy|rs|cairo|move|sw|ts))(?::\d+(?:-\d+)?)?")

#: A function name mentioned in prose, e.g. ``calculateReturn`` in
#: "`calculateReturn` is unreachable". A locus is a file OR a named function:
#: the contradicting pair in the report named the same function and no file.
_FUNCTION_RE = re.compile(r"[`'\"]?\b([a-z_]\w{3,})\s*\(\s*\)?[`'\"]?")

#: Identifiers this regex matches that are NOT a locus. `address(0)` is a cast;
#: `recipient)` inside a sentence is a variable. On a 57-finding CDP protocol
#: almost every record mentions `address(...)` somewhere in eight prose fields,
#: so any two of them "shared a locus" and the lint fired 38 times out of 50 —
#: 49 of the 50 errors on that clean run were false positives, and the one true
#: one sat 39 lines down the list. A locus that cannot be a declared function is
#: not a locus. (#3618)
_NOT_A_LOCUS = frozenset({
    # Solidity casts and builtins the regex reads as calls.
    "address", "payable", "bool", "bytes", "string", "uint", "int",
    "keccak256", "sha256", "ripemd160", "ecrecover", "addmod", "mulmod",
    "require", "assert", "revert", "emit", "return", "type", "this", "super",
    "new", "delete", "selfdestruct", "blockhash", "gasleft", "abi",
    # Words a sentence puts before "(" that name a parameter, not a function.
    "recipient", "sender", "caller", "owner", "amount", "value", "token",
    "account", "user", "attacker", "victim", "params", "args", "data",
    "index", "count", "total", "result", "reason", "case", "example",
    "note", "step", "line", "above", "below", "here", "them", "these",
    "which", "that", "this_", "when", "then", "with", "from", "into",
})
#: `uint256(` / `bytes32(` / `int128(` — a sized cast, same class as `address(`.
_SIZED_TYPE_RE = re.compile(r"^(?:u?int|bytes)\d+$")

#: A declared callable in `p1_fingerprinting/skeleton.md`, which keeps every
#: signature and elides only bodies. Solidity `function`/`modifier` plus the
#: brace-language packs' `fn`, so the allowlist works on a non-EVM target too.
#: (#3675)
_DECLARATION_RE = re.compile(
    r"\b(?:function|modifier|fn)\s+([A-Za-z_]\w*)\s*[(<]")


def asserts_safety(text: str) -> str:
    """The safety claim *text* makes, or ``""``. Pure.

    A hedged claim ("this may be unreachable") returns ``""``: it is a question,
    and contesting a question with a PoC is noise.
    """
    blob = str(text or "")
    for m in SAFETY_CLAIM_RE.finditer(blob):
        before = blob[max(0, m.start() - _HEDGE_WINDOW):m.start()]
        if _HEDGE_RE.search(before):
            continue
        window = blob[max(0, m.start() - 60):m.end() + 40].strip()
        # An "unreachable" sitting next to value language is the impact, not a
        # safety claim. (#3618)
        if (_AMBIGUOUS_CLAIM_RE.search(m.group(0))
                and _IMPACT_CONTEXT_RE.search(window)):
            continue
        return window
    return ""


def _add_locus(out: set[str], m: re.Match[str]) -> None:
    """Record both the bare path and, when present, ``path:line``.

    `_LOCUS_RE` has always captured the line group and `_loci` discarded it, so
    `Foo.sol:248` and `Foo.sol:344` collapsed to one key. On a one-contract
    audit every record then shares that key and every safety claim pairs with
    every passing PoC: 17 of one run's 34 validator warnings, all structurally
    guaranteed and none decidable. The false-pair rate is O(1/N) in the file
    count, so at N = 1 it is total.

    Both are emitted rather than only the specific one, because a claim that
    cites a line and a PoC that cites only the file still belong together. The
    non-discriminating bare path is dropped later, by frequency, where the
    whole record set is in view. (#3675)
    """
    path = m.group(1).replace("\\", "/").lower()
    out.add(path)
    if m.group(0).lower() != path:
        out.add(m.group(0).replace("\\", "/").lower())


def _loci(rec: dict) -> set[str]:
    """Every file path and named function *rec* points at, lower-cased."""
    out: set[str] = set()
    for key in _LOCUS_FIELDS:
        for m in _LOCUS_RE.finditer(str(rec.get(key) or "")):
            _add_locus(out, m)
    fn = str(rec.get("function") or rec.get("affectedFunction") or "").strip()
    if fn:
        out.add(fn.lower())
    poc = rec.get("poc")
    if isinstance(poc, dict):
        for m in _LOCUS_RE.finditer(str(poc.get("file") or "")):
            _add_locus(out, m)
    return out


def declared_functions(
    records: object, skeleton: str | None = None
) -> frozenset[str]:
    """The function names that actually exist, lower-cased. (#3675)

    An allowlist, replacing the half of `_NOT_A_LOCUS`'s job that a denylist
    cannot do. `_FUNCTION_RE` reads any lower-case word of 4+ letters before
    `(` as a function name, so a word from the middle of a sentence became a
    locus -- `again`, on the reported run. #3618 added ~50 such words by hand;
    the remaining ones are the rest of English, and a denylist cannot enumerate
    English.

    Two sources, unioned. *skeleton* is `p1_fingerprinting/skeleton.md`, which
    is the authoritative one: it lists every declared signature in the target,
    so a prose token is a function-locus exactly when the target declares it.
    The records' own structured `function` / `affectedFunction` fields are the
    fallback for a run that has no p1 artefact yet. That fallback is narrower
    than the truth -- a function named only in prose is not in it, and its
    claims lose their function-locus -- so pass the skeleton when there is one.

    An EMPTY result means no source of truth was available, and the caller
    falls back to the `_NOT_A_LOCUS` denylist rather than dropping every prose
    locus. An allowlist that cannot be built is not an allowlist.
    """
    out: set[str] = set()
    for rec in records if isinstance(records, list) else []:
        if not isinstance(rec, dict):
            continue
        for key in ("function", "affectedFunction"):
            name = str(rec.get(key) or "").strip().lower()
            if name:
                out.add(name.split("(")[0].strip())
    for m in _DECLARATION_RE.finditer(str(skeleton or "")):
        out.add(m.group(1).lower())
    out.discard("")
    return frozenset(out)


def discriminating(loci_by_record: list[set[str]], *, threshold: float = 0.5
                   ) -> set[str]:
    """The loci that actually identify a place. (#3675)

    A locus is only usable as an identity if it discriminates. One shared by
    more than *threshold* of the records is the audit's single contract, not a
    place within it, and pairing on it produces O(n^2) findings that are
    guaranteed rather than discovered. Below four records there is no frequency
    to measure, the same reason `corpus_terms` declines there.
    """
    total = len(loci_by_record)
    if total < 4:
        return {locus for loci in loci_by_record for locus in loci}
    counts: dict[str, int] = {}
    for loci in loci_by_record:
        for locus in loci:
            counts[locus] = counts.get(locus, 0) + 1
    return {locus for locus, n in counts.items() if n <= total * threshold}


def _prose_loci(
    rec: dict,
    text: str | None = None,
    allowed: frozenset[str] | None = None,
) -> set[str]:
    """Function names the record's own prose puts in scope.

    A refutation frequently names only the function ("``calculateReturn`` is
    unreachable") and carries no locus field at all, which is precisely the
    record this lint has to be able to read.

    *text*, when given, restricts the scan to that span — the claim's own
    window. A locus that merely appears somewhere in the same eight-field blob
    is not the locus the claim is about, and scanning the whole blob is what
    made two unrelated findings "share" `address`. (#3618)

    *allowed*, when non-empty, is :func:`declared_functions` and the token has
    to be one of them. The `_NOT_A_LOCUS` denylist still applies, and is the
    only filter when no allowlist could be built. (#3675)
    """
    blob = (
        text if text is not None
        else " ".join(str(rec.get(k) or "") for k in _PROSE_FIELDS)
    )
    return {
        name for name in (
            m.group(1).lower() for m in _FUNCTION_RE.finditer(blob)
        )
        if name not in _NOT_A_LOCUS and not _SIZED_TYPE_RE.match(name)
        and (not allowed or name in allowed)
    }


def poc_backed_loci(
    records: object, allowed: frozenset[str] | None = None
) -> dict[str, list[str]]:
    """``{locus: [record ids]}`` for every record with a PASSING PoC.

    A scaffold is not evidence — it is generated to compile before anything is
    implemented — so only ``verified`` counts, or a PoC with a real command and
    no scaffold flag on an artefact written before ``verified`` had a producer.
    """
    out: dict[str, list[str]] = {}
    for rec in records if isinstance(records, list) else []:
        if not isinstance(rec, dict):
            continue
        poc = rec.get("poc")
        if not isinstance(poc, dict) or poc.get("scaffold"):
            continue
        if not (poc.get("verified") or poc.get("command")):
            continue
        rid = str(rec.get("id") or rec.get("findingId") or "")
        for locus in _loci(rec) | _prose_loci(rec, allowed=allowed):
            out.setdefault(locus, []).append(rid)
    return out


def safety_claims(
    records: object, allowed: frozenset[str] | None = None
) -> list[dict]:
    """``[{id, claim, loci}]`` for every record asserting a path is safe."""
    out: list[dict] = []
    for rec in records if isinstance(records, list) else []:
        if not isinstance(rec, dict):
            continue
        # A record that carries its own passing PoC is making a finding, not a
        # safety claim, whatever its prose says about neighbouring code.
        poc = rec.get("poc")
        if isinstance(poc, dict) and poc.get("verified"):
            continue
        blob = " ".join(str(rec.get(k) or "") for k in _PROSE_FIELDS)
        claim = asserts_safety(blob)
        if not claim:
            continue
        out.append({
            "id": str(rec.get("id") or rec.get("findingId")
                      or rec.get("conclusionId") or ""),
            "claim": claim,
            # Prose loci from the CLAIM's window only; declared locus fields
            # are structured and stay whole-record. (#3618)
            "loci": sorted(_loci(rec) | _prose_loci(rec, claim, allowed)),
        })
    return out


def contradictions(
    records: object,
    extra_claims: object = None,
    *,
    skeleton: str | None = None,
) -> list[dict]:
    """Every ``(safety claim, PoC-backed finding)`` pair at the same locus.

    *extra_claims* takes a second record list — ``refutations.json``'s verdicts,
    which live outside the findings artefact — so a refutation recorded there is
    checked against findings recorded here.

    *skeleton* is ``p1_fingerprinting/skeleton.md``, which turns the prose
    function extractor from a denylist into an allowlist. See
    :func:`declared_functions`. (#3675)

    Reports the pair; decides nothing. Which of the two is wrong is not
    decidable from the artefacts, and the PoC being the stronger evidence is a
    reason for the reader to re-open the refutation, not a licence to rewrite
    either record.
    """
    allowed = declared_functions(records, skeleton)
    backed = poc_backed_loci(records, allowed)
    if not backed:
        return []
    # A locus shared by most of the record set names the audit, not a place
    # inside it, so pairing on it is guaranteed rather than discovered. On a
    # one-contract target that is the contract's own path, and it produced 15
    # of one run's 17 hits. Measured over the FINDINGS, which is the set the
    # frequency is meaningful over; a claim from the refutations overlay is
    # then read against the surviving keys. (#3675)
    usable = discriminating([
        _loci(rec) | _prose_loci(rec, allowed=allowed)
        for rec in records if isinstance(rec, dict)
    ] if isinstance(records, list) else [])
    claims = safety_claims(records, allowed)
    claims += safety_claims(extra_claims, allowed)
    out: list[dict] = []
    for claim in claims:
        for locus in claim["loci"]:
            if locus not in usable:
                continue
            hits = [h for h in backed.get(locus, []) if h != claim["id"]]
            if not hits:
                continue
            out.append({
                "claimId": claim["id"],
                "claim": claim["claim"],
                "locus": locus,
                "contradictedBy": sorted(set(hits)),
            })
            break
    return out
