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
        return blob[max(0, m.start() - 60):m.end() + 40].strip()
    return ""


def _loci(rec: dict) -> set[str]:
    """Every file path and named function *rec* points at, lower-cased."""
    out: set[str] = set()
    for key in _LOCUS_FIELDS:
        for m in _LOCUS_RE.finditer(str(rec.get(key) or "")):
            out.add(m.group(1).replace("\\", "/").lower())
    fn = str(rec.get("function") or rec.get("affectedFunction") or "").strip()
    if fn:
        out.add(fn.lower())
    poc = rec.get("poc")
    if isinstance(poc, dict):
        for m in _LOCUS_RE.finditer(str(poc.get("file") or "")):
            out.add(m.group(1).replace("\\", "/").lower())
    return out


def _prose_loci(rec: dict) -> set[str]:
    """Function names the record's own prose puts in scope.

    A refutation frequently names only the function ("``calculateReturn`` is
    unreachable") and carries no locus field at all, which is precisely the
    record this lint has to be able to read.
    """
    blob = " ".join(str(rec.get(k) or "") for k in _PROSE_FIELDS)
    return {m.group(1).lower() for m in _FUNCTION_RE.finditer(blob)}


def poc_backed_loci(records: object) -> dict[str, list[str]]:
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
        for locus in _loci(rec) | _prose_loci(rec):
            out.setdefault(locus, []).append(rid)
    return out


def safety_claims(records: object) -> list[dict]:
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
            "loci": sorted(_loci(rec) | _prose_loci(rec)),
        })
    return out


def contradictions(records: object, extra_claims: object = None) -> list[dict]:
    """Every ``(safety claim, PoC-backed finding)`` pair at the same locus.

    *extra_claims* takes a second record list — ``refutations.json``'s verdicts,
    which live outside the findings artefact — so a refutation recorded there is
    checked against findings recorded here.

    Reports the pair; decides nothing. Which of the two is wrong is not
    decidable from the artefacts, and the PoC being the stronger evidence is a
    reason for the reader to re-open the refutation, not a licence to rewrite
    either record.
    """
    backed = poc_backed_loci(records)
    if not backed:
        return []
    claims = safety_claims(records)
    claims += safety_claims(extra_claims)
    out: list[dict] = []
    for claim in claims:
        for locus in claim["loci"]:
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
