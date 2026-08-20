"""Phase 8 - the submission boundary: internal ids stop here. (#3466)

Everything upstream of p8 is keyed by the pipeline's own numbering. p4 writes
``F-001``, p6 writes ``CAND-002`` and names its scaffold ``Exploit_CAND_002``,
p5 writes ``DYN-006``, p8 assigns ``C-01``. Those ids are load-bearing: the
p4->p6->p7->p8 join, the dedup ledger and the traceability matrix all run on
them, and ``report.json`` and the internal ``report.md`` keep every one.

What crosses the boundary into a **submission** is a different document. It is
read in isolation, by a judge or a triager with exactly one file in front of
them, so an internal id there is at best noise and at worst a dangling
reference: "what makes this finding distinct from F-001" is the argument
against a duplicate verdict, addressed to a reader who cannot see F-001. The
same leak reaches the attached PoC, which is the artefact a judge actually runs.

So this module is a scrub applied to *rendered* submission output rather than a
fix in each producer. Prose reaches p8 from many places (three phases of
generators plus agent-authored narrative), and a per-producer fix covers only
the ones that exist today. Scrubbing the assembled text covers all of them, and
:func:`scan_internal_ids` re-reads the result so a new producer cannot quietly
reintroduce the leak.

A cross-reference is *resolved*, never deleted: ``F-001`` becomes "the
unfloored-curve finding". The clause is doing analytical work and only the label
is wrong.
"""

from __future__ import annotations

import re

#: The pipeline's internal namespaces. ``F`` is p4/p8's finding id, ``CAND`` p6's
#: exploit candidate, ``DYN`` p5's dynamic finding, ``SUS`` p4's suspicious site,
#: ``EXP``/``CHAIN`` p6's exploit and chain ids.
_NAMESPACED_ID_RE = re.compile(
    r"\b(?:F|CAND|DYN|SUS|EXP|CHAIN)[-_]\d{1,4}\b", re.IGNORECASE)

#: p6's generated PoC contract/file identifier, e.g. ``Exploit_CAND_002``.
_EXPLOIT_CONTRACT_RE = re.compile(r"\bExploit_[A-Za-z]+_\d{1,4}\b")

#: The severity-tier label p8 assigns, e.g. ``C-01``. Two digits minimum, so an
#: L2 reference (``L-2``) and a hyphenated word are both left alone. Unlike the
#: namespaced ids this one is legitimate in a CONSOLIDATED report -- it indexes
#: the findings table -- and wrong only in a standalone per-finding submission,
#: where there is no table for it to index into.
_TIER_ID_RE = re.compile(r"\b[CHMLI]-\d{2,3}\b")

#: A sentence that exists only to state the internal dedup ledger. Removing the
#: ids from it would leave "Corroborating PoCs for the findings merged into this
#: one: another finding in this audit, another finding in this audit" -- the
#: sentence has no meaning to a submission reader once the ids are gone, so the
#: whole sentence goes. (#3466 point 3)
#:
#: The body cannot be a plain ``[^.]*``: the ledger's payload is a list of PoC
#: FILE paths, so it is full of dots that do not end a sentence. Reading
#: ``.sol,`` as a terminator cut the match short and left "The bug is real.sol,
#: F-029 in b.t.sol, DYN-001 in c.sol." behind -- debris that reads worse than
#: the ledger it replaced. A dot ends the sentence only before whitespace or EOF.
_MERGE_LEDGER_RE = re.compile(
    r"[^.\n]*\b(?:merged into this one|findings merged into this"
    r"|corroborating pocs? for)\b"
    r"(?:[^.\n]|\.(?!\s|$))*"
    r"\.?[ \t]*",
    re.IGNORECASE)

#: A fenced code block, captured so :func:`re.split` hands the body back as its
#: own chunk. Inlined PoC source arrives this way, and it is evidence: a reader
#: diffing it against the on-disk test must see the same text. (#3670)
_FENCE_RE = re.compile(r"(```.*?(?:```|\Z))", re.DOTALL)

#: What an id resolves to when no finding in the report claims it. It happens:
#: a merged source id names a record that no longer exists on its own.
UNKNOWN_FINDING = "another finding in this audit"
#: A valid Solidity identifier, not a phrase: an exploit-contract reference is
#: as likely to sit inside a fenced code block or a ``--match-contract``
#: argument as in prose, and "the attached proof of concept" there is a syntax
#: error the reader has to reverse-engineer.
UNKNOWN_POC = "PoC_Attached"

_DESCRIBE_STOPWORDS = frozenset({
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with",
    "from", "is", "are", "was", "were", "be", "can", "has", "have", "that",
    "this", "it", "its", "no", "not", "any", "all", "makes", "made", "when",
    "which", "so", "but", "by", "at", "as",
})

#: Four, not three. Three dropped the distinctive term from "fee accrual floors
#: ibRatio to zero" and left "the fee-accrual-floors finding", which points at
#: the wrong half of the sentence.
_DESCRIBE_WORDS = 4


def _text(value: object) -> str:
    return str(value or "").strip()


def _significant(title: str, limit: int = _DESCRIBE_WORDS) -> list[str]:
    words = [w for w in re.split(r"[^A-Za-z0-9]+", title) if w]
    kept = [w for w in words if w.lower() not in _DESCRIBE_STOPWORDS]
    return (kept or words)[:limit]


def describe_finding(finding: dict) -> str:
    """A short noun phrase a submission reader can actually resolve.

    ``{"title": "settleAuction reads an unfloored curve"}`` becomes "the
    settleAuction-reads-unfloored-curve finding". Deliberately derived from the title
    rather than invented: the phrase has to point at something the reader could
    recognise if they saw the other submission.
    """
    if not isinstance(finding, dict):
        return UNKNOWN_FINDING
    words = _significant(_text(finding.get("title")))
    if not words:
        return UNKNOWN_FINDING
    return f"the {'-'.join(words)} finding"


def _ids_of(finding: dict) -> list[str]:
    """Every id this finding answers to, including its merged source ids."""
    out = [_text(finding.get(k)) for k in ("id", "findingId", "sourceId")]
    out += [_text(m) for m in (finding.get("mergedFrom") or [])]
    cand = _text(finding.get("candidateId") or finding.get("exploitCandidate"))
    if cand:
        out.append(cand)
        out.append(f"Exploit_{cand.replace('-', '_')}")
    return [i for i in out if i]


def build_alias_map(findings: list[dict] | None) -> dict[str, str]:
    """``{internal id (lower-cased): description}`` over a report's findings.

    A merged source id resolves to the surviving finding's description, which is
    where its evidence actually lives now.

    An ``Exploit_CAND_NNN`` mentioned in a finding's PoC text resolves to THAT
    finding's export name, not to a description. It is an identifier, and it
    appears in fenced Solidity and in ``--match-contract`` arguments where a
    noun phrase does not compile. The consolidated submission view holds many
    findings at once, so this per-finding mapping is the only way it can rename
    each PoC to the right thing. (#3466)
    """
    aliases: dict[str, str] = {}
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        phrase = describe_finding(finding)
        for ident in _ids_of(finding):
            aliases.setdefault(ident.lower(), phrase)
        export = poc_contract_name(finding)
        evidence = " ".join(_text(finding.get(k)) for k in (
            "poc", "affectedCode", "description", "attackScenario"))
        for contract in _EXPLOIT_CONTRACT_RE.findall(evidence):
            aliases.setdefault(contract.lower(), export)
    return aliases


# ── exported PoC naming ────────────────────────────────────────────────────


def poc_contract_name(finding: dict) -> str:
    """The exported PoC's contract identifier, e.g. ``PoC_EmptyIndexDrain``.

    A judge reads ``forge test --match-contract`` and the file it names. Both
    carried the candidate number, which is the one place the internal numbering
    is not merely noise: it is inside a Solidity identifier the reader must type.
    """
    words = _significant(_text(finding.get("title")) if isinstance(finding, dict)
                         else "", limit=4)
    camel = "".join(w[:1].upper() + w[1:] for w in words if w)
    return f"PoC_{camel}" if camel else "PoC_Finding"


def poc_file_name(finding: dict) -> str:
    """The exported PoC's filename, matching :func:`poc_contract_name`."""
    return f"{poc_contract_name(finding)}.t.sol"


#: The header ``automated_exploit_prep`` writes at the top of every scaffold.
#: It carries BOTH namespaces at once, inside the Solidity source.
_POC_HEADER_RE = re.compile(
    r"^[ \t]*//[ \t]*(?:Auto-generated )?PoC for [^\n]*\n", re.MULTILINE)


def strip_poc_header(source: str, replacement: str = "") -> str:
    """Drop the generated ``// PoC for CAND-002 (F-005): ...`` header line.

    *replacement* substitutes a description-only header when one is wanted; the
    default removes the line entirely.
    """
    if not isinstance(source, str):
        return ""
    return _POC_HEADER_RE.sub(replacement, source)


# ── the scrub ──────────────────────────────────────────────────────────────


def strip_internal_ids(
    text: str,
    aliases: dict[str, str] | None = None,
    *,
    tier_ids: bool = False,
    poc_name: str = "",
) -> str:
    """Resolve every internal id in *text* into something the reader can use.

    *aliases* comes from :func:`build_alias_map`; an id it does not know becomes
    :data:`UNKNOWN_FINDING` rather than vanishing, so the sentence still parses.

    ``None`` is NOT the same as ``{}``. ``{}`` is a map that was built and is
    empty, so an id in it is genuinely absent and the sentinel is right.
    ``None`` is a caller who did not build one, and substituting there turns
    every id in the document into plausible English nobody will notice:
    `gen_per_finding_reports` omitted the argument and shipped 78 occurrences
    of "another finding in this audit" to a client, three of them inside
    inlined PoC source. So an unresolvable id is left VERBATIM when no map was
    supplied, where :func:`scan_internal_ids` reports it as the leak it is.
    (#3670)

    *tier_ids* also strips the ``C-01`` severity-tier labels. Off by default:
    they index the findings table in a consolidated report and belong there. Turn
    it on for a standalone per-finding submission, which has no table.

    *poc_name* is the exported contract name that replaces ``Exploit_CAND_NNN``,
    so a ``--match-contract`` instruction still names something runnable.
    """
    if not isinstance(text, str) or not text:
        return ""
    supplied = aliases is not None
    lookup = {k.lower(): v for k, v in (aliases or {}).items()}

    def _finding(match: re.Match[str], *, prose: bool = True) -> str:
        hit = lookup.get(match.group(0).lower())
        if hit is not None:
            return hit
        # Inside a fence the substitute has to survive being read as code, and
        # a bare noun phrase does not: "another finding in this audit
        # end-to-end DRAIN proof of concept" was shipped inside a `@notice`.
        # An id in evidence is part of the evidence. (#3670)
        return UNKNOWN_FINDING if supplied and prose else match.group(0)

    def _contract(match: re.Match[str]) -> str:
        # `UNKNOWN_POC` is a valid Solidity identifier chosen for exactly this
        # position, so the fence rule above does not apply to it.
        hit = poc_name or lookup.get(match.group(0).lower())
        if hit:
            return hit
        return UNKNOWN_POC if supplied else match.group(0)

    def _pass(chunk: str, *, prose: bool) -> str:
        # The contract pattern runs first: `Exploit_CAND_002` contains
        # `CAND_002`, and resolving the inner id first would leave a mangled
        # identifier.
        out = _EXPLOIT_CONTRACT_RE.sub(_contract, chunk)
        out = _NAMESPACED_ID_RE.sub(lambda m: _finding(m, prose=prose), out)
        if tier_ids:
            out = _TIER_ID_RE.sub(lambda m: _finding(m, prose=prose), out)
        return out

    # Odd-indexed chunks are the fenced bodies; `_FENCE_RE` keeps the fence
    # markers with them so nothing is lost on the rejoin.
    parts = _FENCE_RE.split(text)
    return "".join(
        _pass(part, prose=(i % 2 == 0)) for i, part in enumerate(parts)
    )


def _drop_merge_ledger_prose(text: str) -> str:
    # A space, not "": the match eats the whitespace that separated the ledger
    # from the sentence before it, and "real.Fix it." is its own defect.
    return re.sub(r"[ \t]{2,}", " ", _MERGE_LEDGER_RE.sub(" ", text))


def drop_merge_ledger(text: str) -> str:
    """Remove the internal dedup ledger sentences from submission PROSE.

    Fenced bodies are skipped, for the same reason :func:`strip_internal_ids`
    skips them: an inlined PoC is evidence, and a reader diffing it against the
    on-disk test has to see the same text. The ledger is a generated English
    sentence that never appears inside Solidity, so nothing is missed — but the
    whitespace collapse that tidies up after it is not sentence-shaped at all,
    and applied document-wide it re-indented every line of every inlined PoC to
    a single leading space. A 40-line exploit arrived in the submission with its
    nesting flattened, which is the artefact a triager reads to decide the bug
    is real. (#3780)
    """
    if not isinstance(text, str) or not text:
        return ""
    # Odd-indexed chunks are the fenced bodies; `_FENCE_RE` keeps the fence
    # markers with them so nothing is lost on the rejoin.
    parts = _FENCE_RE.split(text)
    return "".join(
        _drop_merge_ledger_prose(part) if i % 2 == 0 else part
        for i, part in enumerate(parts)
    )


def scrub_submission(
    text: str,
    aliases: dict[str, str] | None = None,
    *,
    tier_ids: bool = False,
    poc_name: str = "",
) -> str:
    """:func:`drop_merge_ledger` then :func:`strip_internal_ids`. The boundary."""
    return strip_internal_ids(
        drop_merge_ledger(text), aliases, tier_ids=tier_ids, poc_name=poc_name)


# ── the gate ───────────────────────────────────────────────────────────────


def scan_internal_ids(text: str, *, tier_ids: bool = False) -> list[str]:
    """Every internal id still present in *text*, deduplicated and sorted.

    The regression guard. p8 already runs a redaction pass over outward-facing
    output; this is the same shape of check on the same files. Without it the
    leak comes back, because the ids are correct everywhere else in the pipeline.
    """
    if not isinstance(text, str) or not text:
        return []
    found = set(_EXPLOIT_CONTRACT_RE.findall(text))
    found |= set(_NAMESPACED_ID_RE.findall(text))
    if tier_ids:
        found |= set(_TIER_ID_RE.findall(text))
    return sorted(found)


def submission_slug(title: str, limit: int = 60) -> str:
    """A filename slug, cut on a word boundary. Empty titles get ``finding``.

    Cutting on a byte count produced names ending mid-word --
    ``…and-1-wei-of-donat``, ``…getrate-and-five-quo`` -- which read as
    corrupted rather than abbreviated. The last whole word is dropped instead,
    unless that would leave almost nothing (a single very long first word), in
    which case the hard cut is still better than an empty slug. (#3494)
    """
    slug = re.sub(r"[^a-z0-9]+", "-", _text(title).lower()).strip("-")
    if len(slug) <= limit:
        return slug or "finding"
    cut = slug[:limit]
    boundary = cut.rfind("-")
    if boundary >= limit // 2:
        cut = cut[:boundary]
    return cut.rstrip("-") or "finding"


#: The tier id a submission filename may carry, e.g. ``H-01``. Deliberately the
#: same shape as `_TIER_ID_RE`: anything else in the finding's `id` field is an
#: internal id and must not reach a filename either.
_FILENAME_TIER_RE = re.compile(r"^[CHMLI]-\d{2,3}$", re.IGNORECASE)


def submission_filename(
    tier_id: str, title: str, taken: set[str], suffix: str = ".md",
) -> str:
    """``H-01-<slug>.md`` — severity-ordered, unique by construction. (#3494)

    The filename carries the tier id and the BODY does not, and the split is the
    point rather than an inconsistency.

    A submission body is read in isolation by a judge who has no findings table,
    so ``H-01`` there is a dangling reference -- which is why #3466 scrubs it.
    A filename is never read by that judge: an Immunefi/C4 submission is filed
    by pasting the body, and the file stays on the operator's disk. There the id
    is exactly what is needed, because the operator is working a queue: without
    it the directory sorts alphabetically by title, so a listing opens on a
    Medium with a High third, ``H-*.md`` is not a working glob, and every hop
    from ``report.md``'s "H-04" to its file goes through the index by hand.

    It also restores uniqueness by construction. A 60-char title slug can
    collide between two findings sharing a prefix; a tier id cannot.
    """
    stem = submission_slug(title)
    tid = _text(tier_id).strip().upper()
    if _FILENAME_TIER_RE.match(tid):
        stem = f"{tid}-{stem}"
    return unique_name(stem, taken, suffix)


def unique_name(stem: str, taken: set[str], suffix: str = ".md") -> str:
    """``<stem><suffix>``, or ``<stem>-2<suffix>`` when the name is taken.

    The tier-id prefix makes a collision impossible in practice, but a finding
    whose id is missing or malformed falls back to the title slug alone, and two
    findings can share one.
    """
    name = f"{stem}{suffix}"
    n = 1
    while name in taken:
        n += 1
        name = f"{stem}-{n}{suffix}"
    taken.add(name)
    return name
