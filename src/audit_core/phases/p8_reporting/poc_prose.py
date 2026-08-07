"""Phase 8 - the human-readable text inside an inlined PoC. (#3496)

A per-finding submission inlines its exploit's source verbatim, so the PoC's
comments, `assert*` messages and `emit log_*` labels are read by a client or a
triager as part of the argument. They were the one half of that document the
prose pass never touched: on one engagement the report body carried 0 em dashes
(converted deliberately) and the 1,026 inlined comment lines carried 82, and
nothing had ever linted them.

Style is the small half. The large half is that **nothing swept PoC text when a
finding was corrected**, so a retracted claim survived into the shipped
deliverable. A sweep finding's capital model was corrected -- it is not
zero-capital -- and the correction reached the title, impact and description
while the PoC kept emitting

    assertEq(gained, 100e18, "the Zero-capital-sweep-... finding: attacker YBT
             delta equals the full stranded position");

which renders directly beneath prose saying the claim is retracted. A stale
claim in an assertion string is worse than a stale claim in prose, because it
reads as machine-verified fact.

**What this module will not do.** It rewrites only the human-readable *string*:
never an assertion's operands, never a comparison, never control flow. Changing
what a test asserts is falsifying evidence; changing how it describes itself is
editing. So the retracted-wording sweep **flags and never rewrites** -- the
correct repair for a stale assertion label is usually to re-run the PoC, and a
tool that quietly relabels it would hide exactly the contradiction worth seeing.

**Why this does not contradict `CLAUDE.md`.** That rule keeps STE away from
"Solidity or Python source ... and this repo's code comments", because
audit-core's causal comment style is the most valuable thing in the codebase.
It protects *audit-core's own source*. A generated PoC is a client-facing
deliverable that happens to live in a `.sol` file, and the distinguishing test
is whether the text is inlined into a report someone outside the team reads.
`src/audit_core/**` and the target's own contracts are never touched by this.
"""

from __future__ import annotations

import re

__all__ = [
    "normalise_poc_prose", "retracted_wording", "poc_prose_spans",
]

#: A `//` line comment's body, and a `/* … */` block's body.
_LINE_COMMENT = re.compile(r"(//)([^\n]*)")
_BLOCK_COMMENT = re.compile(r"(/\*)(.*?)(\*/)", re.DOTALL)

#: The MESSAGE argument of a Forge assertion, and an `emit log_named_*` label.
#: Both are the last-but-one or trailing string literal, and in every case the
#: string is the only part this module may touch -- the operands beside it are
#: the evidence.
_ASSERT_MESSAGE = re.compile(
    r"(\b(?:assert\w*|require)\s*\([^;]*?,\s*)(\"(?:[^\"\\]|\\.)*\")(\s*\))",
    re.DOTALL,
)
_LOG_LABEL = re.compile(
    r"(\bemit\s+log(?:_named)?_\w*\s*\(\s*)(\"(?:[^\"\\]|\\.)*\")",
)

#: An em dash or en dash used as punctuation. The report body converts these
#: deliberately, so an inlined PoC carrying them makes one document read in two
#: registers.
_DASH = re.compile(r"\s*[—–]\s*")


def poc_prose_spans(source: str) -> list[tuple[int, int]]:
    """``(start, end)`` of every human-readable span in *source*. (#3496)

    Comments, assertion messages and log labels -- and nothing else. Exposed so
    a caller can check that a rewrite touched only these, which is the property
    that separates editing from falsifying evidence.
    """
    spans: list[tuple[int, int]] = []
    for m in _LINE_COMMENT.finditer(source):
        spans.append((m.start(2), m.end(2)))
    for m in _BLOCK_COMMENT.finditer(source):
        spans.append((m.start(2), m.end(2)))
    for rx in (_ASSERT_MESSAGE, _LOG_LABEL):
        for m in rx.finditer(source):
            spans.append((m.start(2), m.end(2)))
    return sorted(spans)


def normalise_poc_prose(source: str) -> tuple[str, int]:
    """*source* with the report's dash policy applied to its prose. Pure.

    Returns ``(text, replacements)``. Only the spans :func:`poc_prose_spans`
    identifies are rewritten, so the assertion beside a message is bit-identical
    afterwards.
    """
    if not source:
        return source, 0
    spans = poc_prose_spans(source)
    if not spans:
        return source, 0
    out: list[str] = []
    cursor = 0
    count = 0
    for start, end in spans:
        if start < cursor:      # nested match (a comment inside a string)
            continue
        out.append(source[cursor:start])
        fragment = source[start:end]
        rewritten, n = _DASH.subn(" - ", fragment)
        count += n
        out.append(rewritten)
        cursor = end
    out.append(source[cursor:])
    return "".join(out), count


#: Words too common to identify a retracted claim on their own. A phrase made
#: only of these would flag every PoC in the suite.
_STOPWORDS = frozenset({
    "the", "a", "an", "and", "or", "but", "if", "then", "than", "that", "this",
    "these", "those", "is", "are", "was", "were", "be", "been", "being", "to",
    "of", "in", "on", "at", "by", "for", "with", "from", "as", "it", "its",
    "not", "no", "can", "will", "would", "could", "should", "has", "have",
    "had", "does", "do", "did", "so", "all", "any", "each", "which", "when",
})

#: How many distinctive words a superseded phrase must contribute before a
#: match counts. One shared word is a coincidence; a run of them is the old
#: claim still being asserted.
_MIN_PHRASE_WORDS = 3


def _words(text: str) -> list[str]:
    """Lower-case word tokens, splitting hyphens.

    Hyphens split because a retracted claim reaches a PoC as a SLUG of the old
    title -- ``Zero-capital-sweep-TempusController`` -- and tokenising that as
    one hyphenated word is why the reported assertion label went unflagged while
    the log line beside it, spelling the same claim in plain words, was caught.
    """
    return re.findall(r"[a-z0-9]+", (text or "").lower())


def _phrases(text: str) -> list[list[str]]:
    """Distinctive word runs in *text*, split on punctuation."""
    out: list[list[str]] = []
    for chunk in re.split(r"[.;:,\n]+", (text or "").lower()):
        words = [
            w for w in _words(chunk)
            if w not in _STOPWORDS and len(w) > 2
        ]
        if len(words) >= _MIN_PHRASE_WORDS:
            out.append(words)
    return out


def retracted_wording(source: str, superseded: list[str]) -> list[dict]:
    """PoC prose still asserting a claim the finding has retracted. (#3496)

    *superseded* is the prior text a correction replaced --
    `justificationHistory[].supersededText` (#3491), plus any prior title. The
    two features are the same bug in two artefacts: later evidence retracts a
    claim, and one copy of it does not get the message.

    **Flags, never rewrites.** A stale assertion label usually means the PoC
    itself needs re-running against the corrected model, and silently relabelling
    it would hide the contradiction rather than resolve it. Returns one row per
    hit with the line number and the matched phrase, so a reviewer can act.

    Restricted to prose spans, so a variable named after the old claim is not
    reported: renaming an identifier is a code change, not an edit.
    """
    if not source or not superseded:
        return []
    phrases = [p for text in superseded for p in _phrases(text)]
    if not phrases:
        return []
    hits: list[dict] = []
    seen: set[tuple[int, str]] = set()
    for start, end in poc_prose_spans(source):
        fragment = source[start:end]
        words = _words(fragment)
        if not words:
            continue
        for phrase in phrases:
            run = _longest_run(words, phrase)
            if len(run) < _MIN_PHRASE_WORDS:
                continue
            line = source.count("\n", 0, start) + 1
            key = (line, " ".join(run))
            if key in seen:
                continue
            seen.add(key)
            hits.append({
                "line": line,
                "phrase": " ".join(run),
                "text": " ".join(fragment.split())[:200],
            })
    return sorted(hits, key=lambda h: (h["line"], h["phrase"]))


def _longest_run(words: list[str], phrase: list[str]) -> list[str]:
    """The longest run of *phrase* appearing in order inside *words*."""
    best: list[str] = []
    wordset = set(words)
    current: list[str] = []
    for word in phrase:
        if word in wordset:
            current.append(word)
            if len(current) > len(best):
                best = list(current)
        else:
            current = []
    return best
