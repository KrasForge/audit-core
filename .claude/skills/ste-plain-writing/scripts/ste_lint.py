#!/usr/bin/env python3
"""Report mechanical Simplified Technical English and AI-slop signals.

Vendored from https://github.com/Ryuketsukami/ste-plain-writing (MIT, see
../LICENSE) with one change: ``strip_code`` also drops indented blocks and
source-comment lines.

Why that change matters here. audit-core's per-finding reports inline the
Phase-6 Solidity PoC, and upstream ``strip_code`` only removes ``` fences and
backtick spans. Everything else was scored as English prose: on one real finding
73 of 127 "violations" were Solidity comment lines, so the file scored 13.85
when its true prose score was 6.00. A linter that mismeasures the artefact by
2x is worse than no linter, because the number invites tuning against it.

The score is a diagnostic, never a target. See ../SKILL.md.
"""

from __future__ import annotations

import glob
import json
import os
import re
import sys

MARKETING = [
    "seamless",
    "seamlessly",
    "robust",
    "powerful",
    "cutting-edge",
    "effortless",
    "effortlessly",
    "world-class",
    "next-generation",
    "revolutionary",
    "blazing",
    "lightning-fast",
    "elegant",
    "delightful",
    "turnkey",
    "best-in-class",
    "state-of-the-art",
    "game-changing",
    "first-class",
    "battle-tested",
    "enterprise-grade",
    "supercharge",
    "unlock",
    "unleash",
    "empower",
    "empowers",
]
BANNED = [
    "begin",
    "begins",
    "commence",
    "commences",
    "initiate",
    "initiates",
    "originate",
    "utilize",
    "utilizes",
    "utilizing",
    "leverage",
    "leverages",
    "leveraging",
    "facilitate",
    "facilitates",
    "ensure",
    "ensures",
    "ensuring",
    "prior to",
    "subsequent to",
    "obtain",
    "obtains",
    "acquire",
    "acquires",
    "demonstrate",
    "demonstrates",
    "additionally",
    "furthermore",
    "moreover",
    "comprehensive",
    "comprehensively",
    "utilization",
    "aforementioned",
    "henceforth",
    "therein",
    "whilst",
    "amongst",
    "numerous",
    "myriad",
    "plethora",
    "in order to",
    "a variety of",
    "in the event that",
    "due to the fact that",
    "it is important to note",
]
PHRASAL = [
    "spin up",
    "spin down",
    "reach out",
    "dive into",
    "dives into",
    "diving into",
    "kick off",
    "kicks off",
    "roll out",
    "rolls out",
    "tear down",
    "ramp up",
    "circle back",
    "drill down",
    "spun up",
    "reaching out",
]
MODAL_HEDGE = [
    "it is important to note",
    "it should be noted",
    "it is worth noting",
    "please note that",
    "as mentioned",
    "as noted above",
]
# --- AI tells -------------------------------------------------------------
# Every optional rule is opted into here. Upstream leaves the em-dash rule out
# ("add 'no em dash' yourself if you want it gone") and scores it as a marker
# worth 0, so a score-driven pass cannot see the single most recognisable
# machine-writing signal. These lists close that gap.
AI_TELLS = [
    "delve", "delves", "delving", "tapestry", "realm", "realms",
    "ever-evolving", "ever-changing", "landscape of", "navigating the",
    "testament to", "underscores the", "underscoring",
    "at the end of the day", "when it comes to", "in today's world",
    "let's dive in", "without further ado", "unlock the power",
    "harness the power", "elevate your", "game changer", "deep dive into",
]
EMPTY_CLOSERS = [
    "in conclusion", "in summary", "to summarize", "all in all",
    "in essence", "at its core",
]
# --- Meta-commentary ------------------------------------------------------
# Prose that narrates the REPORT'S OWN CONSTRUCTION instead of stating the
# finding: "so we answer it here rather than in an appendix", "PRIOR ART,
# STATED FIRST", "we say why rather than inflating it". One Phase-8 run shipped
# 32 of these and they were stripped by hand; this list is what stops the next
# report-writer reintroducing them. The repair is always the same, delete the
# framing clause and keep the substance it wrapped.
#
# These patterns are deliberately NARROW, and the asymmetry is the point. A
# missed instance costs a sentence an editor removes. A false positive teaches
# an author to delete a CALIBRATED HEDGE ("a triager could reasonably invalidate
# this as trusted-admin"), a provenance label ("CORRECTION TO OUR OWN EARLIER
# DRAFT"), a stated severity boundary or a recorded open question, all of which
# this repo protects absolutely (see SKILL.md, "Preserve substance"). So every
# pattern is anchored on a construction that can only be talking about the
# document. Nothing here matches a bare "rather than": the tell is the
# authoring verb in front of it, not the contrast.
META_COMMENTARY = [
    # "A triager will raise one objection, and it is the right objection, so we
    # answer it here rather than in an appendix."
    r"rather than in (?:an?\s+)?(?:appendix|footnote|annex)\b",
    r"\ba triager will raise\b",
    # "we say why rather than inflating it", "we report that rather than
    # presenting the measurements as impact", "we say so rather than imply it".
    # The verb list is closed and every member is a verb of AUTHORSHIP. It
    # excludes "measured", because "we measured the count" is evidence.
    r"\bwe (?:say|said|state|stated|report|reported|note|noted|write|wrote|"
    r"present|presented|answer|answered|flag|flagged|record|recorded|grade|"
    r"graded|call) [^.!?]{0,40}?\brather than\b",
    r"\bwe would rather (?:say|state|report|put|write|call)\b",
    # "so we attacked it rather than assuming it", "Two bounds are proven
    # rather than assumed." The tail is the tell: the bound is the content and
    # the contrast with assumption is the author praising the method.
    #
    # Only when the contrast is EMPTY, meaning the clause ends there or its
    # object is a bare pronoun. "rather than assuming the briefing was skipped"
    # and "rather than assuming a single set of values" name what the wrong
    # assumption would have been, which is content, and a first cut without
    # this restriction flagged 15 of those across this repo and nothing else.
    r"\brather than assum(?:e|ed|es|ing)(?:\s+(?:it|this|that|them|so))?"
    r"(?=\s*(?:[.,;:!?)\]\"']|$))",
    # "PRIOR ART, STATED FIRST." / "SCOPE, STATED FIRST, BECAUSE A TRIAGER WILL
    # RAISE IT." Section labels describing the running order of the argument.
    r"\bstated first\b",
    # "WHAT THE REVERT IS HOLDING BACK IS THE REASON THIS FINDING IS WORTH
    # READING."
    r"\bthis (?:finding|section|report|write-up|writeup) is worth reading\b",
    # "and we state that line and what would move the finding in the write-up
    # itself"
    r"\bin the (?:write-up|writeup|report|finding) itself\b",
    # "There is no attacker profit here, and that is the correct result rather
    # than a weakness."
    r"\bthe correct result rather than\b",
    r"\band we do not claim (?:it|that|this)\b",
    # "The argument has to be made in a specific order, because the obvious
    # order invites a one-line dismissal."
    r"\bthe (?:argument|case) (?:has to|must|needs to) be "
    r"(?:made|presented|structured|ordered)\b",
]

BE = r"(?:am|is|are|was|were|be|been|being)"
IRREGULAR_PARTICIPLE = (
    r"(?:done|made|sent|read|built|kept|held|set|put|run|written|shown|given|"
    r"taken|found|got|gotten|seen|known|thrown|drawn)"
)


def strip_code(text: str) -> str:
    # Fenced blocks and inline spans (upstream behaviour).
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    text = re.sub(r"`[^`]*`", " ", text)
    # Indented code blocks (4-space / tab), which markdown also renders as code.
    text = re.sub(r"(?m)^(?: {4}|\t).*$", " ", text)
    # Source-comment lines that survive when code is inlined without a fence:
    # `///` natspec, `//`, and `/* */`. Without this an inlined Solidity PoC is
    # scored as English prose: on one audit finding that was 73 of 127
    # "violations", i.e. 57% of the score was code.
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"(?m)^\s*//.*$", " ", text)
    return text


def extract_comments(text: str, hash_comments: bool = True) -> str:
    """The inverse of ``strip_code``: keep ONLY the comment prose.

    ``strip_code`` exists so an inlined PoC is not scored as English. That is
    right for the *code* and wrong for the *comments*, because p8 inlines the
    PoC file verbatim into the submission (``immunefi_reports.py``), so every
    comment a PoC author writes is read by a triager. Those comments were the
    one report-facing surface with no linter at all.

    Rewriting them is also safe in a way rewriting the PoC is not. "Never
    rewrite a PoC, it is evidence" is a rule about code: edit the code and the
    proof no longer proves the same thing. A comment does not compile and does
    not affect the assertion.

    Use this as a SEPARATE lens. Never fold the result back into a document's
    score, which is the exact mismeasurement ``strip_code`` was added to fix.

    Set ``hash_comments=False`` for markdown, where ``#`` starts a heading and
    not a comment. A report that embeds a PoC in a fence still wants the ``//``
    lines out of that fence, so the two rules are separable.
    """
    out: list[str] = []
    # Block comments, natspec included.
    for body in re.findall(r"/\*+(.*?)\*/", text, flags=re.S):
        out.append(re.sub(r"(?m)^\s*\*+\s?", "", body))
    # Line comments. `(?<!:)` keeps a URL ("https://…") from reading as one.
    out.extend(re.findall(r"(?m)^\s*/{2,4}\s?(.*)$", text))
    out.extend(re.findall(r"(?m)(?<=\S)[ \t]+(?<!:)/{2,4}\s?(.*)$", text))
    if hash_comments:
        out.extend(re.findall(r"(?m)^\s*#\s?(.*)$", text))
    # SPDX and pragma lines are machine directives that happen to sit in a
    # comment. Every Solidity file has one, so counting them just adds a fixed
    # offset to every score.
    return "\n".join(
        line for line in out
        if line.strip() and not line.lstrip().startswith(("SPDX-License-Identifier", "spell-checker"))
    )


def sentences(text: str) -> list[str]:
    output: list[str] = []
    for line in text.splitlines():
        sentence = line.strip()
        if not sentence:
            continue
        sentence = re.sub(r"^\s*#{1,6}\s*", "", sentence)
        sentence = re.sub(r"^\s*(?:[-*+]|\d+[.)])\s+", "", sentence)
        if not sentence:
            continue
        parts = re.split(r"(?<=[.!?:])\s+(?=[A-Z0-9\"'\-])", sentence)
        output.extend(part.strip() for part in parts if part.strip())
    return output


def word_count(text: str) -> int:
    return len(re.findall(r"[A-Za-z0-9][A-Za-z0-9'\-/]*", text))


def count_phrases(text: str, phrases: list[str]) -> tuple[int, list[str]]:
    count = 0
    hits: list[str] = []
    lowered = text.lower()
    for phrase in phrases:
        matches = list(
            re.finditer(r"(?<![a-z])" + re.escape(phrase) + r"(?![a-z])", lowered)
        )
        count += len(matches)
        hits.extend(phrase for _ in matches)
    return count, hits


def count_patterns(text: str, patterns: list[str]) -> tuple[int, list[str]]:
    """Count regex hits and return the matched text, not the pattern.

    ``count_phrases`` can echo its own needle because the needle IS the hit. A
    regex cannot, and the matched span is what an author needs to find the
    sentence to delete.
    """
    count = 0
    hits: list[str] = []
    for pattern in patterns:
        for match in re.finditer(pattern, text, re.I | re.S):
            count += 1
            hits.append(" ".join(match.group(0).split()))
    return count, hits


def lint(text: str) -> dict[str, object]:
    raw = text
    text = strip_code(text)
    parsed_sentences = sentences(text)
    words = sum(word_count(sentence) for sentence in parsed_sentences) or 1
    long_sentences = [
        (word_count(sentence), sentence)
        for sentence in parsed_sentences
        if word_count(sentence) > 20
    ]
    violations: dict[str, int] = {
        "long_sentence(>20w)": len(long_sentences),
        "semicolon": text.count(";"),
        # `'s` is a contraction only after a closed set of pronouns and adverbs
        # ("it's", "that's"). Everywhere else it is a POSSESSIVE ("the user's
        # balance", "Slither's IR"), which is neither a contraction nor slop.
        # The original pattern counted both: across this repo's docs it reported
        # 308 contractions where only 14 were real, so 95% of the signal was
        # possessives and the metric drove edits that improved nothing.
        "contraction": len(
            re.findall(
                r"\b\w+['’](?:t|re|ve|ll|m)\b"
                r"|\b(?:it|that|there|here|what|who|let|he|she|one)['’]s\b",
                text,
                re.I,
            )
        ),
        "passive_voice": len(
            re.findall(
                rf"\b{BE}\s+(?:\w+ed|{IRREGULAR_PARTICIPLE})\b", text, re.I
            )
        ),
        "ing_main_verb": len(re.findall(rf"\b{BE}\s+\w+ing\b", text, re.I)),
        "nominalization": len(
            re.findall(
                r"\b(?:perform(?:s|ed)?|conduct(?:s|ed)?|provide(?:s|d)?|"
                r"carry out|carries out|make use of|makes use of)\b",
                text,
                re.I,
            )
        )
        + len(re.findall(r"\b\w{4,}(?:tion|ment|ance|ence)\s+of\b", text, re.I)),
    }
    violations["phrasal_verb"], _ = count_phrases(text, PHRASAL)
    violations["banned_word"], banned_hits = count_phrases(text, BANNED)
    violations["marketing_adjective"], marketing_hits = count_phrases(text, MARKETING)
    violations["modal_hedge"], _ = count_phrases(text, MODAL_HEDGE)
    paragraphs = [p for p in re.split(r"\n\s*\n", raw) if p.strip()]
    violations["long_paragraph(>6s)"] = sum(
        1 for paragraph in paragraphs if len(sentences(strip_code(paragraph))) > 6
    )
    # --- AI tells -----------------------------------------------------------
    # The em dash is the headline one. Upstream tracks it as a slop marker but
    # deliberately leaves the RULE opt-in ("add 'no em dash' yourself if you want
    # it gone"), so it scored ZERO, and a score-driven sweep is blind to the
    # single most recognisable machine-writing signal. It is scored here.
    # An en dash between two numbers or two identifiers is a RANGE, which is
    # correct typography and not an AI tell: "#2044-#2051", "$25k-$100k",
    # "10-20%", "p0-p10". Only count dashes used as punctuation.
    # Measured on the code-stripped text, like `arrow` and `middle_dot` below.
    # Scoring `raw` charged prose for dashes inside a fence, where an ASCII
    # diagram or a shell comment is the author's, not the rewriter's, to change.
    # The raw count still reports separately as `em_dash(slop-marker)`.
    dash_text = re.sub(r"(?<=[\w$%])\u2013(?=[\w$#<>])", "", text)
    violations["em_dash"] = dash_text.count("\u2014") + dash_text.count("\u2013")
    # Arrows are a typographic shorthand, not English. "A -> B" reads as machine
    # notation wherever a word would do: "A to B", "A writes B", "A, then B".
    # Kept out of code fences and inline spans, where a pipeline diagram is real.
    violations["arrow"] = len(re.findall(r"[\u2190-\u21d2\u21c4]", text))
    # The middle dot is the same family: a typographic separator standing in for
    # a comma or a full stop ("Status: Accepted . Relates to: #1984"). Use the
    # punctuation the sentence actually wants.
    violations["middle_dot"] = text.count("\u00b7")
    # Narration of the report's own construction. Scored on the code-stripped
    # text like every tell above, so an inlined PoC is never charged for it.
    violations["meta_commentary"], meta_hits = count_patterns(text, META_COMMENTARY)
    violations["ai_tell"], _ = count_phrases(text, AI_TELLS)
    violations["empty_closer"], _ = count_phrases(text, EMPTY_CLOSERS)
    violations["not_just_but"] = len(
        re.findall(
            r"\bnot (?:just|only)\b[^.!?\n]{0,60}?\b(?:but|it's|it is)\b",
            text,
            re.I,
        )
    )
    total = sum(violations.values())
    longest_sentence = max(
        (word_count(sentence) for sentence in parsed_sentences), default=0
    )
    return {
        "words": words,
        "sentences": len(parsed_sentences),
        "violations": violations,
        "total": total,
        "total_per100w": round(total * 100.0 / words, 2),
        "em_dash(slop-marker)": raw.count("\u2014") + raw.count("\u2013"),
        "longest_sentence_words": longest_sentence,
        "sample_marketing": list(dict.fromkeys(marketing_hits))[:6],
        "sample_banned": list(dict.fromkeys(banned_hits))[:6],
        "sample_meta_commentary": list(dict.fromkeys(meta_hits))[:6],
    }


def main(arguments: list[str]) -> int:
    # `--comments` scores ONLY the comment prose in the file. Use it on a PoC:
    # p8 inlines the PoC verbatim into the submission, so its comments are read
    # by a triager, and they are the one report-facing text the default mode
    # deliberately throws away. The two numbers are not comparable, and the
    # comment score must never be folded into a document's score.
    comments_only = "--comments" in arguments
    arguments = [a for a in arguments if a != "--comments"]

    def measure(text: str, path: str = "") -> dict[str, object]:
        if not comments_only:
            return lint(text)
        return lint(extract_comments(text, hash_comments=not path.endswith(".md")))

    if not arguments:
        print(json.dumps(measure(sys.stdin.read()), indent=2))
        return 0

    paths: list[str] = []
    for argument in arguments:
        if any(character in argument for character in "*?["):
            paths.extend(sorted(glob.glob(argument)))
        else:
            paths.append(argument)

    for path in paths:
        with open(path, encoding="utf-8") as handle:
            result = measure(handle.read(), path)
        print(
            f"{os.path.basename(path):32} "
            f"words={result['words']:4d} "
            f"total={result['total']:3d} "
            f"per100w={result['total_per100w']:6.2f} "
            f"em_dash={result['em_dash(slop-marker)']:2d}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
