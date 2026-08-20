---
name: ste-plain-writing
description: Write or rewrite audit-core's human-facing prose with ASD-STE100-inspired plain-language rules and a deterministic linter. Use for audit report narrative, per-finding write-ups, remediation steps, IR runbooks, degradation and skippedReason strings, PR descriptions, and docs. Use it when asked to remove AI slop, make writing plain or less robotic, cut jargon and fluff, use active voice and short sentences, or apply a controlled technical style. Do NOT apply to Solidity or Python source, identifiers, command syntax, or this repo's causal code comments.
---

# STE plain writing

Rewrite technical prose with rules adapted from ASD-STE100 Simplified Technical English. Preserve the facts, the caveats, the numbers, the formatting, and the author's voice.

Vendored from [ste-plain-writing](https://github.com/Ryuketsukami/ste-plain-writing) (MIT, see `LICENSE`), distilled from the ASD-STE100 standard (free at asd-ste100.org). The cross-model experiment behind it is at [woosal1337/blog ep01](https://github.com/woosal1337/blog/tree/main/videos/ep01-the-cure-for-ai-slop). This copy adds audit-core scoping and two linter fixes, both from measuring it on real audit output.

## Where this applies in audit-core

**Apply, strict mode.** Text that tells a reader what to do:
- `## Recommendation` sections in per-finding reports.
- Phase-9 remediation steps and Phase-10 IR runbooks (`monitor_scaffold`).
- `skippedReason`, `coverageLimitation`, `error` and other degradation strings. These are read under pressure by someone deciding whether a phase actually ran.

**Apply, STE-flavored mode.** General audit prose:
- `report.md`, the executive summary, per-finding narrative, PR and issue text, `docs/`.
- **The comments inside a PoC.** Phase 8 inlines the PoC file *verbatim* into the submission (`immunefi_reports.py`), so a triager reads every comment the PoC author wrote. Those comments were the one report-facing surface with no linter at all, because the default mode strips them before scoring. Lint them on their own: `ste_lint.py --comments path/to/Exploit.t.sol`. The two scores are not comparable, and the comment score must never be folded into a document's score, which is the exact mismeasurement `strip_code` was added to fix. PoC comments carry `file:line` references and mechanism claims that are as load-bearing as anything in the finding text, so the fact-preservation rules below apply in full.

**Do NOT apply:**
- **Solidity or Python source, identifiers, command syntax.** Never rewrite PoC *code*. It is evidence, and editing it invalidates the proof. This is a rule about code: change the code and it no longer proves the same thing. A comment does not compile and does not affect the assertion, so the comments are in scope (above) and the code is not.
- **This repo's code comments and docstrings.** audit-core's comments carry causal narrative (*"this used to X, which hid Y on engagement Z, so now W (#NNNN)"*), and that is the most valuable thing in the codebase. STE strips exactly that. The upstream rule "do not flatten a known author voice" covers this; treat it as absolute here.
- **Calibrated uncertainty in a finding.** "A C4 judge could reasonably invalidate this as trusted-admin" is 20+ words with a stacked modal, and it is precisely correct. Never compress a hedge into false confidence.

## Every rule is opted into

Upstream leaves some rules optional. **This copy turns all of them on**, including the ones it marks as opt-in. The only thing the two modes still change is the sentence-length cap:

- **strict**: procedures, runbooks, error messages, remediation steps. Length caps apply: 20 words for an instruction, 25 for a description.
- **STE-flavored**: everything else. Prefer short sentences but vary length where it improves flow. No length cap.

Every other rule below applies in **both** modes: the plain-word list, active voice, one instruction per sentence, no semicolons, and the whole **AI tells** section.

## Apply the workflow

1. Read the full source before editing.
2. Identify the facts, numbers, requirements, warnings, caveats, commands, links and structure that must survive.
3. Rewrite in the selected mode.
4. Compare the rewrite against the source and restore anything lost.
5. Run the linter (below) and inspect each finding. Fix the meaningful ones.
6. Return only the requested deliverable, unless an audit or explanation was asked for.

## Use plain words

- Use one name for one thing.
- Use the short common word when it keeps the exact meaning: `start` not `commence`, `use` not `utilize`, `help` not `facilitate`, `show` not `demonstrate`, `before` not `prior to`, `about` not `regarding`.
- Give each word one meaning within the document.
- Remove empty intensifiers and promotional claims: `seamless`, `robust`, `powerful`, `cutting-edge`, `world-class`.
- Keep necessary technical terms. Define an unfamiliar one at first use.
- Use American spelling unless the source requires otherwise.

## Make actors and actions clear

- Use active voice when the actor is known. Preserve passive voice when the actor is unknown, irrelevant, or deliberately withheld.
- Use a verb for an action: `analyze the log`, not `perform an analysis of the log`.
- Prefer a simple tense to an `-ing` main verb.
- Remove stacked auxiliaries and modal hedges, but see the caveat rule above. A hedge that carries calibrated uncertainty is content, not padding.

## Remove the AI tells

STE bans semicolons and says nothing about the rest of this. Upstream names the em dash and then leaves the rule out: *"add 'no em dash' yourself if you want it gone."* This copy adds it, and the linter scores it. **Remove all of these:**

- **Em dashes and en dashes** (`U+2014`, `U+2013`). The single most recognisable machine-writing signal. Zero is the target, and this file holds itself to it: the characters are named by code point above rather than typed, because a rule that prints the thing it bans cannot be checked against itself. See the conversion guide below. The one exception is an en dash between two numbers or identifiers (`#2044`, `#2051` as a range, `$25k` to `$100k`, `10` to `20%`), which is a range and correct typography.
- **Decorative bold.** Bold that leads a line, a list item, or a table cell is a structural label and stays. Bold applied to an ordinary noun phrase mid-sentence is decoration: delete the markers, keep the words.
- **Arrow glyphs** (`→ ← ↔ ⇄ ⇒ ⇔ ↦`) anywhere outside code. They are typographic shorthand, not English. Replace every one with words. An earlier version of this skill said "genuine sequence notation may stay"; that carve-out is withdrawn, because in practice it kept 623 arrows in this repo's docs. Arrows inside a fenced block, an inline span or an indented block are real notation and are neither scored nor touched: an ASCII pipeline diagram stays exactly as drawn.

  | shape | convert to | example |
  |---|---|---|
  | pair mapping | "to", "maps to", "becomes" | "Immunefi TVL to payout band" |
  | writes or produces | "writes", "produces", "into" | "`ScopeArtefact` writes `scope.json`" |
  | multi-step chain | "then", or a comma list | "scoping, then fingerprinting, then triage" |
- **The middle dot** (`·`) used as a separator. Same family as the arrow: it stands in for punctuation the sentence should just use. `Status: **Accepted** · Relates to: #1984` becomes `Status: **Accepted**. Relates to: #1984`. A list of classes or links takes commas, and a heading takes parentheses. Check first whether a given glyph is *data* rather than a separator. In this repo 48 table cells held a lone dash meaning "absent", which is data, not punctuation. The answer there was not to keep the glyph but to write the word: the cells now read `none`, and the legend defines that word. A glyph carrying meaning still has to go. It just has to be replaced by the meaning rather than deleted.
- **Filler vocabulary:** delve, tapestry, realm, ever-evolving, landscape of, navigating the, testament to, underscores the, at the end of the day, when it comes to, let's dive in, without further ado, unlock/harness the power, elevate your, game changer, deep dive into.
- **Empty closers:** In conclusion, In summary, To summarize, All in all, In essence, At its core. Delete the sentence or state the actual conclusion.
- **"Not just X, it's Y"** and "not only … but also". State the thing.
- **Meta-commentary.** Prose that narrates the report's own construction, or the author's rhetorical choices, instead of stating the finding. One Phase-8 run shipped 32 of these and they were stripped by hand. Real examples, all from per-finding text in `report.json`:

  - "A triager will raise one objection, and it is the right objection, so we answer it here rather than in an appendix."
  - "PRIOR ART, STATED FIRST." and "SCOPE, STATED FIRST, BECAUSE A TRIAGER WILL RAISE IT."
  - "We graded this Low despite the whole-bundle abort, and we say why rather than inflating it."
  - "Two bounds are proven rather than assumed." The tail is the tell: the bounds are the content, and the contrast with assumption is the author grading their own method.

  The repair is the same every time: delete the framing clause, keep the substance it wrapped. "A triager will raise one objection ... ERC-4337 assigns this guard to the account" becomes "ERC-4337 assigns this guard to the account."

  **What it is not, and this boundary matters more than the rule.** A statement about the *evidence* stays, even where it sounds like the author speaking. Never cut any of these to satisfy the rule:

  | keep | because it is |
  |---|---|
  | "A triager could reasonably invalidate this as trusted-admin." | a calibrated hedge |
  | "WITHDRAWN FROM OUR OWN EARLIER DRAFT." | provenance on a corrected claim |
  | "What would move this to Critical is a triager accepting that no specification text obliges a paymaster to bound maxCost." | a stated severity boundary |
  | "One question is not closed: whether widely deployed production paymasters cap maxCost." | a recorded open question |
  | "We measured the count." | evidence, once the "rather than assumed" narration is gone |

  The test: **narration about the document fails, a statement about the evidence passes.** If deleting the sentence loses a fact, a number, a caveat or a provenance label, it was not meta-commentary. The linter scores this as `meta_commentary`, anchored on the narration constructions ("rather than in an appendix", "we say so rather than", "stated first", "rather than assumed" with nothing after it) and never on a bare "rather than". It will miss instances, and it is built that way. A false positive here teaches an author to delete a hedge, which costs far more than a missed sentence an editor can see.

### Converting an em dash

An em dash is doing one of four jobs. Identify which before replacing it.

| the dash is… | replace with | example |
|---|---|---|
| a **pair** bracketing an aside | parentheses | `an agent (dash) Claude Code, driving MCP (dash) is the layer` becomes `an agent (Claude Code, driving MCP) is the layer` |
| introducing a **list or gloss** | colon | `the exploit condition (dash) funds moved, access gained` becomes `the exploit condition: funds moved, access gained` |
| joining an **independent clause** | full stop | `the tool is normal (dash) surface it and continue` becomes `the tool is normal. Surface it and continue` |
| an **appositive or connector** | comma | `ranked by impact (dash) built in Phase 2` becomes `ranked by impact, built in Phase 2` |

**Do this by hand.** Three mechanical attempts on this repo each produced a different class of damage, and none was caught by a fact-check that compares numbers, links, headings, code and tables:

1. **Paired dashes processed one at a time.** The opening became a colon and the closing a comma, so `a **phase engine** (dash) the methodology (dash) from **domain packs**` collapsed into two colons in one sentence. Find the pair first.
2. **Comma before an imperative.** `is normal (dash) surface it` became `is normal, surface it`, a comma splice. An imperative after the dash needs a full stop.
3. **Pairing across an existing parenthetical**, and joining wrapped lines without re-wrapping. That emitted mismatched parens and 100+ column lines.

A fact-check cannot see any of these. Read the output.

## Control sentences and structure

- Put one instruction in each sentence.
- In strict mode, hold instructions to 20 words and descriptions to 25.
- In STE-flavored mode, prefer short sentences but vary length where it improves flow.
- Put a condition before the action it controls.
- Use a numbered vertical list for a sequence.
- Replace semicolons with periods or a clearer construction.
- Expand contractions in strict mode. Keep them in STE-flavored mode where they match the author's voice.
- Remove fake transitions, padded summaries, vague attributions and repeated conclusions.

## Do not fragment the prose

**The single most likely way to misuse this skill.** The linter penalises paragraphs over six sentences and sentences over twenty words, so splitting things is the cheapest way to lower the score. It also produces a wall of disconnected two-line paragraphs that reads worse than the original.

Measured on this repo's own output: a first pass scored −74% but tripled the paragraph count and cut average paragraph length from 72 words to 24. A second pass that kept the short sentences and restored paragraph cohesion scored −49% and read far better. **The lower score was the worse document.**

Six short sentences is about ninety words, an ordinary paragraph. Fragmentation is never required to reach a good score. Keep related sentences together.

## Preserve substance

- Do not invent evidence, examples, measurements, quotes or sources.
- Do not remove caveats, limitations, warnings or exceptions to make the text shorter.
- Do not drop a number, a `file:line` reference, a CWE/SWC id or a test name. In an audit these are the load-bearing content.
- Do not remove a template section. Immunefi and Code4rena submissions have a required shape.
- Do not flatten a known author voice into generic corporate prose.
- Do not claim that text is human-written or undetectable.

## Run the linter

```bash
python3 .claude/skills/ste-plain-writing/scripts/ste_lint.py path/to/draft.md
```

The score is heuristic violations per 100 words. Compare versions by delta.

**It is a diagnostic, not a certification, and not a target.** Three limits, all measured on real audit output:

- It counts a markdown table as one long paragraph.
- Deliberate style choices register as violations.
- Its long-paragraph and long-sentence rules reward fragmentation. See the section above.

Two local fixes to the upstream linter:

- **Inlined code is stripped before scoring.** Upstream does not strip it, which is why an audit finding with an inlined PoC scored 13.85 against a true prose score of 6.00.
- **`'s` is only a contraction after a pronoun.** Upstream counted possessives too: 308 reported against 14 real on this corpus, so 95% of that signal was `the user's balance`.

**Em dashes and the AI tells above are scored, not merely reported.** Upstream tracks the em dash as a marker worth 0, so a score-driven pass is blind to it. Turning it on moved this repo's corpus mean from 2.29 to 4.75. The docs were never as clean as the old number said.

## Check the final text

- Does each sentence add information or direct an action?
- Does every pronoun have a clear referent?
- Did the rewrite keep every fact, number, reference and caveat?
- Could a shorter common word keep the same meaning?
- Could the known actor replace a passive construction?
- Are related sentences still in the same paragraph?
- In strict mode, did any sentence exceed its cap?

This skill improves the form of prose. It cannot make a weak finding true or an unsupported claim credible.
