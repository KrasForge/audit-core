---
name: ste-plain-writing
description: Write or rewrite audit-core's human-facing prose with ASD-STE100-inspired plain-language rules and a deterministic linter. Use for audit report narrative, per-finding write-ups, remediation steps, IR runbooks, degradation and skippedReason strings, PR descriptions, and docs — when asked to remove AI slop, make writing plain or less robotic, cut jargon and fluff, use active voice and short sentences, or apply a controlled technical style. Do NOT apply to Solidity or Python source, identifiers, command syntax, or this repo's causal code comments.
---

# STE plain writing

Rewrite technical prose with rules adapted from ASD-STE100 Simplified Technical English. Preserve the facts, the caveats, the numbers, the formatting, and the author's voice.

Vendored from [ste-plain-writing](https://github.com/Ryuketsukami/ste-plain-writing) (MIT — see `LICENSE`), distilled from the ASD-STE100 standard (free at asd-ste100.org). The cross-model experiment behind it is at [woosal1337/blog ep01](https://github.com/woosal1337/blog/tree/main/videos/ep01-the-cure-for-ai-slop). This copy adds audit-core scoping and a linter fix — both from measuring it on real audit output.

## Where this applies in audit-core

**Apply — strict mode.** Text that tells a reader what to do:
- `## Recommendation` sections in per-finding reports.
- Phase-9 remediation steps and Phase-10 IR runbooks (`monitor_scaffold`).
- `skippedReason`, `coverageLimitation`, `error` and other degradation strings. These are read under pressure by someone deciding whether a phase actually ran.

**Apply — STE-flavored mode.** General audit prose:
- `report.md`, the executive summary, per-finding narrative, PR and issue text, `docs/`.

**Do NOT apply:**
- **Solidity or Python source, identifiers, command syntax.** Never rewrite a PoC — it is evidence, and editing it invalidates the proof.
- **This repo's code comments and docstrings.** audit-core's comments carry causal narrative — *"this used to X, which hid Y on engagement Z, so now W (#NNNN)"* — and that is the most valuable thing in the codebase. STE strips exactly that. The upstream rule "do not flatten a known author voice" covers this; treat it as absolute here.
- **Calibrated uncertainty in a finding.** "A C4 judge could reasonably invalidate this as trusted-admin" is 20+ words with a stacked modal, and it is precisely correct. Never compress a hedge into false confidence.

## Choose a mode

- **strict** — procedures, runbooks, error messages, remediation steps. Apply every rule, including the length caps (20 words for an instruction, 25 for a description).
- **STE-flavored** — everything else. Keep the sentence, paragraph and active-voice discipline. Relax the dictionary lockdown so the text keeps enough range to read naturally.
- When no mode is given and the text tells a reader what to do, use strict. Otherwise use STE-flavored.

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
- Remove stacked auxiliaries and modal hedges — but see the caveat rule above. A hedge that carries calibrated uncertainty is content, not padding.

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

**The single most likely way to misuse this skill.** The linter penalises paragraphs over six sentences and sentences over twenty words, so splitting things is the cheapest way to lower the score — and it produces a wall of disconnected two-line paragraphs that reads worse than the original.

Measured on this repo's own output: a first pass scored −74% but tripled the paragraph count and cut average paragraph length from 72 words to 24. A second pass that kept the short sentences and restored paragraph cohesion scored −49% and read far better. **The lower score was the worse document.**

Six short sentences is about ninety words — an ordinary paragraph. Fragmentation is never required to reach a good score. Keep related sentences together.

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

This copy strips inlined code before scoring. Upstream does not, which is why an audit finding with an inlined PoC scored 13.85 against a true prose score of 6.00.

## Check the final text

- Does each sentence add information or direct an action?
- Does every pronoun have a clear referent?
- Did the rewrite keep every fact, number, reference and caveat?
- Could a shorter common word keep the same meaning?
- Could the known actor replace a passive construction?
- Are related sentences still in the same paragraph?
- In strict mode, did any sentence exceed its cap?

This skill improves the form of prose. It cannot make a weak finding true or an unsupported claim credible.
