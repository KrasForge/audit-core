**Tracking issue.** Exploit chaining (p6.7) decides whether two findings compose by comparing *free auditor prose*. Both lanes fail from that single cause, in opposite directions.

Evidence from a live audit (Datamine, 180 findings, 30 poc-verified):

| lane | behaviour | result |
|---|---|---|
| `exploit_chains` | over-links: any shared English word forms an edge | 68 chains; 250 of 325 steps drawn from **10** findings; CAND-040 alone in 46 of 68 |
| `optimal_exploit_chains` | under-links: exact coverage over 1981 word-atoms | **0** admissible transitions, `status: degraded` |

Measured atom quality: `CAND-008` "requires" the token `with`; `CAND-001` requires 37 English words including `advertised`, `campaign`, `enough`. The only 3 pairs the ASP lane admits once self-overlap is removed are joined on `material` and `that`.

Net effect: the audit's one real, harness-proven chain was never assembled by either lane, while 68 unfalsifiable ones were.

Governing principle for the fix: **an edge must be able to fail.** Today's edges cannot.

Sub-issues: #S0 pool/emission guardrails, #S1 code-grounded atoms, #S2 read/write direction, #S3 typed invariant preconditions, #S4 execution-backed transitions, #S5 ASP lane on typed atoms, #S6 chain-quality scorecard + lane roles.

**Anti-goal (applies to every sub-issue):** no stage is validated by a particular expected chain appearing. Each has a mechanical acceptance criterion. Tuning any of them until a known chain shows up trades a precision tool for noise on every future audit.
