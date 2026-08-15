**Stage 5 of #EPIC.** Feed the ASP lane typed atoms, then fix the recorded self-overlap defect - in that order.

### Recorded defect (do NOT fix first)
`_facts` computes `initial = required - provided` across **all** findings including the requirer, so a token a finding both requires and provides is unsatisfiable in every position. Exactly 5 findings die this way: `CAND-001, CAND-008, CAND-016, CAND-027, CAND-057`.

### Why fixing it today is wrong
Measured:
```
admissible transitions, as shipped:           0
admissible transitions, self-overlap dropped: 3   <- all joined on "material" / "that"
admissible transitions, EVERY atom baseline:  2452
```
The narrow fix (which touches `initial` not at all) still yields only garbage, because the atoms are prose. Patching it now converts an honest "undetermined, not negative" into fabricated chains.

### Correct order
1. Land Stages 2-3 so atoms are typed.
2. *Then* the self-overlap correction is safe, because typed atoms do not collide on English words.

Keep the "undetermined, not negative" reporting either way - it is correct behaviour.

### Files
`src/audit_core/phases/p6_exploit_development/exploit_chain_asp.py:105`

Effort: S once Stages 2-3 land.
