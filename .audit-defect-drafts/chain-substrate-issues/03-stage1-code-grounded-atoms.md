**Stage 1 of #EPIC.** Replace prose tokens with the target's own identifiers.

### Change
Filter `_produced_state` / `_required_state` through the identifier set (functions + state variables) that p1 `skeleton` / `surface_scan` already emits. Fail-closed: an unknown token forms no edge, so this can only *remove* false edges.

### Measured on Datamine
| vocabulary | atoms | baseline | admissible transitions | links look like |
|---|---|---|---|---|
| prose (shipped) | 1981 | 30 | **0** | `material`, `that`, `with` |
| code-grounded | 90 | 0 | **299** | `globallockedamount`, `burn`, `lock`, `implementer` |

Sample: `CAND-005 -> CAND-011` on `globalLockedAmount`; `CAND-007 -> CAND-057` on `burn`/`lock`.

### Acceptance
- Regression test: a stopword can never be the sole linking atom.
- Atom count drops by >10x on a target with a normal identifier surface.

### Important constraint
Stage 1 has **no direction**, so 299 pairs is still too loose to publish. It feeds Stages 2-3; it must not ship chains on its own.

### Files
`src/audit_core/phases/p6_exploit_development/chained_exploit.py:153,161`

Effort: S.
