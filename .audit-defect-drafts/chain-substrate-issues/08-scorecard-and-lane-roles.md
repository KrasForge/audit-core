**Cross-cutting for #EPIC.** Make regression visible, and give the two lanes distinct jobs.

### A. Chain-quality scorecard, computed every run
This alone would have caught the 68-chain artifact automatically.

| metric | observed | target |
|---|---|---|
| transitions executed | 0% | 100% for published |
| max share of chains using one finding as enabler | CAND-040: **46/68 = 68%** | < 20% |
| stopword-linked edges | 3 of 3 admissible | 0 |
| pool that is poc-verified | 30/180 | pool-restricted |

Gate the phase on it, the way the escalation floor now gates severity.

### B. Lane roles
The two lanes fail differently because they *are* different. Make it explicit:
- `exploit_chains` - cheap clustering and triage. Emits candidate groupings and **grades nothing**.
- `optimal_exploit_chains` - the compositional claim (position-based roles, where a multi-impact chain is expressible at all).

Only the execution-backed lane produces severity-bearing chains.

### Context
`exploit_chains` assigns roles from the classification vocabulary, so impact-classified findings are mutually exclusive within an anchored chain (recorded `wont-fix`, now disclosed in `notes`). That design is fine *if* the lane stops claiming severity.

Effort: S/M.
