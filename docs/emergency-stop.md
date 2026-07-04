# Emergency-stop and pausability pass

A pause switch is a safety feature until it is one-way or open to everyone. A
Phase 3 source-level pass that folds findings into the triage flow.

## Detectors

- `pause-without-unpause`: a contract that calls `_pause(` but references no
  `unpause` / `_unpause` anywhere in the file. Once paused there is no way back,
  so the pause freezes the protocol (and any funds it holds) permanently.
- `unprotected-pause`: a reachable `pause` / `emergencyStop` / `emergencyPause` /
  `freeze` / `halt` function that pauses (calls `_pause(` or sets a paused flag)
  with no authorization guard in its modifiers or body. Anyone can then halt the
  protocol, which is a griefing denial of service.

## Why it matters

A pause is meant to buy time during an incident, but a pause with no matching
unpause turns a temporary safety stop into a permanent freeze: users cannot
withdraw, and the only recovery is a migration. The opposite failure is just as
bad: if the pause entry point is not access-controlled, any address can trip it
at will, so an attacker can keep the protocol offline indefinitely for the cost
of gas.

## Safe patterns

- Pair every pause with an unpause behind the same or a higher authority, so an
  incident stop can always be lifted.
- Guard both pause and unpause with a dedicated role (`onlyOwner`,
  `onlyRole(PAUSER_ROLE)`, a guardian multisig). Never leave `pause` callable by
  the public.

## Commands

| Command | Purpose |
|---|---|
| `audit-core emergency-scan <repo>` | Fold emergency findings into `static-analysis.json`. |
| MCP `emergency_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `emergency-stop`: `pause-without-unpause` medium
severity with medium confidence, `unprotected-pause` high severity with medium
confidence, appended as an `emergency-scan` run so they flow through the triage
and severity pipeline.

## Testing

Golden fixtures cover a one-way pause, a pause paired with unpause (quiet), an
unauthorised pause, and a role-guarded pause plus unpause (quiet). The CLI and
MCP paths are covered end to end.

## Limitations

The pass is source-level and single-file. An `unpause` defined in a separate base
contract that this file inherits is not seen, so a split pause/unpause pair may be
reported; triage confirms the unpause path exists. The unprotected-pause check
keys on the common pause names, so a differently named halt function is not
matched.
