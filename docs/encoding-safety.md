# Encoding and assembly-safety pass

Two subtle bugs live in how contracts hash data and how they try to tell an EOA
from a contract. A Phase 3 source-level pass that folds findings into the triage
flow.

## Detectors

- `encodepacked-collision`: `keccak256(abi.encodePacked(...))` where two or more
  arguments are dynamic. Dynamic arguments are resolved from the enclosing
  function's `string` / `bytes` / array parameters, plus string literals and
  bracketed expressions. `abi.encodePacked` concatenates without length prefixes,
  so `("a", "bc")` and `("ab", "c")` pack to the same bytes and hash the same.
  All-fixed arguments, a single dynamic argument, and `abi.encode` are not
  flagged.
- `extcodesize-eoa-check`: an `extcodesize` / `.code.length` / `isContract(` gate
  used to block contracts. During a contract's constructor its code size is still
  zero, so an attacker calls the guarded function from within its constructor and
  passes the check.

## Why it matters

The encodePacked collision breaks any scheme that treats the hash as an identity:
a signature over `keccak256(abi.encodePacked(userInput, role))` can be replayed
with a different split of the same bytes, and a Merkle leaf built this way lets
an attacker forge membership. The code-size gate gives a false sense of "humans
only": besides being bypassable from a constructor, it also excludes legitimate
smart-contract wallets, so it is both insecure and hostile to account
abstraction.

## Safe patterns

- Hash multiple values with `abi.encode` (which length-prefixes each field) or
  separate dynamic fields with a fixed delimiter, so the encoding is
  unambiguous.
- Do not use code size for access control. If you need to restrict callers, use
  an explicit allow-list or role, and design for smart-contract wallets rather
  than trying to exclude them.

## Commands

| Command | Purpose |
|---|---|
| `audit-core encoding-scan <repo>` | Fold encoding findings into `static-analysis.json`. |
| MCP `encoding_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `encoding-safety`, both shapes medium severity
with medium confidence, appended as an `encoding-scan` run so they flow through
the triage and severity pipeline.

## Testing

Golden fixtures cover two dynamic args (flagged), all-fixed args (quiet), a
single dynamic arg (quiet), `abi.encode` (quiet), and a code-size gate. The CLI
and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. Dynamic-argument detection resolves the
enclosing function's parameter types, so a dynamic value reached through a state
variable or a helper return may be under- or over-counted. The code-size check
flags every `extcodesize` / `.code.length` / `isContract` use, including
legitimate existence checks, so triage confirms the intent is an EOA gate.
