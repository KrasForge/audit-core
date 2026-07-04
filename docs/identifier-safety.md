# Identifier and name-safety pass

Two ways a name can deceive: a local name that quietly rebinds a state variable,
and a token that looks like plain text but is not. A Phase 3 source-level pass
that folds findings into the triage flow. Both shapes are low confidence and meant
as review prompts.

## Detectors

- `state-variable-shadowing`: a function or constructor parameter that shares a
  name with a state variable. State variables are collected from declarations
  carrying a visibility keyword (`public` / `private` / `internal`, with an
  optional `constant` / `immutable`); a parameter reusing one of those names is
  flagged at the function header.
- `confusable-homoglyph`: a token that mixes Latin letters with Cyrillic or Greek
  letters. A pure-Latin, pure-Cyrillic, or pure-Greek word is not flagged; only a
  word that mixes scripts (a Cyrillic `a` inside an otherwise Latin word) is.

## Why it matters

Inside a function, a parameter wins name resolution over a state variable of the
same name, so `owner = owner` assigns the parameter to itself and the storage slot
never changes; a setter that looks correct silently does nothing. Solidity emits a
warning for this, so the detector is a low-confidence prompt aimed at code where
the warning was suppressed or ignored. Homoglyphs are a review-integrity issue:
because Solidity identifiers are ASCII, the character cannot hide in a variable
name, but it can hide in a string literal or a comment, where a Cyrillic letter
that renders identically to a Latin one can forge a role string
(`keccak256("ADMIN")` against a lookalike), spoof an address label, or make a
malicious line read as innocuous during review.

## Safe patterns

- Give parameters names distinct from state variables (a leading underscore, or a
  `new`-prefixed name), and treat the compiler's shadowing warning as an error.
- Keep source ASCII, and reject Cyrillic / Greek letters in CI where only Latin is
  expected; where non-Latin text is legitimate (localised UI strings), keep it out
  of anything security-relevant such as role or permission strings.

## Commands

| Command | Purpose |
|---|---|
| `audit-core identifier-scan <repo>` | Fold identifier-safety findings into `static-analysis.json`. |
| MCP `identifier_scan` | Same, returning the merged artefact. |

The pass also runs as part of `audit-core scan-all`.

## Output

`StaticAnalysisFinding`s tagged `identifier-safety`, both shapes medium severity
and low confidence, appended as an `identifier-scan` run so they flow through the
triage and severity pipeline.

## Testing

Golden fixtures cover a parameter shadowing a state variable, a constructor
parameter shadowing, a distinct parameter name (quiet), a Cyrillic letter mixed
into a Latin word, and clean ASCII source (quiet). The CLI and MCP paths are
covered end to end; the fixtures build the Cyrillic character with `chr()` so the
test sources stay ASCII.

## Limitations

Both detectors are heuristic. State variables are collected only when they carry a
visibility keyword (a default-visibility declaration is missed), the shadowing
check is file-scoped rather than per contract (a parameter in one contract that
matches a state variable in another in the same file is a false positive), and it
covers parameter shadowing but not local-variable shadowing. The homoglyph check
covers the Latin / Cyrillic / Greek blocks only, so a confusable from another
script is out of scope.
