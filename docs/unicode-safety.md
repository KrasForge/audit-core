# Unicode source-safety pass (Trojan Source)

Every other detector in this framework reasons about what the code does. This one
reasons about whether the source a reviewer reads is the source the compiler
compiles. Some Unicode characters are invisible or reorder text on screen, so a
file can render as innocuous while compiling to something else, or hide code from
a reader and from grep. A Phase 3 source-level pass that folds findings into the
triage flow.

## Detectors

- `bidi-control-character`: a Unicode bidirectional control character
  (CVE-2021-42574, "Trojan Source"). Overrides such as U+202E RIGHT-TO-LEFT
  OVERRIDE and the isolates U+2066 to U+2069 change how a line is laid out on
  screen without changing how the compiler tokenises it. The whole file is
  scanned, including comments and string literals, because that is exactly where
  the published attack hides the character.
- `invisible-character`: a zero-width or invisible character, including the
  zero-width space / joiner / non-joiner (U+200B to U+200D), the word joiner
  (U+2060), a no-break space (U+00A0) masquerading as a normal space, a byte-order
  mark (U+FEFF) inside the file body, and the line / paragraph separators (U+2028
  / U+2029).

A leading byte-order mark (U+FEFF at file offset 0) is legitimate and not flagged.
Ordinary non-ASCII text is not flagged either: the pass keys on a small set of
specific dangerous code points, so an accented letter (an e-acute, say) in a
user-facing string literal is left alone.

## Why it matters

A bidirectional override lets an attacker submit a pull request that looks benign
in review but reorders at compile time, for example making a comment appear to end
where it does not, so that live code reads as commented out (or the reverse). In a
smart contract this can smuggle a privileged branch, a changed comparison, or a
disabled check past human review entirely. Invisible characters are the quieter
cousin: a zero-width space inside an identifier creates two names that look
identical but bind differently, and a no-break space can defeat a reviewer's or a
tool's textual search for a pattern. Because the danger is in the bytes rather
than the logic, no amount of control-flow or data-flow analysis surfaces it; it
has to be checked at the character level.

## Safe patterns

- Restrict source to ASCII, or to an explicit allowlist of scripts, and reject the
  bidirectional and zero-width control characters in CI.
- Configure the editor and code host to render these characters visibly (modern
  GitHub and most editors now warn on bidirectional controls).
- Where non-ASCII text is genuinely needed (user-facing strings), keep it in
  string literals and normalise it, never in identifiers or structural positions.

## Commands

| Command | Purpose |
|---|---|
| `audit-core unicode-scan <repo>` | Fold unicode-safety findings into `static-analysis.json`. |
| MCP `unicode_scan` | Same, returning the merged artefact. |

The pass also runs as part of `audit-core scan-all`.

## Output

`StaticAnalysisFinding`s tagged `unicode-safety`: `bidi-control-character` at high
severity and high confidence (these characters are essentially never legitimate in
Solidity source), `invisible-character` at medium severity and medium confidence.
Each finding records the line, the offending code point (`U+XXXX`), its Unicode
name, and the column, and is appended as a `unicode-scan` run so it flows through
the triage and severity pipeline.

## Testing

Golden fixtures cover a right-to-left override hidden in a comment, a zero-width
space inside an identifier, a no-break space, a byte-order mark in the file body,
and the quiet cases: clean ASCII, an accented letter in a string (not flagged),
and a legitimate leading byte-order mark (not flagged). Line and column reporting
is asserted, and the CLI and MCP paths are covered end to end. The fixtures build
the characters with `chr()` so the test sources stay ASCII.

## Limitations

The pass flags a curated set of bidirectional and invisible code points; it does
not attempt full confusable / mixed-script (homoglyph) detection, which needs the
Unicode confusables data and is more prone to false positives, so a Cyrillic
lookalike identifier that uses no control characters is out of scope. It reads
whatever `gather_sources` decodes, so a file in a non-UTF-8 encoding is seen after
replacement decoding.
