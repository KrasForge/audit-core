# 20. Source Integrity (Unicode & Identifier Safety)

Canonical bug class IDs: `source-integrity`

Bugs that live in the source *text* rather than the runtime: they defeat human
review — making the code a reviewer reads differ from the code that compiles —
instead of exploiting an EVM mechanism. Backed by the `unicode-scan` and
`identifier-scan` detectors (see [unicode-safety.md](../unicode-safety.md),
[identifier-safety.md](../identifier-safety.md)).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 20.1 | Bidi control characters (Trojan Source) | Unicode bidirectional control characters (RLO/LRO/PDI/…) reorder how the source renders versus how it compiles, hiding logic from a reviewer | ✅ | `unicode-scan` (`unicode-safety.md`) — bidi / Trojan-Source |
| 20.2 | Invisible / zero-width characters | Zero-width or otherwise invisible code points in identifiers, strings, or addresses hide or alter the tokens a reviewer sees | ✅ | `unicode-scan` — invisible characters |
| 20.3 | Homoglyph / confusable identifiers | Two identifiers that render identically but differ in code points (Cyrillic `а` vs Latin `a`) create a shadow / impostor symbol | ✅ | `identifier-scan` (`identifier-safety.md`) — confusable homoglyphs |
| 20.4 | State-variable shadowing | A child contract redeclares a parent state variable, so reads/writes hit the wrong slot or a stale copy | ✅ | `identifier-scan` — state-variable shadowing |
| 20.5 | Misleading naming | An identifier's name implies behaviour the code doesn't have (an `onlyOwner`-named modifier with no check, a `safe*` that isn't) so a reviewer misreads intent | ✅ | `identifier-scan` — misleading naming |

## Detection Approach for Gaps

**20.1–20.5 — Source integrity (`unicode-scan`, `identifier-scan`):** Flags bidi / zero-width control characters, homoglyph / confusable identifiers, state-variable shadowing, and misleading names. Because these defeat human review rather than a specific EVM mechanism, normalize the source (strip/whitelist code points) and compare the rendered text against the compiled AST before trusting any manual read.
