# Encoding and assembly-safety pass

Subtle bugs live in how contracts hash data, how they build EIP-712 digests, and
how they try to tell an EOA from a contract. A Phase 3 source-level pass that
folds findings into the triage flow.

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

### EIP-712 struct hashing (taxonomy 9.13–9.15, bug class `signature-replay`)

- `eip712-typehash-struct-mismatch` (9.13): a `keccak256("Name(...)")` TYPEHASH
  whose field names / order diverge from the `struct Name { ... }` it names, or an
  `abi.encode(TYPEHASH, ...)` struct-hash that encodes a different number of values
  than the TYPEHASH declares (a field omitted or added). A mismatched or omitted
  field makes a signature the user approved for one message accepted for another.
- `eip712-dynamic-member-unhashed` (9.14): an `abi.encode(TYPEHASH, ...)` where a
  member whose TYPEHASH type is `string` / `bytes`, an array (`T[]`), or a nested
  struct is passed raw instead of `keccak256`-hashed (nested structs recursively).
  Encoding a dynamic member raw lets two inputs share a struct-hash, so the digest
  is malleable / forgeable.
- `eip712-cached-domain-not-rebuilt` (9.15): a `DOMAIN_SEPARATOR` computed once and
  cached (`immutable` or set in the constructor) with no `block.chainid`-change
  rebuild path. After a chain fork the contract verifies against the wrong domain
  and a pre-fork signature replays. The safe OZ pattern caches the separator with
  the chain id and rebuilds via `_buildDomainSeparator()` when
  `block.chainid != _cachedChainId` — a `block.chainid` comparison (or the
  `_domainSeparatorV4` / `_buildDomainSeparator` helpers) keeps the detector quiet.
  Complements the cross-chain replay row 9.2.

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

`StaticAnalysisFinding`s tagged `encoding-safety`, appended as an `encoding-scan`
run so they flow through the triage and severity pipeline. `encodepacked-collision`,
`extcodesize-eoa-check` and `eip712-cached-domain-not-rebuilt` are medium severity;
the two struct-hashing shapes (`eip712-typehash-struct-mismatch`,
`eip712-dynamic-member-unhashed`) are high — all medium confidence.

## Testing

Golden fixtures cover two dynamic args (flagged), all-fixed args (quiet), a
single dynamic arg (quiet), `abi.encode` (quiet), and a code-size gate. For the
EIP-712 rows each detector has a bad/good pair: a TYPEHASH that omits a struct
field and an `abi.encode` with a mismatched value count (flagged) versus a
matching TYPEHASH (quiet); a raw `string` / array member (flagged) versus a
`keccak256`-hashed member and an all-elementary struct (quiet); and an immutable
cached `DOMAIN_SEPARATOR` (flagged) versus the fork-aware OZ rebuild (quiet). The
CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. Dynamic-argument detection resolves the
enclosing function's parameter types, so a dynamic value reached through a state
variable or a helper return may be under- or over-counted. The code-size check
flags every `extcodesize` / `.code.length` / `isContract` use, including
legitimate existence checks, so triage confirms the intent is an EOA gate.
