# ERC-2771 trusted-forwarder context spoofing (taxonomy 2.11)

ERC-2771 lets a *trusted forwarder* relay meta-transactions: the forwarder verifies
the meta-tx signature and appends the real sender's 20-byte address to the end of the
calldata, and the recipient recovers it with `_msgSender()` instead of `msg.sender`.
The scheme's safety rests on three things being exactly right; each has a concrete,
matchable failure shape. A Phase 3 source-level pass (`erc2771-scan`), scoped to files
that reference the ERC-2771 surface, folds findings into triage under
`access-control-bypass`.

## Detectors

- `erc2771-mixed-identity`: a security-critical path reads the meta-tx sender with
  `_msgSender()` but authorizes with a raw `msg.sender` equality in the same function.
  The forwarder and the end-user are treated as the same principal in one branch and
  different in another, so a spoofed `_msgSender()` slips past a `msg.sender` gate (or
  the forwarder inherits the user's authority). `isTrustedForwarder(msg.sender)` — where
  `msg.sender` is a call *argument*, not an equality — is a legitimate gate and is not
  flagged.
- `erc2771-mutable-forwarder`: the trusted-forwarder address is settable post-deploy (a
  plain setter, rather than an `immutable` fixed in the constructor). A compromised or
  attacker-set forwarder appends any `from` it likes, so every `_msgSender()` becomes
  attacker-controlled. Fix the forwarder as `immutable`, or gate the setter behind
  strong governance.
- `erc2771-msgsender-no-length-guard`: a `_msgSender()` / `_msgData()` override slices
  the appended sender off calldata with no minimum-length guard. The canonical override
  slices only after checking `msg.data.length >= 20`; without it, a direct
  (un-forwarded) call with short calldata reads out-of-range / attacker-shaped trailing
  bytes as the sender.

## Why it matters

`_msgSender()` returns whatever the last 20 bytes of calldata say *only when the caller
is the trusted forwarder*. Every hole comes from breaking one of the invariants that
makes that safe: exactly one audited forwarder is trusted, the forwarder is fixed, and
the un-forwarded call path stays safe when the appended-sender bytes are attacker
calldata. Mixing identities, trusting a mutable forwarder, or dropping the length guard
each lets a caller spoof an arbitrary `from`.

## Safe patterns

- Authorize consistently on `_msgSender()` across a contract — never compare `msg.sender`
  and `_msgSender()` for the same decision.
- Fix the trusted forwarder as an `immutable` set in the constructor; trust exactly one
  forwarder that itself verifies the meta-tx signature.
- In any `_msgSender()` / `_msgData()` override, guard the calldata slice on
  `msg.data.length >= 20` and confirm the direct call path recovers `msg.sender`, not
  attacker bytes.

Design-level cases (is the single trusted forwarder actually audited? does it verify the
signature?) remain the deep path for authorization review lane `4.3`.

## Command

`audit-core erc2771-scan <repo>` (MCP `erc2771_scan`); part of `scan-all`.
