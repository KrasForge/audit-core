"""Phase 3 - Signature-safety pass.

EIP-712 and ecrecover authorisation has several cheap, high-frequency contest
bugs. Three are replay gaps: a signed digest that omits the chain id (replayable
across forks and chains), a signature verified without consuming a nonce
(replayable), and a signature with no deadline (unbounded validity). Two go
beyond replay: an ecrecover result used without checking it against an expected
signer or address(0) (a malformed signature recovers address(0) and can bypass
authorisation), and a DOMAIN_SEPARATOR cached as immutable with no rebuild when
block.chainid changes (stale after a fork). A sixth is signature malleability
(SWC-117): ecrecover accepts a second valid ``(s, v)`` for the same message, so
when the signature itself (or its keccak hash) is the anti-replay key and no
low-``s`` bound is enforced, a reshaped-but-valid signature has a different key
and replays. This source-level pass flags each.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.logic import Datalog

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# Per-ecrecover-function decisions as negation rules over the resolved facts.
# chainId is file-wide (the ground `chainid("f")` fact); nonce/deadline are
# checked in the function's nd-scope; a validated cross-function recover-helper
# suppresses the unchecked-ecrecover shape. (#2007)
_SIG_RULES = """
missing_chainid(F)     :- ecrecover_fn(F), not chainid("f").
missing_nonce(F)       :- ecrecover_fn(F), not has_nonce(F).
missing_deadline(F)    :- ecrecover_fn(F), not has_deadline(F).
unchecked_ecrecover(F) :- ecrecover_fn(F), not validated_helper(F),
                          not ecrecover_validated(F).
"""

_ECRECOVER_RE = re.compile(r"\becrecover\s*\(")
# A comparison operator following a call, matched at an absolute offset with
# unbounded leading whitespace — so a comparison wrapped onto the next line
# (past a fixed-width window) is still detected. (re-review of #1902)
_CMP_AFTER_RE = re.compile(r"\s*(?:==|!=)")
_CHAINID_RE = re.compile(
    r"block\.chainid|chainid\s*\(\s*\)|CHAIN_?ID|getChainId|_chainId", re.IGNORECASE)
_NONCE_RE = re.compile(r"\bnonce", re.IGNORECASE)
# The vocabulary of a replay-tracking map (`usedSignatures`, `executedHashes`,
# `consumedNonces`, ...). Shared by the nonce-consumption test below and the
# malleability replay keys further down, so the two stay in step.
_REPLAY_MARK_WORDS = (
    r"(?:used|seen|executed|processed|consumed|invalidated|"
    r"cancell?ed|revoked|spent|replay)")
# An assignment or in-place update. `=(?!=)` rejects `==`; `<=` / `>=` / `!=`
# cannot match either, because every use site anchors this right after the lvalue
# with only `\s*` between, and that never consumes the operator's first byte — so
# a comparison against a nonce never reads as spending one.
_ASSIGN_OP = r"(?:\+\+|--|\+=|-=|\|=|&=|\^=|=(?!=))"
_INDEX = r"(?:\[[^\]]*\]\s*)"
# Evidence that a nonce is actually *consumed*, not merely named. `_NONCE_RE` on
# its own is a word-presence test, so a `uint256 nonce` parameter that is signed
# over but never recorded suppressed missing-nonce — precisely the replay bug
# this pass promises to catch (#2748). Consumption is a *write*: a nonce-named
# lvalue updated (`nonces[owner]++`, `nonceBitmap[from][w] |= bit`, `s.nonce = n`),
# a self-referential bump (`nonce = nonce + 1`), a map keyed BY the nonce being
# marked (`_authorizationStates[from][nonce] = true`), a canonical spend helper
# (`_useNonce` / `_useUnorderedNonce` / OZ Counters `.increment()`), or a
# replay-tracking map write on any key (`usedDigests[digest] = true` — a consumed
# digest blocks the replay exactly as a counter does).
_NONCE_CONSUME_RE = re.compile(
    r"(?i)"
    r"\b\w*nonce\w*\s*" + _INDEX + r"+" + _ASSIGN_OP
    + r"|\.\s*\w*nonce\w*\s*" + _ASSIGN_OP
    + r"|(?:\+\+|--)\s*\w*nonce\w*"
    + r"|\b\w*nonce\w*\s*(?:\+\+|--|\+=|-=|\|=|&=|\^=)"
    + r"|\b\w*nonce\w*\s*=\s*[^;]*\b\w*nonce\w*\s*[-+]"
    + r"|\b\w+\s*" + _INDEX + r"*\[[^\]]*\bnonce\w*[^\]]*\]\s*" + _ASSIGN_OP
    + r"|\b_?\w*(?:use|consume|spend|invalidate|mark|burn)\w*nonce\w*\s*\("
    + r"|\b\w*nonce\w*\s*" + _INDEX + r"*\.\s*increment\s*\("
    + r"|\bdelete\s+\w*nonce\w*"
    + r"|\b\w*" + _REPLAY_MARK_WORDS + r"\w*\s*" + _INDEX + r"+" + _ASSIGN_OP)
_DEADLINE_RE = re.compile(r"\bdeadline\b|\bexpir\w*\b|\bvalidUntil\b", re.IGNORECASE)
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
# Any address(0) guard makes the ecrecover result validated. The direct ==/!=
# comparison of the recovered signer is matched by ``_ecrecover_compared`` below,
# which skips the call's arguments with balanced-paren matching so a nested call
# in the digest position does not defeat the receiver match.
_ZERO_ADDR_RE = re.compile(r"address\(0\)|address\(0x0\)")
# DOMAIN_SEPARATOR cached as immutable/constant, and the OZ-style rebuild guard.
_CACHED_DS_RE = re.compile(
    r"\b(?:immutable|constant)\b[^;=\n]{0,60}\b_?DOMAIN_SEPARATOR\b")
_DS_REBUILD_RE = re.compile(r"_domainSeparatorV4|block\.chainid\s*(?:==|!=)")

# -- signature malleability (SWC-117) ----------------------------------------
# A low-s / canonical-signature guard: the secp256k1 n/2 (or n) constant that
# OpenZeppelin's ECDSA bounds s against, a named half-order constant, an explicit
# s-range compare, or use of OZ ECDSA (whose recover/tryRecover enforce the bound
# internally). Any of these means malleability is already handled.
_LOW_S_GUARD_RE = re.compile(
    r"(?i)"
    r"5d576e7357a4501ddfe92f46681b20a0"       # secp256k1 n/2 low 128 bits
    r"|baaedce6af48a03bbfd25e8cd0364141"       # secp256k1 n low 128 bits
    r"|secp256k1n|half[_]?curve[_]?order|\bMAX_S\b"
    r"|ECDSA\w*\s*\.\s*(?:recover|tryRecover)|using\s+ECDSA\w*"
    r"|uint256\s*\(\s*s\s*\)\s*(?:>|>=|<|<=)"
    r"|\bs\s*(?:>|>=)\s*0x")
# A signature token used as (part of) a mapping key: the signature bytes, or its
# keccak hash. Excludes ``signer`` (a recovered *address* key is deterministic,
# not malleable) via whole-word ``sig``/``sigs`` and the explicit ``signature`` /
# ``sigHash`` forms.
_SIG_KEY_TOKEN = r"(?:signature|sig[Hh]ashe?s?|(?<![a-z0-9])sigs?(?![a-z0-9]))"
# The signature (or its hash) is used as an anti-replay / uniqueness key: a
# replay-tracking mapping indexed by a signature-derived value, or any mapping
# indexed by ``keccak256(...signature...)``. A message-hash- or nonce-keyed guard
# (no signature token in the key) is not malleable and is left silent.
_SIG_AS_KEY_RE = re.compile(
    r"(?i)"
    r"\b\w*" + _REPLAY_MARK_WORDS
    + r"\w*\s*\[[^\]]*" + _SIG_KEY_TOKEN + r"[^\]]*\]"
    + r"|\b\w+\s*\[\s*keccak256\s*\([^\]]*" + _SIG_KEY_TOKEN + r"[^\]]*\]")
# The same replay key, but built from the *raw* signature components ``(r, s, v)``
# instead of a ``signature``/``sig`` token — e.g. ``used[keccak256(abi.encode
# Packed(r, s, v))]``. Malleability lives in ``(s, v)``, so require all three as
# standalone identifiers inside the key to keep the signal specific (this is what
# distinguishes a raw-component signature key from an unrelated mapping index).
_RSV_LOOKAHEAD = (
    r"(?=[^\]]*(?<![A-Za-z0-9_])r(?![A-Za-z0-9_]))"
    r"(?=[^\]]*(?<![A-Za-z0-9_])s(?![A-Za-z0-9_]))"
    r"(?=[^\]]*(?<![A-Za-z0-9_])v(?![A-Za-z0-9_]))"
)
_SIG_RAW_KEY_RE = re.compile(
    r"(?i)"
    r"\b\w*" + _REPLAY_MARK_WORDS + r"\w*\s*\[" + _RSV_LOOKAHEAD + r"[^\]]*\]"
    + r"|\b\w+\s*\[\s*keccak256\s*\(" + _RSV_LOOKAHEAD + r"[^\]]*\]")


@dataclass(frozen=True)
class SignatureIssue:
    """A signature-replay exposure."""

    shape: str      # missing-chainid | missing-nonce | missing-deadline
    #                 | unchecked-ecrecover | cached-domain-separator
    #                 | malleable-signature-replay-key
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


_ECRECOVER_ASSIGN_RE = re.compile(r"(\w+)\s*=\s*ecrecover\s*\(")
_RETURN_ECRECOVER_RE = re.compile(r"\breturn\s+ecrecover\s*\(")
# internal/private visibility marks a helper rather than a reachable entry point.
_INTERNAL_VIS_RE = re.compile(r"\b(?:internal|private)\b")


def _skip_balanced(text: str, open_idx: int) -> int:
    """Index just past the ``)`` matching the ``(`` at *open_idx* (-1 if none)."""
    depth = 0
    for j in range(open_idx, len(text)):
        c = text[j]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
    return -1


def _ecrecover_compared(body: str) -> bool:
    """True when an ``ecrecover(...)`` result is directly compared with ==/!=.

    The call's arguments are skipped with balanced-paren matching, so a nested
    call in the digest position — ``ecrecover(keccak256(...), v, r, s) == signer``
    — does not break the receiver match the way a paren-free regex does.
    """
    for m in _ECRECOVER_RE.finditer(body):
        end = _skip_balanced(body, m.end() - 1)
        if end != -1 and _CMP_AFTER_RE.match(body, end):
            return True
    return bool(re.search(r"(?:==|!=)\s*ecrecover\b", body))


def _ecrecover_validated(body: str) -> bool:
    """True when the recovered signer is compared or zero-checked."""
    if _ecrecover_compared(body) or _ZERO_ADDR_RE.search(body):
        return True
    # `address rec = ecrecover(...); require(rec == owner);`
    for m in _ECRECOVER_ASSIGN_RE.finditer(body):
        var = re.escape(m.group(1))
        if re.search(rf"\b{var}\b\s*(?:==|!=)|(?:==|!=)\s*\b{var}\b", body):
            return True
    return False


def _returns_recovered(body: str) -> bool:
    """True when the function's ecrecover result flows into its return value."""
    if _RETURN_ECRECOVER_RE.search(body):
        return True
    for m in _ECRECOVER_ASSIGN_RE.finditer(body):
        var = re.escape(m.group(1))
        if re.search(rf"\breturn\b[^;{{}}]*\b{var}\b", body):
            return True
    return False


def _call_result_compared(name: str, text: str) -> bool:
    """True when a call ``name(...)`` has its result compared with ==/!= at any
    call site — i.e. the caller validates the recovered signer."""
    esc = re.escape(name)
    for m in re.finditer(rf"\b{esc}\s*\(", text):
        end = _skip_balanced(text, m.end() - 1)
        if end != -1 and _CMP_AFTER_RE.match(text, end):
            return True
    if re.search(rf"(?:==|!=)\s*{esc}\s*\(", text):
        return True
    # `address rec = _recover(...); require(rec == owner);`
    for m in re.finditer(rf"(\w+)\s*=\s*{esc}\s*\(", text):
        var = re.escape(m.group(1))
        if re.search(rf"\b{var}\b\s*(?:==|!=)|(?:==|!=)\s*\b{var}\b", text):
            return True
    return False


def _is_internal(header: str) -> bool:
    """True when the function header declares ``internal``/``private`` visibility.

    Defaults to False (treat as a reachable entry point) for a header with no
    visibility keyword, so behaviour is unchanged for anything unclassifiable.
    """
    return bool(_INTERNAL_VIS_RE.search(header))


def _func_bodies(
    text: str, view: str | None = None,
) -> list[tuple[str, str, int, str]]:
    """``(name, body, 1-based line, header)`` for each function definition.

    ``header`` is the text between the parameter-list ``(`` and the body ``{`` —
    it carries the visibility / mutability / returns clause, so a caller can tell
    a public entry point from an internal helper.

    Structure (headers, braces) is read from *text*; when *view* is given — a
    same-length copy of it, e.g. one that still carries string literals — the
    returned body and header are sliced from *view* at the same offsets.
    """
    src = text if view is None else view
    out: list[tuple[str, str, int, str]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        header = src[m.end():brace]
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append(
            (m.group(1), src[brace:j + 1], text.count("\n", 0, m.start()) + 1, header))
    return out


def find_signature_issues(sources: list[tuple[str, str]]) -> list[SignatureIssue]:
    """Flag signature-verifying functions missing chainId, nonce, or deadline."""
    issues: list[SignatureIssue] = []
    for path, raw in sources:
        # Blank comments so a bare ``ecrecover`` (or ``nonce`` / ``deadline``)
        # mention inside a comment can neither fabricate nor mask a finding. Keep
        # string literals (``strings=False``) so an EIP-712 TYPEHASH string still
        # reads as evidence; strip_noncode preserves length/offsets, so every
        # reported line stays correct.
        text = strip_noncode(raw, strings=False)
        # …but decide *where* ecrecover is called on code alone. Gating on the
        # string-preserving copy made `emit Log("ecrecover(hash, v, r, s)", x)`
        # an ecrecover function and minted four high findings (missing-chainid /
        # -nonce / -deadline, unchecked-ecrecover) for a contract that verifies
        # no signature. Function structure is read from the same code-only copy,
        # so a `function f(` inside a string cannot fabricate a header either;
        # the bodies handed to the evidence checks still carry their strings.
        code = strip_noncode(raw)
        # chainId is usually in a DOMAIN_SEPARATOR built elsewhere, so check
        # file-wide; nonce and deadline are consumed in the verifying function.
        has_chainid = bool(_CHAINID_RE.search(text))
        # Whether a nonce is consumed anywhere in the file — used to withhold
        # missing-nonce from a function that reads a nonce whose store lives in a
        # helper it calls, rather than guessing the delegation away. (#2748)
        file_consumes_nonce = bool(_NONCE_CONSUME_RE.search(text))
        engine = Datalog().add_rules(_SIG_RULES)
        if has_chainid:
            engine.add_fact("chainid", ("f",))
        fn_meta: dict[str, tuple[str, int]] = {}
        for (name, body, line, header), (_n, code_body, _l, _h) in zip(
                _func_bodies(code, view=text), _func_bodies(code), strict=True):
            if not _ECRECOVER_RE.search(code_body):
                continue
            # An internal recover-helper whose only job is to return the ecrecover
            # result, with that return compared against an expected signer at a
            # call site, is not itself the unchecked/replayable entry: the nonce,
            # deadline and signer check live in the public caller (re-review of
            # #1902). chainId is a file-wide property and still applies.
            validated_helper = (
                _is_internal(header)
                and _returns_recovered(body)
                and _call_result_compared(name, text)
            )
            fkey = f"{line}:{name}"
            engine.add_fact("ecrecover_fn", (fkey,))
            if validated_helper:
                engine.add_fact("validated_helper", (fkey,))
            # A validated helper delegates nonce/deadline to its public caller, so
            # check those FILE-WIDE (where the caller lives) instead of the body.
            nd_scope = text if validated_helper else body
            # A nonce stops a replay only when it is CONSUMED. The old test was a
            # bare `\bnonce` word match, so naming an unconsumed `nonce` parameter
            # — signed over, never recorded — suppressed missing-nonce on exactly
            # the replayable shape this pass exists to find. Require a store /
            # increment / spend-helper in scope; a scope that merely *mentions* a
            # nonce counts only when the consumption is elsewhere in the file (the
            # store sits in a helper this function calls), so an ambiguous
            # delegation withholds instead of fabricating a finding. (#2748)
            if _NONCE_CONSUME_RE.search(nd_scope) or (
                    file_consumes_nonce and _NONCE_RE.search(nd_scope)):
                engine.add_fact("has_nonce", (fkey,))
            if _DEADLINE_RE.search(nd_scope):
                engine.add_fact("has_deadline", (fkey,))
            if _ecrecover_validated(body):
                engine.add_fact("ecrecover_validated", (fkey,))
            fn_meta[fkey] = (name, line)
        model = engine.run()
        for fkey, (name, line) in fn_meta.items():
            if model.contains("missing_chainid", (fkey,)):
                issues.append(SignatureIssue(
                    "missing-chainid", path, line, f"function {name}",
                    "signed digest omits the chain id; the signature is replayable "
                    "across forks and chains",
                ))
            if model.contains("missing_nonce", (fkey,)):
                issues.append(SignatureIssue(
                    "missing-nonce", path, line, f"function {name}",
                    "signature verified without consuming a nonce; it is replayable",
                ))
            if model.contains("missing_deadline", (fkey,)):
                issues.append(SignatureIssue(
                    "missing-deadline", path, line, f"function {name}",
                    "signature verified without a deadline; validity is unbounded",
                ))
            if model.contains("unchecked_ecrecover", (fkey,)):
                issues.append(SignatureIssue(
                    "unchecked-ecrecover", path, line, f"function {name}",
                    "ecrecover result is used without comparing it to an expected "
                    "signer or checking address(0); a malformed signature recovers "
                    "address(0) and can bypass authorisation",
                ))

        # File-level: a cached domain separator that is never rebuilt on a fork.
        ds = _CACHED_DS_RE.search(text)
        if ds and not _DS_REBUILD_RE.search(text):
            issues.append(SignatureIssue(
                "cached-domain-separator", path, _line_of(text, ds.start()),
                ds.group(0).strip()[:80],
                "DOMAIN_SEPARATOR cached as immutable/constant with no rebuild when "
                "block.chainid changes; after a fork the cached separator is stale, "
                "so signatures break or replay, recompute it like OZ EIP712",
            ))

        # File-level: signature malleability (SWC-117). ecrecover accepts a
        # second valid (s, v) for the same message, so when the signature (or its
        # keccak hash, or its raw (r, s, v) components) is the anti-replay key and
        # no low-s bound is enforced, a reshaped signature keys differently and
        # replays. Gated on all three so a nonce- or message-hash-keyed guard, or
        # one with an explicit s-bound / OZ ECDSA, stays silent.
        if _ECRECOVER_RE.search(code) and not _LOW_S_GUARD_RE.search(text):
            key = _SIG_AS_KEY_RE.search(text) or _SIG_RAW_KEY_RE.search(text)
            if key:
                issues.append(SignatureIssue(
                    "malleable-signature-replay-key", path,
                    _line_of(text, key.start()), key.group(0).strip()[:80],
                    "a signature (or its keccak hash) is used as the anti-replay "
                    "key with no low-s malleability bound; ecrecover accepts a "
                    "second valid (s, v) for the same message, so a reshaped "
                    "signature has a different key and replays. Bound s to the "
                    "lower half-order or verify via OpenZeppelin ECDSA",
                ))
    return issues
