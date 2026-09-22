"""Sensitive-data / secrets redaction guard for outward-facing output.

Pipeline artifacts and the rendered report can carry sensitive material:
private RPC URLs (with embedded API keys), private keys, seed mnemonics,
bearer / API tokens, and ``.env``-style credentials. Nothing should stop
these leaking into a report or disclosure package before it is shared with a
client or published to a public contest.

This module provides a conservative, fail-closed redaction pass:

* :func:`redact` scrubs a single string.
* :func:`redact_obj` recurses through ``dict`` / ``list`` / ``tuple``
  structures, scrubbing every string leaf.

The masking is deliberately *conservative*: it targets the distinctive shapes
of real secrets and leaves ordinary audit content intact. In particular a
40-hex EVM address, a 4-byte (8-hex) function selector, and short hex literals
are **not** treated as secrets, whereas a 64-hex private key, a 12/24-word
mnemonic, an API key inside an RPC URL, and a bearer token **are**.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import NewType

from audit_core._bip39 import BIP39_WORDS

# "Has passed the redaction guard" as a type (#2048). ``Redacted`` is only
# constructible via :func:`redact`, and ``RedactedMapping`` only via
# :func:`redact_mapping`. A typed outward sink (:func:`write_redacted`, the SARIF
# and report writers) accepts only these, so a raw ``str`` / ``dict`` reaching an
# outward channel is a *type* error — the Python-level approximation of "you
# cannot serialize un-redacted output." At runtime a ``NewType`` is a no-op, so
# on-disk output is unchanged.
Redacted = NewType("Redacted", str)
RedactedMapping = NewType("RedactedMapping", dict)

__all__ = ["redact", "redact_obj", "contains_secret"]

# Placeholder written in place of a detected secret. Kept stable and greppable
# so downstream consumers (and tests) can assert on it.
_MASK = "[REDACTED]"

# Shortest BIP-39 mnemonic. Phrases are 12/15/18/21/24 words, but any run of
# >=12 *consecutive wordlist words* is treated as a seed phrase — the length
# gate is a floor, not an exact set, so a phrase stays masked even when ordinary
# words abut it.
_MNEMONIC_MIN_WORDS = 12
# Case-insensitive: the wordlist is lower-case, but a *leaked* phrase is often
# capitalised ("Legal winner …") or Title-cased. Match either case here and
# normalise with ``.lower()`` before the BIP-39 membership test, so a phrase does
# not slip through just because its first word starts a sentence.
_WORD_RE = re.compile(r"[A-Za-z]{3,8}")


def _mask_mnemonic(match: re.Match[str]) -> str:
    """Mask every run of >=12 consecutive BIP-39 wordlist words in the match.

    The outer pattern cheaply brackets any run of 12+ short lowercase words;
    this replacer keeps only the sub-runs whose words are *all* real BIP-39
    entries. That masks a genuine seed phrase even when it abuts ordinary prose
    (``"recovery <12 words> here"`` — the previous exact-length gate leaked it),
    while an ordinary long run of short words — whose words are essentially never
    all drawn from the 2048-word set — is left untouched (no over-redaction).
    """
    run = match.group(0)
    words = list(_WORD_RE.finditer(run))
    spans: list[tuple[int, int]] = []
    i, n = 0, len(words)
    while i < n:
        if words[i].group(0).lower() in BIP39_WORDS:
            j = i
            while j + 1 < n and words[j + 1].group(0).lower() in BIP39_WORDS:
                j += 1
            if j - i + 1 >= _MNEMONIC_MIN_WORDS:
                spans.append((words[i].start(), words[j].end()))
            i = j + 1
        else:
            i += 1
    if not spans:
        return run
    out = run
    for start, end in reversed(spans):  # right-to-left keeps offsets valid
        out = out[:start] + _MASK + out[end:]
    return out


def _mask_group(template: str, group: int) -> Callable[[re.Match[str]], str]:
    """Return a replacer that masks only *group* of the match, keeping context."""

    def _repl(match: re.Match[str]) -> str:
        whole = match.group(0)
        secret = match.group(group)
        if not secret:
            return whole
        start = match.start(group) - match.start(0)
        end = match.end(group) - match.start(0)
        return whole[:start] + _MASK + whole[end:]

    return _repl


#: A declaration of a variable *named* ``token`` — Solidity's ordinary word for
#: an ERC-20, not an auth credential. ``address token = abi.decode(...)`` has the
#: exact ``token<sep><value>`` shape the credential rule looks for, so redacting
#: audit output that inlines Solidity rewrote working exploit code. Matching the
#: declared type is what separates the two: a credential assignment is never
#: preceded by a Solidity type keyword. (#3274)
_DECL_TYPE_RE = re.compile(
    r"(?:address|uint\d*|int\d*|bytes\d*|string|bool|mapping|contract|interface|"
    r"struct|enum|I[A-Z]\w*|[A-Z]\w*)\s+(?:memory|calldata|storage|payable|"
    r"immutable|constant|public|private|internal|external\s)*\s*$")


#: A value made only of decimal digits and the separators that appear inside a
#: numeric literal (``1_000_000``, ``4,800``, ``1.5``). Such a value carries no
#: entropy and cannot be a credential — it is an amount, a count, a block number
#: or a wei measurement.
_NUMERIC_VALUE_RE = re.compile(r"[0-9][0-9_,.]*")


#: One word of an ordinary program identifier: letters, then digits ONLY as a
#: trailing suffix (``token0``, ``IERC20``). Digits in the middle of a word are
#: what an opaque credential does and what a name does not.
_IDENT_WORD_RE = re.compile(r"[A-Za-z]+[0-9]*")

#: A camelCase boundary, so ``depositToken`` splits into ``deposit`` + ``Token``.
_CASE_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

#: Bounds on what may pass as an identifier. A Solidity/JS name is short and its
#: words are pronounceable-length; the caps stop a long all-alphabetic opaque
#: string from slipping through the word-structure test below.
_IDENT_MAX_LEN = 32
_IDENT_MAX_WORD = 12


def _is_identifier_value(value: str) -> bool:
    """Whether *value* is shaped like an ordinary program identifier.

    True for ``depositToken``, ``venoStorm``, ``staking_token``, ``IERC20Token``,
    ``token0``; false for ``abc123XYZ789secretvalue``, ``s3cr3t-value-here``,
    ``ghp_abcdefghijklmnopqrstuvwx`` and any base64/hex blob.

    The separator is WORD STRUCTURE, not the character class: an identifier and
    an opaque alphanumeric credential draw on the same characters, so
    ``^[A-Za-z_]\\w*$`` alone would exempt real secrets. A name decomposes into
    camelCase / snake_case words, each of them letters with digits only
    trailing; a credential's entropy shows up as digits embedded mid-word, as a
    non-word character, or as one run of letters far longer than any word.
    """
    if len(value) > _IDENT_MAX_LEN:
        return False
    core = value.strip("_")
    if not core or not core[0].isalpha():
        return False
    for chunk in core.split("_"):
        if not chunk:
            return False
        for word in _CASE_BOUNDARY_RE.split(chunk):
            if _IDENT_WORD_RE.fullmatch(word) is None:
                return False
            if len(word.rstrip("0123456789")) > _IDENT_MAX_WORD:
                return False
    return True


def _mask_credential_value(group: int) -> Callable[[re.Match[str]], str]:
    """Mask a ``name = value`` credential, unless it is a code declaration.

    Skips the match when the text immediately before it is a type, i.e. the
    line declares a variable rather than assigning a secret.
    """
    inner = _mask_group("", group)

    def _repl(match: re.Match[str]) -> str:
        before = match.string[:match.start(0)]
        line_start = before.rfind("\n") + 1
        if _DECL_TYPE_RE.search(before[line_start:]):
            return match.group(0)
        # A bare ``token`` in front of a purely NUMERIC value is a measurement,
        # not a credential. "token" is the DeFi word for an ERC-20, and
        # ``payment token: 4800000000000000`` (a wei amount) has the exact
        # ``token<sep><value>`` shape the rule fires on — so the guard masked a
        # decimal measurement as if it were an auth token, destroying numeric
        # evidence a finding rests on. Only the bare ``token`` keyword is
        # exempted, and only for a digits-and-separators value: a QUALIFIED
        # secret (``auth_token``/``access-token``/``password``…) with a numeric
        # value is still a secret, and a bare ``token: <opaque string>`` config
        # credential still masks. (bare-token ``payment token: <wei>`` regression)
        #
        # An IDENTIFIER-shaped value after a bare ``token`` is the same false
        # positive with a name instead of an amount, and it is the third leg of
        # the class after the Solidity declaration (#3274) and the wei
        # measurement. ``"token": "depositToken"`` in the p8 approvals table
        # names WHICH ERC-20 state variable a low-risk-approval finding is
        # about, so masking it leaves a finding that cannot say what it is
        # about. Only a value that decomposes into ordinary camel/snake words is
        # exempt (:func:`_is_identifier_value`), and only after the bare keyword:
        # ``auth_token: <name>`` and ``token: <opaque blob>`` both still mask.
        keyword = match.group(1) or ""
        value = match.group(group) or ""
        if keyword.lower() == "token" and (
            _NUMERIC_VALUE_RE.fullmatch(value) or _is_identifier_value(value)
        ):
            return match.group(0)
        return inner(match)

    # A ``name = value`` shape is a *heuristic*: it is the only rule family that
    # fires on the shape of an assignment rather than on the shape of a secret,
    # so it is the only one that can misread code. Inside a code block it is
    # suppressed — see :func:`_redact_prose_only`. (#3348)
    _repl.heuristic = True  # type: ignore[attr-defined]
    return _repl


#: The left-hand side of a Solidity compile-time constant of type ``bytes32``,
#: ending at the ``=``. Any visibility/mutability order is accepted, and the
#: value may sit on the next line.
_BYTES32_CONSTANT_LHS = re.compile(
    r"\bbytes32\b[^;=\n]*\b(?:constant|immutable)\b[^;=\n]*=\s*$"
)


#: 64-hex values proven public by provenance: each appears verbatim in a file
#: the engagement listed as in scope, so it ships with the report and is baked
#: into deployed bytecode. Seeded by :func:`learn_public_constants`. (#3537)
_PUBLIC_CONSTANTS: set[str] = set()

#: Where every value this module masked was masked, appended as it happens.
#: The guard used to redact SILENTLY, which is how four EIP-712 typehashes
#: reached a client deliverable as ``[REDACTED]`` while `report_validation`
#: passed 37/37 and nothing said the evidence had been removed. (#3537)
_MASK_LOG: list[dict] = []

#: A 64-hex literal, for harvesting in-scope source.
_HEX64_RE = re.compile(r"\b(?:0[xX])?([0-9a-fA-F]{64})\b")


def learn_public_constants(sources: object) -> int:
    """Record every 64-hex literal that appears in in-scope source. (#3537)

    A ``bytes32`` typehash cannot be a secret: it is a compile-time constant
    baked into deployed bytecode, recoverable by anyone with the address, and it
    is quoted verbatim from source that ships with the report. Masking it does
    not protect anything — it destroys the finding.

    #3500 exempted the ``bytes32 … constant = <lit>`` *declaration site*, which
    is the right rule where the declaration is visible. It is not visible in a
    report: ``report.md`` quotes the value inside a fenced block, next to prose,
    with no declaration in sight, so all four typehashes came out
    ``[REDACTED]`` across 28 files including the deliverable. One write-up read
    "PERMIT_TYPEHASH … is ``[REDACTED]`` rather than the canonical
    ``[REDACTED]``" — asserting a difference between two values it refuses to
    show — and its recommendation degraded to an instruction the client cannot
    follow.

    Provenance settles it exactly rather than heuristically: a value that is
    already in the shipped source is public wherever it is later quoted. Pass
    ``[(path, text), …]`` (what ``gather_sources`` returns) or an iterable of
    source strings. Returns how many distinct constants were learned.
    """
    before = len(_PUBLIC_CONSTANTS)
    rows = sources if isinstance(sources, (list, tuple)) else []
    for row in rows:
        text = row[1] if isinstance(row, (list, tuple)) and len(row) > 1 else row
        if not isinstance(text, str):
            continue
        for m in _HEX64_RE.finditer(text):
            _PUBLIC_CONSTANTS.add(m.group(1).lower())
    return len(_PUBLIC_CONSTANTS) - before


def forget_public_constants() -> None:
    """Clear the provenance allowlist. One engagement's source is not another's."""
    _PUBLIC_CONSTANTS.clear()


def redaction_log() -> list[dict]:
    """Every masking this module performed: ``[{rule, sample, context}]``.

    Read it after producing an outward-facing artefact. A guard that redacts
    silently turns a destroyed finding into a clean-looking report — on one run
    `report_validation` passed 37/37 over a deliverable whose central evidence
    had been masked out. (#3537)
    """
    return list(_MASK_LOG)


def clear_redaction_log() -> None:
    """Reset the log. Call before redacting an artefact you intend to inspect."""
    _MASK_LOG.clear()


def _note_mask(rule: str, match: re.Match[str]) -> None:
    """Record one masking, with just enough context to locate it."""
    raw = match.group(0)
    _MASK_LOG.append({
        "rule": rule,
        # Never the whole secret: enough to find the site, not to reconstruct it.
        "sample": f"{raw[:6]}…{raw[-4:]}" if len(raw) > 12 else "…",
        "context": match.string[
            max(0, match.start() - 60):match.start()].replace("\n", " ")[-60:],
    })


#: An explicit, standardised digest label immediately before the value.
#: Anchored at the end so it has to be adjacent, not merely nearby: a key that
#: happens to follow a paragraph mentioning sha256 is still a key. (#3676)
_DIGEST_LABEL_RE = re.compile(
    r"(?:\b(?:sha-?256|sha-?512|blake2[bs](?:-\d+)?|digest|checksum|commit"
    r"|content[ _-]?pin|integrity)\b\s*[:=]?\s*)$",
    re.IGNORECASE,
)

#: An explicit on-chain-reference label immediately before the value. Same
#: anchoring discipline as ``_DIGEST_LABEL_RE`` and for the same reason: the
#: label has to be ADJACENT, so a key in a paragraph that merely discusses
#: transactions is still a key. (#3697)
#:
#: The trailing repetition carries the label across a LIST: evidence cites tx
#: hashes in pairs (``(tx 0xA and 0xB)``, ``txs 0xA, 0xB``) and the second one
#: is preceded by a conjunction, not by the label. Without it exactly half of
#: the pair unmasks, which is the same unverifiable finding with extra
#: confusion. It is still anchored — everything between the label and the
#: value has to be 64-hex values and separators, so a key after a bare ``and``
#: in ordinary prose has no label chain to reach and still masks.
#:
#: The delimiter classes are Markdown, not decoration: report prose writes a
#: hash inside a code span (``transactions `0x…` and `0x…` ``), so the
#: character adjacent to the value is a BACKTICK and the label is one token
#: further out. Without them the escape covers the p7 phrasing (``(tx 0x…``)
#: and leaves the p8 one masked — the same defect, in the artefact the client
#: actually reads. They admit only quote/bracket punctuation, so the label
#: still has to be the nearest word.
_ONCHAIN_REF_LABEL_RE = re.compile(
    r"\b(?:tx|txn|txid|transaction|block)(?:e?s)?(?:[ _-]?hash(?:e?s)?)?\b"
    r"\s*[:=#]?\s*"
    r"(?:[`'\"(\[<]*(?:0[xX])?[0-9a-fA-F]{64}[`'\")\]>]*"
    r"(?:\s*\(block\s+\d+(?:,\s*block\s+timestamp\s+\d+)?\))?"
    r"\s*(?:,|and|&|/|\+)\s*)*"
    r"[`'\"(\[<]*$",
    re.IGNORECASE,
)


def _mask_unless_bytes32_constant(match: re.Match[str]) -> str:
    """Mask a bare 64-hex value, except as a ``bytes32 constant``'s. (#3500)

    A ``bytes32`` literal and a private key are the same shape, so the pattern
    cannot separate them on lexical form. The distinguishing signal is
    *syntactic position*: a 64-hex value on the right of a ``constant`` or
    ``immutable`` declaration is a compile-time commitment baked into the
    deployed bytecode. It is public by construction and cannot be a secret — a
    private key is never a ``constant`` in audited source.

    The ``_CODE_SPAN_RE`` fence exemption does not cover this and should not:
    it suppresses only the ``name = value`` *heuristic*, because a real secret
    pasted into a fenced block is still a real secret. ``skeleton.md`` does
    render inside a ```` ```solidity ```` fence, and the rule fired anyway — as
    designed.

    This mattered because ``skeleton.md`` is documented as the thing to read
    *instead of* the source. On one engagement all four EIP-712 typehash
    constants came out ``[REDACTED]`` while the comment stating the type string
    they are the keccak of was rendered in full — removing exactly the operand
    needed to check one against the other. One of them was wrong (a trailing
    comma in the preimage, so ``permit`` rejected every conformant signature),
    and catching it is a five-second comparison the skeleton had made
    impossible.
    """
    # Radix first, because it needs no context at all: an UNPREFIXED run of 64
    # DECIMAL digits is a base-10 integer, not a 256-bit hex key. The rule's
    # character class cannot see the difference — [0-9] is a subset of
    # [0-9a-fA-F] — and with no `0x` there is no radix marker either, so a
    # `uint256` that happens to print at exactly 64 digits matched the
    # private-key shape on nothing but length.
    #
    # That is the routine output of a fuzzer: medusa/echidna shrink a failing
    # call and inline the arguments verbatim into `test-results.json` as
    # `raw_args`, p6 quotes the counterexample into a candidate's `attackPath`,
    # and `report_proposals` redacts finding prose on the way into
    # `report.json`. So the argument that reproduces the bug reached the
    # deliverable as `[REDACTED]` — masking evidence, again, in the name of
    # caution (#3274, #3348), and `contains_secret` then failed the publish
    # gate on a p5 artefact holding no secret at all.
    #
    # A real hex key with zero a-f characters across 64 digits is (10/16)**64
    # likely, and every machine-written labelled form (`PRIVATE_KEY=…`,
    # `private_key:`, `"privateKey":`) is masked by the assignment rule
    # whatever alphabet its value uses. So the miss this admits is exactly:
    # an all-decimal key, written with no `0x`, under a label the credential
    # stem cannot see (`deployer private key: …`, spaced) or inside a fenced
    # block where the assignment rule is suppressed. A `0x` prefix still masks
    # unconditionally — the writer wrote a radix, so the value is hex and the
    # decimal reading is not available.
    raw = match.group(0)
    if not raw.startswith(("0x", "0X")) and raw.isdigit():
        return raw
    # Provenance next: a value already present in in-scope source is public
    # wherever it is later quoted, including a fenced block in `report.md` with
    # no declaration anywhere near it. That is the case the declaration-site
    # rule below structurally cannot see. (#3537)
    digits = match.group(0).lower().removeprefix("0x")
    if digits in _PUBLIC_CONSTANTS:
        return match.group(0)
    before = match.string[max(0, match.start() - 240):match.start()]
    if _BYTES32_CONSTANT_LHS.search(before):
        return match.group(0)
    # Prose context: a digest that says what it is.
    #
    # The two escapes above are provenance (a value found in in-scope source)
    # and syntax (a value on the right of a `constant` declaration). Neither
    # can reach a digest in NARRATIVE text: a content pin is a hash OF the
    # source, so it is never in the source, and report prose has no
    # declaration by construction. The audit's own `sha256:` content pin --
    # the one string that says WHICH BYTES were audited -- therefore came out
    # `[REDACTED]`.
    #
    # Masking it protects nothing. A private key's value is its entropy; a
    # content pin's value is its reference, and its whole function is to be
    # quoted and compared against `sha256sum`. A report that cannot say which
    # bytes it audited is not safer, it is unverifiable -- and `[REDACTED]`
    # reads as "a secret was found and handled", so nothing says a provenance
    # claim was destroyed. A private key is never labelled as a digest.
    # (#3676, third instance of the class after #3537 and #3452)
    if _DIGEST_LABEL_RE.search(before):
        return match.group(0)
    # Same argument, other public 32-byte reference: a labelled TRANSACTION or
    # BLOCK hash. It is public by construction — it exists because the thing it
    # names was mined onto a public chain — so there is no confidentiality left
    # to protect, and like a content pin its entire function is to be RESOLVED
    # by someone else. A private key's value is its entropy; a tx hash's value
    # is its reference.
    #
    # A 32-byte tx hash and a 32-byte private key are the same shape and there
    # is no intrinsic discriminator, so this does NOT loosen the hex64 pattern —
    # a bare 64-hex value, prefixed or not, in a config dump or in prose, still
    # masks unconditionally. The only miss admitted is a private key written
    # immediately after the literal word `tx` / `transaction` / `block`, i.e. a
    # secret labelled as something it is not, which is exactly the residual the
    # digest escape above already accepts for `sha256:`.
    #
    # The cost of not having it: a finding graded against a bounty row whose
    # basis clause is "financial loss IN LIVE SYSTEMS" is carried by mainnet tx
    # hashes and nothing else. Masked, a triager cannot resolve them, cannot
    # verify the loss happened, and a Critical collapses to a theoretical one —
    # while `[REDACTED]` reads as "a secret was found and handled", so nothing
    # says the evidence base was deleted. Fourth instance of the class after
    # #3537, #3452 and #3676. (#3697)
    if _ONCHAIN_REF_LABEL_RE.search(before):
        return match.group(0)
    return _MASK


# RPC endpoints reach providers over HTTP(S) *and* WebSocket (ws/wss) — the same
# API key rides in the URL either way, and the monitoring/dynamic phases use wss
# subscription endpoints — so every RPC-URL rule matches all four schemes. Kept
# non-capturing so the rules' own capture-group numbering is unaffected.
_RPC_SCHEME = r"(?:https?|wss?)://"

# Ordered list of (compiled pattern, replacement). Order matters: structured
# secrets (URLs, assignments, bearer headers) are handled before the standalone
# high-entropy shapes so their key material is masked without clobbering the
# surrounding context.
_RULES: list[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]] = [
    # PEM-encoded private keys (RSA/EC/OpenSSH/generic).
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        _MASK,
    ),
    # Basic-auth credentials in the URL authority: https://user:PASSWORD@host,
    # or the key-as-username form https://<APIKEY>@host. Private RPC endpoints
    # routinely carry the key in the userinfo component and nothing else masked
    # it, so it leaked verbatim — and because no rule fired, contains_secret()
    # then reported the output clean and the fail-closed publish gate passed it
    # through. Mask the whole userinfo, keep the scheme and host. The credential
    # is matched only up to the first '/', so it must sit in the authority
    # (before the path); ordinary URLs and bare "user@host" prose (no scheme)
    # are untouched.
    (
        re.compile(_RPC_SCHEME + r"([^\s/@]+)@"),
        _mask_group("", 1),
    ),
    # API key embedded in an RPC provider URL path, e.g.
    # https://mainnet.infura.io/v3/<KEY>, .../v2/<KEY>, or the wss twin
    # wss://mainnet.infura.io/ws/v3/<KEY>.
    (
        re.compile(_RPC_SCHEME + r"(\S*?/v\d+/)([A-Za-z0-9_-]{16,})"),
        _mask_group("", 2),
    ),
    # API key in a known RPC provider URL that does NOT use a /vN/ segment
    # (QuickNode, Ankr, Chainstack, ...). Scoped to specific provider hosts so
    # ordinary URLs with long path tokens are not masked; the key is the long
    # opaque segment after the host. The path between host and key may hold
    # *several* segments — BlockPI serves ``/v1/rpc/<key>``, POKT ``/v1/lb/<key>``,
    # Ankr a short chain name — so allow any run of leading segments before the
    # key rather than a single optional one (which leaked those layouts, BlockPI
    # included despite being allow-listed).
    (
        re.compile(
            r"(?i)" + _RPC_SCHEME + r"([^\s/]*?(?:quiknode\.pro|ankr\.com|chainstack\.com|"
            r"p2pify\.com|blastapi\.io|nodereal\.io|getblock\.io|"
            r"blockpi\.network|rpcpool\.com|gateway\.tenderly\.co|"
            r"pokt\.network|grove\.city)"
            r"(?:/[A-Za-z0-9._-]{1,20})*?/)"
            r"([A-Za-z0-9_-]{20,})",
        ),
        _mask_group("", 2),
    ),
    # Outbound alerting webhooks (Slack / Discord). The monitoring phase routes
    # incident alerts to these, and the trailing path is a bearer-equivalent
    # secret — anyone holding the full URL can post to the channel. Host kept.
    (
        re.compile(
            r"(?i)(https://hooks\.slack\.com/services/|"
            r"https://discord(?:app)?\.com/api/webhooks/)"
            r"([A-Za-z0-9/_-]{20,})"
        ),
        _mask_group("", 2),
    ),
    # Certora Prover job link: the ``anonymousKey`` query parameter is a
    # bearer credential, not an identifier. Anyone holding
    # ``https://prover.certora.com/output/<job>/<hash>?anonymousKey=<token>``
    # gets read access to that job's output — the sources fed to the prover,
    # the counterexamples, the spec. Phase 5 inlines the job URL verbatim into
    # ``test-results.json`` for every Certora run, so a write-up that cites the
    # formal-verification evidence carries the token into the deliverable.
    # Matched on the PARAMETER NAME rather than the host: Certora has served
    # the same link from ``vaas-stg.certora.com`` and other hosts, and a
    # host-scoped rule (the QuickNode/Ankr shape above) would mask one of them
    # and leak the rest. This rule is deliberately NOT the generic ``key=value``
    # heuristic — that one is suppressed inside a fenced code block, which is
    # exactly where a report quotes an artefact's JSON. Only the token is
    # masked, so the report can still say "see the Certora job for rule X".
    (
        re.compile(
            r"(?i)(anonymous[_-]?key['\"]?\s*[=:]\s*['\"]?)([A-Za-z0-9_-]{16,})"
        ),
        _mask_group("", 2),
    ),
    # Seed mnemonic / seed phrase supplied as a *labeled* value. Its value spans
    # spaces, so the generic key=value rule below (whose value stops at the first
    # whitespace) would mask only the first word and leak the rest — even though
    # ``mnemonic``/``seed_phrase`` are in its term list. These two rules mask the
    # whole phrase, quoted or unquoted-to-line-end; the explicit label makes the
    # entire value a secret, so masking past whitespace is intended.
    (
        re.compile(
            r"(?i)(mnemonic|seed[\s_-]?phrase)(\s*[=:]\s*)(['\"])([^'\"\n]{8,})(['\"])"),
        _mask_group("", 4),
    ),
    (
        re.compile(r"(?i)(mnemonic|seed[\s_-]?phrase)(\s*[=:]\s*)([^'\"\n]{8,})"),
        _mask_group("", 3),
    ),
    # Sensitive query-string parameter or key=value / key: value assignment,
    # including the JSON ``"key": "value"`` shape (the key's own closing quote
    # sits between the name and the separator, so it must be allowed). The value
    # must be reasonably long to avoid masking ordinary short tokens such as
    # ``token=DAI``.
    (
        re.compile(
            r"(?i)("
            # Unambiguous secret stems, allowing a trailing ``_word`` suffix so the
            # separator may sit several words past the stem: SECRET_ACCESS_KEY,
            # secret_key_base, password_hash, api_key_v2 all match. (A bare
            # ``secret[_-]?key`` matched only ``secret_key``, so AWS's
            # ``SECRET_ACCESS_KEY`` leaked.) ``access[_-]?key`` is listed
            # explicitly: a bare ``access_key`` / ``access-key`` carries no
            # ``secret`` stem and is neither ``app_key`` nor ``access_token``,
            # so it slipped through until now.
            # The ``…_token`` credential vocabulary is spelled out, stem by
            # stem, because the bare ``token`` alternative below cannot see any
            # of it: its lookbehind rejects a preceding word character, so
            # ``api_token=<secret>``, ``bot_token``, ``refresh_token`` and
            # ``session_token`` matched NO rule at all and left the credential
            # verbatim — and `contains_secret` then reported the artefact clean,
            # so the fail-closed publish gate passed it. Only unambiguous auth
            # stems are listed: a generic ``\w+[_-]token`` would swallow
            # ``reward_token`` / ``deposit_token``, which is the over-redaction
            # this rule family keeps having to walk back.
            r"(?:api[_-]?key|apikey|app[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|"
            r"api[_-]?token|bot[_-]?token|refresh[_-]?token|session[_-]?token|bearer[_-]?token|"
            r"secret|client[_-]?secret|private[_-]?key|passphrase|"
            r"mnemonic|seed[_-]?phrase|password|passwd|pwd|dkey)[a-z0-9_]*"
            # Bare ``token`` WITHOUT a suffix: ``token=`` is a credential, but
            # tokenId / tokenURI / tokenAddress must not be treated as one.
            # The lookbehind guards the OTHER end, which was unguarded: with no
            # leading boundary this alternative matched the tail of any
            # identifier ending in "token", so ``inputToken:``, ``outputToken:``,
            # ``POS_TOKEN =`` and ``isInputBaseToken =`` were all read as
            # credential assignments. Reports inline Solidity, where those are
            # ordinary field and variable names. (#3274) A PURELY NUMERIC value
            # after a bare ``token`` is exempted in the replacer: "token" is also
            # the DeFi word for an ERC-20, and ``payment token: <wei amount>`` is
            # a measurement, not an auth token.
            r"|(?<![A-Za-z0-9_])token"
            r")"
            r"(['\"]?\s*[=:]\s*)"
            # NOT a `name::value` namespace label. `assume_guarantee` emits
            # `component="token::{dimension}"` for every ERC20 trust dimension,
            # which has the `token<sep><value>` shape the credential rule looks
            # for -- so 26 of the 53 Residual Trust Assumptions component cells
            # rendered as `token:[REDACTED]`, and because `report_write` runs
            # the hygiene pass before writing, the label was destroyed in
            # `report.json` too, not just in the deliverable. A first-party
            # label audit-core generates on every EVM engagement is not a
            # credential. `_DECL_TYPE_RE` already exempts the Solidity
            # declaration form of the same false positive. (#3452, #3274)
            r"(?!:)"
            r"(['\"]?)([^\s&'\"]{8,})",
        ),
        _mask_credential_value(4),
    ),
    # HTTP bearer / authorization tokens.
    (
        re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/-]{12,}=*)"),
        _mask_group("", 2),
    ),
    # AWS access key ids (AKIA..., ASIA..., etc.).
    (
        re.compile(
            r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)"
            r"[A-Z0-9]{16}\b"
        ),
        _MASK,
    ),
    # GitHub-style personal access tokens.
    (
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        _MASK,
    ),
    # Slack tokens (bot xoxb-, user xoxp-, app-level xapp-, and the other
    # xox?- variants). Distinctive fixed prefix; the monitoring phase posts
    # incident alerts to Slack, so these ride in monitoring config.
    (
        re.compile(r"\b(?:xox[a-z]|xapp)-[A-Za-z0-9-]{8,}"),
        _MASK,
    ),
    # Google / GCP API keys: the fixed ``AIza`` prefix + 35 url-safe chars
    # (39 total). No trailing boundary — the fixed length already delimits it.
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
        _MASK,
    ),
    # JSON Web Token: three base64url segments; header and payload are JSON
    # objects, so both begin ``eyJ`` (base64 of ``{"``). A signed JWT is a
    # bearer credential, replayable until it expires (e.g. OZ Defender uses
    # JWT auth). The distinctive double ``eyJ`` keeps false positives near zero.
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        _MASK,
    ),
    # Telegram bot token: ``<bot_id>:<auth_token>`` — 8-10 digit id, colon, then
    # a 35-char url-safe secret. A monitoring alert bot leaks the whole channel.
    (
        re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
        _MASK,
    ),
    # Stripe secret / restricted keys: sk_live_ / sk_test_ / rk_live_ / rk_test_
    # then the opaque key body. Publishable pk_ keys are not secret and skipped.
    (
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}"),
        _MASK,
    ),
    # OpenAI API keys: the modern prefixed forms (sk-proj- / sk-svcacct- /
    # sk-admin-) and the legacy sk- + long alphanumeric secret. The framework
    # makes no LLM calls itself, but a target's .env pulled into an artifact can.
    (
        re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"),
        _MASK,
    ),
    (
        re.compile(r"\bsk-[A-Za-z0-9]{40,}"),
        _MASK,
    ),
    # Standalone private key: exactly 64 hex chars (optionally 0x/0X-prefixed).
    # A 40-hex address or 8-hex selector cannot match the {64} length. The prefix
    # accepts an uppercase ``0X`` too: with a lowercase-only ``(?:0x)?`` an
    # uppercase ``0X`` matched neither branch (the ``X`` also killed the leading
    # word boundary), leaking the key.
    (
        re.compile(r"\b(?:0[xX])?[0-9a-fA-F]{64}\b"),
        _mask_unless_bytes32_constant,
    ),
    # Seed mnemonic: a maximal run of 12+ short words (validated in the replacer
    # to a plausible BIP-39 length). Case-insensitive and comma-tolerant so a
    # capitalised ("Legal winner …") or comma-separated phrase is still caught —
    # the previous lowercase/whitespace-only gate leaked both verbatim.
    (
        re.compile(r"(?<![\w'-])[A-Za-z]{3,8}(?:[,\s]+[A-Za-z]{3,8}){11,}(?![\w'-])"),
        _mask_mnemonic,
    ),
]


#: A fenced code block (``` or ~~~), or an inline code span. What these delimit
#: in an audit artefact is *evidence*: the quoted source a finding rests on and
#: the PoC that proves it.
_CODE_SPAN_RE = re.compile(
    r"(?s)(^|\n)[ \t]*(`{3,}|~{3,}).*?(?:\n[ \t]*\2|\Z)|`[^`\n]+`"
)


def _is_heuristic(replacement: object) -> bool:
    """Whether *replacement* matches on assignment shape rather than secret shape."""
    return bool(getattr(replacement, "heuristic", False))


def _apply(text: str, *, skip_heuristic: bool) -> str:
    result = text
    for pattern, replacement in _RULES:
        if skip_heuristic and _is_heuristic(replacement):
            continue
        # Keep the full narrative for context-sensitive rules. Only assignment
        # heuristics are suppressed inside code; splitting into substrings
        # discarded the transaction/digest label beside an inline code span.
        code_spans = [(m.start(), m.end()) for m in _CODE_SPAN_RE.finditer(result)] \
            if _is_heuristic(replacement) else []
        # Every rule logs, not just the hex64 one. A partial log is worse than
        # none: "nothing was masked" is exactly the claim that let four
        # typehashes reach a client deliverable as `[REDACTED]`. (#3537)
        def _logged(m: re.Match[str], _repl=replacement, _pat=pattern,
                    _spans=code_spans) -> str:
            if any(m.start() < end and m.end() > start for start, end in _spans):
                return m.group(0)
            out = _repl(m) if callable(_repl) else _repl
            if out != m.group(0):
                _note_mask(_rule_name(_pat, _repl), m)
            return out

        result = pattern.sub(_logged, result)
    return result


def _rule_name(pattern: re.Pattern[str], replacement: object) -> str:
    """A short, stable label for the rule that fired."""
    if replacement is _mask_unless_bytes32_constant:
        return "hex64-private-key"
    if _is_heuristic(replacement):
        return "assignment-heuristic"
    if callable(replacement):
        return getattr(replacement, "__name__", "callable").lstrip("_")
    return f"pattern:{pattern.pattern[:40]}"


def redact(text: str) -> Redacted:
    """Return *text* with common secret shapes masked as ``[REDACTED]``.

    Conservative by design: ordinary audit content (EVM addresses, selectors,
    short hex literals, normal prose) is left unchanged. The return type
    ``Redacted`` marks the string as having passed the guard — this is the only
    sanctioned constructor of that type (#2048).

    **Inside a code block the heuristic ``name = value`` rule is suppressed.**
    Every high-confidence rule — PEM keys, credentialled RPC URLs, AWS/GitHub/
    Slack/Telegram tokens, bearer headers, mnemonics — still applies everywhere,
    because a real secret pasted into a fenced block is still a real secret. But
    the assignment rule matches on *shape*, and Solidity's ordinary vocabulary
    has that shape: a verbatim quote of ``token = abi.decode(_data, (address));``
    became ``token = [REDACTED]``, silently rewriting the exploit source a
    finding rests on. ``_DECL_TYPE_RE`` already exempted ``address token = …``,
    but a bare re-assignment carries no type to match. Masking evidence is not a
    safe default: it invalidates the proof while looking like caution. (#3274, #3348)
    """
    if not text or not isinstance(text, str):
        return Redacted(text)

    return Redacted(_apply(text, skip_heuristic=False))


def redact_obj(obj: object) -> object:
    """Recursively redact every string leaf of *obj*.

    ``dict`` / ``list`` / ``tuple`` containers are rebuilt; other scalar types
    are returned unchanged. Dictionary keys are preserved verbatim (only values
    are scrubbed).
    """
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {key: redact_obj(value) for key, value in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(value) for value in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(value) for value in obj)
    return obj


def contains_secret(text: str) -> bool:
    """Return ``True`` if *text* still contains a detectable secret.

    Useful for a fail-closed gate before publishing an artifact.
    """
    return isinstance(text, str) and redact(text) != text


def _relativize(text: str, roots: list[str]) -> str:
    """Strip any *roots* prefix from *text*, then collapse a leftover home dir.

    ``roots`` are absolute directory prefixes (the target repo, the audit-output
    dir); the longest matching prefix is removed so an in-repo path becomes
    repo-relative. Any remaining ``/home/<user>/`` or ``/Users/<user>/`` prefix
    (a machine-local path from another artefact) is collapsed to ``~/`` so no
    real username leaks into outward-facing output.
    """
    for root in roots:
        needle = root if root.endswith("/") else root + "/"
        text = text.replace(needle, "")
        # A bare reference to the root itself (no trailing slash) → "."
        text = text.replace(root, ".") if text == root else text
    text = _HOMEDIR_RE.sub("~/", text)
    # A path a tool flattened into an identifier is still a path. semgrep
    # derives a `check_id` from the rules FILE PATH when run against a local
    # `--config`, so `/home/ik/audit-core/semgrep-rules/…` arrives as
    # `home.ik.audit-core.semgrep-rules.…` — the leading slash gone and every
    # separator a dot, which `_HOMEDIR_RE` cannot see. That reached the client's
    # coverage dashboard 60 times. (#3621)
    text = _FLAT_HOMEDIR_RE.sub("~.", text)
    return text


# ``/home/alice/…`` or ``/Users/alice/…`` — a machine-local absolute path whose
# first segment leaks a username. Collapsed to ``~/`` in outward-facing output.
_HOMEDIR_RE = re.compile(r"/(?:home|Users)/[^/\s]+/")

# The same leak after a tool has flattened the path into a dotted identifier:
# ``home.alice.…`` / ``Users.alice.…``. Anchored at a token boundary so an
# ordinary sentence ("… at home. Alice then …") cannot match — the segment
# after the username must itself be an identifier, not a capitalised word. (#3621)
_FLAT_HOMEDIR_RE = re.compile(r"\b(?:home|Users)\.[A-Za-z0-9_-]+\.(?=[a-z0-9_-])")


def relativize_paths(obj: object, roots: list[str] | tuple[str, ...]) -> object:
    """Recursively relativize machine-local absolute paths in *obj*. (#1967)

    Strips the target-repo / audit-output prefixes so report paths are portable
    (``src/Foo.sol:12`` not ``/home/alice/audit/targets/x/src/Foo.sol:12``) and
    collapses any residual home directory, closing the path-leak that the
    secrets-only :func:`redact_obj` does not cover. Non-empty *roots* only; a
    scalar non-string leaf is returned unchanged.
    """
    # Longest root first so the most specific prefix wins (output dir usually
    # nested under the repo). Blank roots are dropped so nothing maps "" away.
    ordered = sorted((str(r) for r in roots if str(r)), key=len, reverse=True)
    if not ordered:
        # Still collapse a leaked home dir even with no known roots.
        ordered = []

    def _walk(node: object) -> object:
        if isinstance(node, str):
            return _relativize(node, ordered)
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(v) for v in node]
        if isinstance(node, tuple):
            return tuple(_walk(v) for v in node)
        return node

    return _walk(obj)


def redact_mapping(obj: dict, roots: Sequence[str] = ()) -> RedactedMapping:
    """The sanctioned constructor for an outward-facing dict artifact (#2048).

    Runs both outward-hygiene passes — relativize machine-local paths (when
    *roots* are given), then scrub every string leaf of secrets — and tags the
    result ``RedactedMapping``. A typed outward sink (:func:`write_redacted`, the
    SARIF / report writers) accepts only a value that came through here, so a
    document that skipped redaction is a type error rather than a silent leak.
    """
    scrubbed = relativize_paths(obj, list(roots)) if roots else obj
    scrubbed = redact_obj(scrubbed)
    if not isinstance(scrubbed, dict):  # pragma: no cover - obj is always a dict
        scrubbed = dict(obj)
    return RedactedMapping(scrubbed)


def write_redacted(path: Path | str, data: RedactedMapping, *, indent: int = 2) -> None:
    """Write a redacted mapping to *path* as JSON.

    Accepts only a :data:`RedactedMapping` — a raw ``dict`` that has not passed
    :func:`redact_mapping` is a type error here. This is the Python-level
    approximation of "you cannot serialize un-redacted output outward."
    """
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=indent))
