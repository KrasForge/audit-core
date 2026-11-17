"""
Phase 1 extension — ERC Compliance Matrix

Analyses Solidity source files against common ERC standards for known
footgun patterns (ERC-4626 rounding, ERC-2612 replay, ERC-4337 validation,
ERC-1155 batch invariants, etc.).

→ produces ``erc-compliance.json``
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from audit_core.models import ErcComplianceCheck, ErcComplianceMatrix, ErcConformance
from audit_core.phases.p1_fingerprinting.permit_semantics import enforces_deadline
from audit_core.phases.p3_automated_triage._solparse import strip_noncode
from audit_core.runner import log

PHASE = "1-erc"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── Standard detection ──────────────────────────────────────────────────

_ERC_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    "ERC-20": [
        re.compile(r"\btotalSupply\b"),
        re.compile(r"\bbalanceOf\b"),
        re.compile(r"\btransfer\b.*\baddress\b.*\buint"),
        re.compile(r"\bapprove\b"),
        re.compile(r"\ballowance\b"),
    ],
    "ERC-721": [
        re.compile(r"\bownerOf\b"),
        re.compile(r"\bsafeTransferFrom\b"),
        re.compile(r"\bERC721\b", re.IGNORECASE),
    ],
    "ERC-1155": [
        re.compile(r"\bbalanceOfBatch\b"),
        re.compile(r"\bsafeBatchTransferFrom\b"),
        re.compile(r"\bERC1155\b", re.IGNORECASE),
    ],
    "ERC-4626": [
        re.compile(r"\bconvertToShares\b"),
        re.compile(r"\bconvertToAssets\b"),
        re.compile(r"\bERC4626\b", re.IGNORECASE),
    ],
    "ERC-2612": [
        re.compile(r"\bpermit\b.*\bdeadline\b"),
        re.compile(r"\bnonces\b"),
        re.compile(r"\bDOMAIN_SEPARATOR\b"),
    ],
    "ERC-4337": [
        re.compile(r"\bvalidateUserOp\b"),
        re.compile(r"\bIAccount\b"),
        re.compile(r"\bEntryPoint\b"),
    ],
}

_MIN_MATCHES_FOR_STANDARD = 2

#: The identifier each standard is named by in `contract X is …` / an import.
#: A base-contract or import mention is *direct* evidence on its own: the
#: canonical OpenZeppelin token (`contract MyNFT is ERC721`,
#: `contract V is ERC4626`) never writes `ownerOf` / `convertToShares` in its
#: own file, so counting distinct body patterns scored it 1 and skipped the
#: whole ERC lane — checks and conformance — for the most common shape there
#: is. (#2661)
_ERC_BASE_TOKENS: dict[str, str] = {
    "ERC-20": r"I?ERC20\w*",
    "ERC-721": r"I?ERC721\w*",
    "ERC-1155": r"I?ERC1155\w*",
    "ERC-4626": r"I?ERC4626\w*",
    "ERC-2612": r"I?ERC20Permit\w*|I?ERC2612\w*",
    "ERC-4337": r"I?Account|BaseAccount\w*",
}

#: Signals that separate an ERC-20 from an ERC-721/1155 (which also declare
#: `balanceOf`, `approve` and `transferFrom`) and from a non-token contract
#: that merely exposes `totalSupply`/`balanceOf` — a staking-rewards contract,
#: say. Without one of these, "ERC-20" is a guess. (#2656)
_ERC20_DISCRIMINATORS = (
    re.compile(r"\ballowance\s*\(\s*address\b[^)]*,\s*address\b"),
    re.compile(r"\btransfer\s*\(\s*address\b[^,)]*,\s*uint"),
    re.compile(r"\bmapping\s*\(\s*address[^)]*\)\s*(?:private|internal|public)?"
               r"[^;]*\ballowance\b"),
)


def _declares_standard(source: str, token_re: str) -> bool:
    """True when the file names the standard as a base contract or an import."""
    return bool(
        re.search(
            rf"\b(?:contract|interface|abstract\s+contract|library)\s+\w+\s+is\b"
            rf"[^{{;]*\b(?:{token_re})\b",
            source,
        )
        or re.search(rf"""import[^;]*["'][^"']*\b(?:{token_re})\.sol""", source)
    )


#: The standard's own members, DECLARED rather than merely called.
#:
#: Detection stays deliberately loose — #3233 relies on that, and withholds the
#: *conformance diff* downstream instead. What was NOT gated is the compliance
#: CHECKS: the candidate trigger is two identifier hits, so a contract that
#: merely *calls* an NFT — a marketplace, an escrow, `DutchAuctionLiquidator` on
#: the Mochi target — qualified on `ownerOf` + `safeTransferFrom` and then
#: collected ERC-721 findings for functions it never claimed to implement.
#: `implements_standard` is the gate the check dispatcher applies. A `public`
#: state variable counts: `uint256 public totalSupply` IS the declaration, via
#: its auto-getter. (#3566, #3233)
_ERC_IMPL_SIGNALS: dict[str, re.Pattern[str]] = {
    "ERC-20": re.compile(
        r"\b(?:function|public)\s+(?:totalSupply|balanceOf|allowance|transfer"
        r"|transferFrom)\b"),
    "ERC-721": re.compile(
        r"\b(?:function|public)\s+(?:ownerOf|safeTransferFrom|getApproved"
        r"|setApprovalForAll|tokenURI)\b"),
    "ERC-1155": re.compile(
        r"\b(?:function|public)\s+(?:balanceOfBatch|safeBatchTransferFrom|uri)\b"),
    "ERC-4626": re.compile(
        r"\b(?:function|public)\s+(?:convertToShares|convertToAssets"
        r"|previewDeposit|totalAssets|maxDeposit)\b"),
    "ERC-2612": re.compile(
        r"\b(?:function|public)\s+(?:permit|DOMAIN_SEPARATOR|nonces)\b"),
    "ERC-4337": re.compile(
        r"\bfunction\s+(?:validateUserOp|validatePaymasterUserOp)\b"),
}


def implements_standard(standard: str, source_text: str) -> bool:
    """True when the source DECLARES the standard, not merely calls it. (#3566)"""
    code = strip_noncode(source_text or "", strings=False)
    token = _ERC_BASE_TOKENS.get(standard)
    if token and _declares_standard(code, token):
        return True
    impl = _ERC_IMPL_SIGNALS.get(standard)
    return impl is None or bool(impl.search(code))


def detect_standards(source_text: str) -> list[str]:
    """Return list of ERC standard names detected in the source.

    Comments are stripped first: `ERC721` written in a doc block is a mention,
    not an implementation, and the raw-text scan counted it. (#3566)
    """
    source_text = strip_noncode(source_text or "", strings=False)
    detected: list[str] = []
    for standard, patterns in _ERC_PATTERNS.items():
        hits = sum(1 for p in patterns if p.search(source_text))
        token = _ERC_BASE_TOKENS.get(standard)
        declares = bool(token and _declares_standard(source_text, token))
        if declares:
            hits = max(hits, _MIN_MATCHES_FOR_STANDARD)     # (#2661)
        if hits >= _MIN_MATCHES_FOR_STANDARD:
            detected.append(standard)

    # `balanceOf` + `approve` alone fires for every ERC-721 and ERC-1155, whose
    # (correctly) void-returning `approve`/`transferFrom` were then reported as
    # USDT-style deviations, plus a bogus non-conformance record — two false
    # findings per NFT in the repo. Require a discriminating ERC-20 signal. (#2656)
    if "ERC-20" in detected and not any(
        p.search(source_text) for p in _ERC20_DISCRIMINATORS
    ) and not _declares_standard(source_text, _ERC_BASE_TOKENS["ERC-20"]):
        detected.remove("ERC-20")
    return detected


# ── Check definitions ───────────────────────────────────────────────────

# Round-up idioms across common Solidity math libs (OZ Math, solmate/solady)
# plus the manual "add denominator minus one" ceil. Matching only ceilDiv /
# Rounding.Ceil missed mulDivUp / divUp / Rounding.Up / `+ denom - 1` — the exact
# convertToShares-rounds-up bug ERC-4626 §3 targets. (#915)
_ROUNDUP_IDIOMS = (
    r"\bceilDiv\b"
    r"|\bmulDivUp\b"
    r"|\bdivUp\b"
    # solmate/solady WAD helpers and solady's fullMulDivUp round up too — the
    # `\bmulDivUp\b` alternative misses them (no word boundary before "Mul" in
    # "fullMulDivUp"; "mulWadUp"/"divWadUp" contain neither token), so a vault
    # rounding shares/assets UP via these was reported compliant. (#915)
    r"|\bmulWadUp\b"
    r"|\bdivWadUp\b"
    r"|\bfullMulDivUp\b"
    r"|Rounding\.(?:Ceil|Up)\b"
    r"|mulDiv[^;{}]*Rounding\.(?:Ceil|Up)"
    # manual ceil: (a * b + denom - 1) / denom, where denom is a var or call().
    # The `- 1` MUST be followed by a division (optionally past a `)`); requiring
    # that division context stops ordinary `a + b - 1` index math from being
    # mistaken for a ceil idiom → false fail/high. (#1814)
    r"|\+\s*[\w.]+(?:\(\s*\))?\s*-\s*1\b\s*\)*\s*/"
)

# Inflation-attack mitigations. The old
# `\b_decimalsOffset\b|\bvirtualAssets\b|\b_initialConvertToShares\b` was
# case-sensitive and knew only the OpenZeppelin spellings, so a Morpho-style
# vault declaring `VIRTUAL_SHARES` / `VIRTUAL_ASSETS` constants — or one that
# mints dead shares at setup, or enforces a minimum deposit — was reported
# "No inflation attack mitigation found" at warning/medium despite being
# mitigated. The optional leading `_` and `_` separator cover the
# `_virtualAssets` / `DECIMALS_OFFSET` spellings the word boundaries missed.
# (#3114)
_INFLATION_MITIGATION_RE = re.compile(
    r"\b_?virtual_?(?:shares|assets)\b"
    r"|\b_?decimals_?offset\b"
    r"|\b_initialConvertToShares\b"
    # dead shares burned to address(0)/address(0xdead) at vault setup cap the
    # first depositor's share-price leverage.
    r"|\b_?mint\s*\(\s*address\s*\(\s*0"
    # a minimum (initial) deposit is the third mitigation the requirement
    # text itself names.
    r"|\bmin_?(?:initial_?)?deposit\b",
    re.IGNORECASE,
)


def _fn_bodies(source: str, name: str) -> list[str]:
    """Return the brace-balanced body text of every ``function <name>`` definition.

    Scans from each declaration to its body's opening ``{`` (bailing on a
    ``;``-terminated interface declaration that has no body), then matches braces
    to the closing ``}`` so nested blocks — a zero-supply guard, a loop — stay
    *inside* the returned body. A ``NAME[^}]*`` scope instead stops at the first
    inner ``}``, hiding any operation behind a nested block. Malformed/unbalanced
    source simply yields no body for that declaration (no crash). (#1814)
    """
    bodies: list[str] = []
    n = len(source)
    for m in re.finditer(rf"\bfunction\s+{re.escape(name)}\b", source):
        i = m.end()
        # advance to the body's opening brace; a ';' first means it has no body
        while i < n and source[i] not in "{;":
            i += 1
        if i >= n or source[i] == ";":
            continue
        depth = 0
        start = i
        while i < n:
            ch = source[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    bodies.append(source[start:i + 1])
                    break
            i += 1
    return bodies


def _fn_bodies_any(source: str, *names: str) -> list[str]:
    """Bodies of every listed function name, concatenated."""
    out: list[str] = []
    for name in names:
        out.extend(_fn_bodies(source, name))
    return out


def _check_erc4626_rounding(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-4626 rounding direction compliance."""
    checks: list[ErcComplianceCheck] = []

    # convertToShares should round DOWN (favor vault)
    if re.search(r"\bconvertToShares\b", source):
        # Any round-up idiom inside convertToShares favours the depositor. Search
        # the full brace-balanced body so an idiom hidden behind a nested block
        # (e.g. the standard zero-supply guard) is still found. (#1814)
        # Include the `_`-prefixed helper: in the OpenZeppelin ERC4626 layout the
        # public `convertToShares` just delegates to `_convertToShares(assets,
        # Math.Rounding.…)`, so the rounding — including a hard-coded
        # `Rounding.Ceil` that ignores the caller's direction — lives entirely in
        # the internal function the check never looked at. (#2772)
        has_roundup_in_shares = any(
            re.search(rf"(?:{_ROUNDUP_IDIOMS})", body)
            for body in _fn_bodies_any(source, "convertToShares", "_convertToShares")
        )
        checks.append(ErcComplianceCheck(
            checkId="ERC4626-ROUND-01",
            ercStandard="ERC-4626",
            requirement="convertToShares MUST round down (favor vault on deposit)",
            contract=contract,
            function="convertToShares",
            status="fail" if has_roundup_in_shares else "pass",
            detail="Rounding up detected in convertToShares" if has_roundup_in_shares
                   else "No improper rounding detected",
            severity="high" if has_roundup_in_shares else "",
        ))

    # convertToAssets should round DOWN (favor vault)
    if re.search(r"\bconvertToAssets\b", source):
        has_roundup_in_assets = any(          # incl. the OZ helper (#2772)
            re.search(rf"(?:{_ROUNDUP_IDIOMS})", body)
            for body in _fn_bodies_any(source, "convertToAssets", "_convertToAssets")
        )
        checks.append(ErcComplianceCheck(
            checkId="ERC4626-ROUND-02",
            ercStandard="ERC-4626",
            requirement="convertToAssets MUST round down (favor vault on redeem)",
            contract=contract,
            function="convertToAssets",
            status="fail" if has_roundup_in_assets else "pass",
            detail="Rounding up detected in convertToAssets" if has_roundup_in_assets
                   else "No improper rounding detected",
            severity="high" if has_roundup_in_assets else "",
        ))

    # Inflation attack: first depositor check
    has_mitigation = bool(_INFLATION_MITIGATION_RE.search(source))    # (#3114)
    if re.search(r"\bconvertToShares\b", source):
        checks.append(ErcComplianceCheck(
            checkId="ERC4626-INFLATE-01",
            ercStandard="ERC-4626",
            requirement="Vault SHOULD use virtual shares/assets or enforce min deposit to mitigate inflation attack",
            contract=contract,
            function="(vault setup)",
            status="pass" if has_mitigation else "warning",
            detail="Inflation mitigation detected (virtual shares/offset, "
                   "dead shares or min deposit)" if has_mitigation
                   else "No inflation attack mitigation found, manual review needed",
            severity="" if has_mitigation else "medium",
        ))

    return checks


# Nonce-bump spellings. Postfix `nonces[o]++` / `+= 1` / OZ's `_useNonce` were
# accepted, but the gas-optimised prefix form `unchecked { ++nonces[owner]; }`
# and the explicit `nonces[o] = nonces[o] + 1;` — both entirely correct — were
# reported as "No nonce increment detected" at severity **critical**. (#2664)
_NONCE_BUMP_RE = re.compile(
    r"\+\+\s*nonces?\b"
    r"|nonces?\[[^\]]*\]\s*(?:\+\+|\+=\s*1\b)"
    r"|nonces?\[[^\]]*\]\s*=\s*[^;]*\+\s*1\b"
    r"|\b_useNonce\b"
)


def _check_erc2612_replay(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-2612 permit replay protection."""
    checks: list[ErcComplianceCheck] = []

    # Scope the nonce/deadline evidence to the `permit` body, as the 4626/4337
    # checks already do. Searching the whole file let an unrelated
    # `cancelAll() { nonces[msg.sender]++; }` satisfy the requirement, so a
    # genuinely replayable permit was reported compliant. (#2778)
    permit_bodies = _fn_bodies_any(source, "permit", "_permit")

    # …and emit nothing at all when the file has no `permit`: an EIP-712
    # signature helper holding only `nonces` + `DOMAIN_SEPARATOR` used to score
    # 2/3 on the loose pattern set and produce a fail/critical plus a fail/high
    # against a function that does not exist. (#2787)
    if permit_bodies:
        has_nonce_increment = any(_NONCE_BUMP_RE.search(b) for b in permit_bodies)
        # ONE implementation of "does this permit enforce its deadline", shared
        # with value_flow_scan. `_DEADLINE_RE` required the literal word
        # `deadline` and the comparison written `block.timestamp > deadline`, so
        # `require(d >= block.timestamp, 'erc2612 expired deadline')` — the first
        # statement of the function — produced a fail at severity HIGH. (#3502)
        has_deadline_check = enforces_deadline(source, "permit", "_permit")

        checks.append(ErcComplianceCheck(
            checkId="ERC2612-NONCE-01",
            ercStandard="ERC-2612",
            requirement="Nonce MUST be incremented per permit to prevent replay",
            contract=contract,
            function="permit",
            status="pass" if has_nonce_increment else "fail",
            detail="Nonce increment found" if has_nonce_increment
                   else "No nonce increment detected, replay risk",
            severity="" if has_nonce_increment else "critical",
        ))

        checks.append(ErcComplianceCheck(
            checkId="ERC2612-DEADLINE-01",
            ercStandard="ERC-2612",
            requirement="Permit MUST enforce deadline expiry",
            contract=contract,
            function="permit",
            status="pass" if has_deadline_check else "fail",
            detail="Deadline check found" if has_deadline_check
                   else "No deadline enforcement, so permits never expire",
            severity="" if has_deadline_check else "high",
        ))
    elif _fn_present(source, "permit"):
        # Declared without a body here (an interface / a base): say so rather
        # than assert a replay risk we cannot see. (#2787)
        checks.append(ErcComplianceCheck(
            checkId="ERC2612-NONCE-01",
            ercStandard="ERC-2612",
            requirement="Nonce MUST be incremented per permit to prevent replay",
            contract=contract,
            function="permit",
            status="not-applicable",
            detail="permit is declared without a body in this file. "
                   "Nonce handling lives in an unresolved base/implementation",
        ))

    # The old `block.chainid OR DOMAIN_SEPARATOR` passed unconditionally for
    # exactly the population it polices: every EIP-2612 token defines
    # DOMAIN_SEPARATOR, so a cached, chain-ID-less separator — the real fork /
    # cross-chain replay bug — reported "Chain ID binding found". Require the
    # chain ID to actually appear, preferably in the separator's construction.
    # (#2782)
    sep_bodies = _fn_bodies_any(
        source, "DOMAIN_SEPARATOR", "_domainSeparatorV4", "_buildDomainSeparator",
        "domainSeparator", "computeDomainSeparator",
    )
    has_chain_id = (
        any(re.search(r"\bblock\.chainid\b", b) for b in sep_bodies)
        if sep_bodies
        else bool(re.search(r"\bblock\.chainid\b", source))
    )
    checks.append(ErcComplianceCheck(
        checkId="ERC2612-CHAINID-01",
        ercStandard="ERC-2612",
        requirement="DOMAIN_SEPARATOR SHOULD include chain ID for cross-chain replay protection",
        contract=contract,
        function="DOMAIN_SEPARATOR",
        status="pass" if has_chain_id else "warning",
        detail="Chain ID binding found" if has_chain_id
               else "No chain ID in domain separator, cross-chain replay possible",
        severity="" if has_chain_id else "medium",
    ))

    checks.extend(_check_eip712_typehashes(source, contract))

    return checks


#: The canonical EIP-2612 `Permit` type string. A token whose PERMIT_TYPEHASH is
#: the keccak of anything else is not signable by a conformant wallet.
_CANONICAL_TYPE_STRINGS: dict[str, str] = {
    "PERMIT_TYPEHASH": (
        "Permit(address owner,address spender,uint256 value,uint256 nonce,"
        "uint256 deadline)"
    ),
    "DOMAIN_TYPEHASH": (
        "EIP712Domain(string name,string version,uint256 chainId,"
        "address verifyingContract)"
    ),
    "_PERMIT_TYPEHASH": (
        "Permit(address owner,address spender,uint256 value,uint256 nonce,"
        "uint256 deadline)"
    ),
    "_TYPE_HASH": (
        "EIP712Domain(string name,string version,uint256 chainId,"
        "address verifyingContract)"
    ),
}

#: `bytes32 … <NAME> = 0x<64 hex>;` — a typehash committed as a literal rather
#: than computed from its type string.
_TYPEHASH_LITERAL_RE = re.compile(
    r"\bbytes32\b[^;=\n]*?\b(\w+)\s*=\s*(?:0[xX])([0-9a-fA-F]{64})\s*;"
)


def _check_eip712_typehashes(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Recompute each hard-coded EIP-712 typehash from its type string. (#3502)

    Mechanical, and it is the check that catches the bug the deadline
    false-positive was standing in front of. On the reported target
    ``PERMIT_TYPEHASH`` is the keccak of a malformed preimage::

        keccak("Permit(address owner,...,uint256 deadline,)")   <- trailing comma
          = 0x80772249…0602
        canonical                                                = 0x6e71edae…26c9

    The selector is still ``0xd505accf``, so a conformant wallet finds ``permit``,
    signs the standard type string, and gets ``'erc2612 invalid signature'``. The
    contract's own ``DOMAIN_TYPEHASH`` and ``ORDER_TYPEHASH`` are canonical, which
    is what proves this is a defect rather than house style.

    Only *literal* constants are checked. A ``keccak256("…")`` in the source is
    already self-describing, and one built from a runtime string is not decidable
    here — neither shape yields a check, rather than a guess.
    """
    from audit_core.keccak import keccak256

    checks: list[ErcComplianceCheck] = []
    for m in _TYPEHASH_LITERAL_RE.finditer(source):
        name, literal = m.group(1), m.group(2).lower()
        canonical = _CANONICAL_TYPE_STRINGS.get(name)
        if not canonical:
            continue
        expected = keccak256(canonical.encode("utf-8")).hex()
        ok = literal == expected
        checks.append(ErcComplianceCheck(
            checkId=f"ERC2612-TYPEHASH-{name}",
            ercStandard="ERC-2612",
            requirement=(
                f"{name} MUST equal keccak256 of its canonical type string"
            ),
            contract=contract,
            function=name,
            status="pass" if ok else "fail",
            detail=(
                f"{name} matches keccak256({canonical!r})" if ok else
                f"{name} is 0x{literal}, but keccak256({canonical!r}) is "
                f"0x{expected}. A conformant wallet signs the canonical type "
                f"string, so every signature it produces is rejected"
            ),
            severity="" if ok else "high",
        ))
    return checks


def _check_erc4337_validation(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-4337 account validation rules."""
    checks: list[ErcComplianceCheck] = []

    # validateUserOp must not use forbidden opcodes. Search the full brace-balanced
    # body so a forbidden opcode behind a nested block is still caught, rather than
    # stopping at the first inner `}`. (#1814)
    # ERC-4337 / ERC-7562 also ban DIFFICULTY-PREVRANDAO, BASEFEE, GASLIMIT,
    # GASPRICE, BALANCE/SELFBALANCE, SELFDESTRUCT and CREATE in the validation
    # phase — every one gets the account throttled or banned by the bundler, and
    # every one used to report "No forbidden opcodes detected". (#2791)
    has_forbidden = any(
        re.search(
            r"block\.(?:timestamp|number|coinbase|difficulty|prevrandao"
            r"|basefee|blobbasefee|gaslimit)"
            r"|tx\.(?:origin|gasprice)"
            r"|\bgasleft\b|\bblockhash\b|\bselfdestruct\b"
            r"|\.balance\b|\bselfbalance\b|\bcreate2?\b",
            body,
        )
        for body in _fn_bodies_any(source, "validateUserOp", "_validateUserOp")
    )
    checks.append(ErcComplianceCheck(
        checkId="ERC4337-VALIDATE-01",
        ercStandard="ERC-4337",
        requirement="validateUserOp MUST NOT use forbidden opcodes (TIMESTAMP, NUMBER, etc.)",
        contract=contract,
        function="validateUserOp",
        status="fail" if has_forbidden else "pass",
        detail="Forbidden opcode used in validation" if has_forbidden
               else "No forbidden opcodes detected",
        severity="high" if has_forbidden else "",
    ))

    # Must return correct magic value. The old `0x[0-9a-fA-F]*` alternative
    # matched the bare `0x` in essentially every file, so this could never fail —
    # require the actual validationData / SIG_VALIDATION_* tokens. (#900)
    has_magic = bool(re.search(r"validationData|SIG_VALIDATION", source))
    checks.append(ErcComplianceCheck(
        checkId="ERC4337-VALIDATE-02",
        ercStandard="ERC-4337",
        requirement="validateUserOp MUST return validationData (0 for success)",
        contract=contract,
        function="validateUserOp",
        status="pass" if has_magic else "warning",
        detail="Returns validation data" if has_magic
               else "Could not confirm validationData return, manual review",
        severity="" if has_magic else "medium",
    ))

    return checks


def _check_erc1155_batch(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-1155 batch invariants."""
    checks: list[ErcComplianceCheck] = []

    # safeBatchTransferFrom should check ids.length == amounts.length. Match the
    # length-vs-length equality form specifically (either operand order, `==` or a
    # `!=`-revert guard); a bare `require(ids.length > 0)` is NOT this invariant and
    # must still fail rather than be accepted as one. (#1814)
    # Scoped to the batch-transfer body: computed over the whole file, any other
    # function's `require(to.length == v.length)` — an airdrop helper, say —
    # satisfied the invariant, so a genuinely unguarded batch transfer passed.
    # (#2795)
    _batch_bodies = _fn_bodies_any(
        source, "safeBatchTransferFrom", "_safeBatchTransferFrom",
        "_updateWithAcceptanceCheck", "_update",
    )
    has_length_check = any(
        re.search(r"\w+\.length\s*[=!]=\s*\w+\.length", body)
        for body in _batch_bodies
    ) if _batch_bodies else bool(re.search(
        r"\w+\.length\s*[=!]=\s*\w+\.length", source,
    ))
    if re.search(r"\bsafeBatchTransferFrom\b", source):
        checks.append(ErcComplianceCheck(
            checkId="ERC1155-BATCH-01",
            ercStandard="ERC-1155",
            requirement="safeBatchTransferFrom MUST revert if ids.length != amounts.length",
            contract=contract,
            function="safeBatchTransferFrom",
            status="pass" if has_length_check else "fail",
            detail="Length check found" if has_length_check
                   else "No array length validation in batch transfer",
            severity="" if has_length_check else "high",
        ))

    # onERC1155Received / onERC1155BatchReceived callback
    has_receiver_check = bool(re.search(
        r"\bonERC1155Received\b|\bonERC1155BatchReceived\b|_doSafeTransfer",
        source,
    ))
    checks.append(ErcComplianceCheck(
        checkId="ERC1155-CALLBACK-01",
        ercStandard="ERC-1155",
        requirement="Transfers to contracts MUST call onERC1155Received / onERC1155BatchReceived",
        contract=contract,
        function="safeTransferFrom",
        status="pass" if has_receiver_check else "warning",
        detail="Receiver callback check found" if has_receiver_check
               else "No receiver callback detected (may be in parent)",
        severity="" if has_receiver_check else "medium",
    ))

    return checks


# ── ERC-20 / ERC-721 conformance (selector + event + behaviour) ─────────
#
# ERC-20 and ERC-721 are detected by ``detect_standards`` but historically had
# no checkers wired into ``_CHECK_DISPATCHERS`` — the two most common token
# standards got zero conformance checking (a USDT-style no-return-bool transfer
# was never flagged). (#916)


def _fn_signatures(source: str, name: str) -> list[str]:
    """Return the qualifier text after the params for each declaration of ``name``.

    Matches both interface declarations (``… );``) and implementations
    (``… ) { … }``), so a function that declares ``returns (bool)`` in either
    form is recognised.
    """
    return [
        m.group(1)
        for m in re.finditer(
            rf"\bfunction\s+{re.escape(name)}\s*\([^)]*\)([^{{;]*)[{{;]", source
        )
    ]


def _fn_present(source: str, name: str) -> bool:
    """True if the source provides this selector — as a function *or* a getter.

    Solidity auto-generates the exact required selector for a public state
    variable, and `uint256 public totalSupply;` /
    `mapping(address => uint256) public balanceOf;` is the dominant
    solmate/solady idiom — deciding presence purely on `function (` reported
    three fabricated missing selectors on a fully conformant ERC-20. (#2798)
    """
    return _fn_declared(source, name) or bool(re.search(
        rf"\bpublic\b[^;=(){{}}]*\b{re.escape(name)}\s*[;=]", source,
    ))


def _fn_declared(source: str, name: str) -> bool:
    """True only for an actual ``function <name>(`` declaration.

    Behavioural checks (does `transfer` return bool?) are only assessable
    against a real declaration — a public-getter selector has no return-type
    text to inspect.
    """
    return bool(re.search(rf"\bfunction\s+{re.escape(name)}\s*\(", source))


#: An `internal`/`private` declaration is not the ERC-20 selector — a
#: `transfer(address,address,uint256) internal` helper merely shares the name,
#: so it must not be judged against EIP-20's return type.
_NON_EXTERNAL_RE = re.compile(r"\b(?:internal|private)\b")


def _fn_impl_signatures(source: str, name: str) -> list[str]:
    """Qualifier text of every *body-bearing, externally visible* declaration.

    A declaration terminated by ``{`` is an implementation in this file; one
    terminated by ``;`` is an interface/abstract declaration that promises
    nothing about the code shipped alongside it.
    """
    return [
        m.group(1)
        for m in re.finditer(
            rf"\bfunction\s+{re.escape(name)}\s*\([^)]*\)([^{{;]*)\{{", source
        )
        if not _NON_EXTERNAL_RE.search(m.group(1))
    ]


def _fn_returns_bool(source: str, name: str) -> bool:
    """True if ``name`` returns ``bool`` here (EIP-20 requirement).

    Judged against the *implementations* in this file. ``any(...)`` over every
    declaration let a bundled ``interface IERC20 { … returns (bool); }`` vouch
    for the contract below it whose ``transfer`` returns nothing, so the exact
    USDT-style deviation this checker exists for reported pass — in the
    single-file/flattened layout where inlining the interface is most common.
    Every externally visible implementation must return bool; a file that only
    *declares* the function (a pure interface, the #2805 case) is still judged
    on its declarations. (#3119)
    """
    sigs = _fn_impl_signatures(source, name) or _fn_signatures(source, name)
    return bool(sigs) and all(
        re.search(r"returns\s*\(\s*bool\b", sig) for sig in sigs
    )


def _event_present(source: str, name: str) -> bool:
    """True if the source declares (``event``) or emits (``emit``) an event."""
    return bool(
        re.search(rf"\bevent\s+{re.escape(name)}\b|\bemit\s+{re.escape(name)}\b", source)
    )


# Canonical interface: required function selectors + events per standard, used
# for the selector/event conformance diff emitted in ``ercConformance[]``.
# Only ERC-20 and ERC-721 had a spec, so `build_erc_conformance` returned None
# for the other four standards `detect_standards` reports: a repo whose only
# standard is ERC-4626 emitted `detectedStandards: ["ERC-4626"]` with an empty
# `ercConformance`, and a consumer reading that array could not tell "the vault
# conforms" from "the vault was never checked" — a vault missing
# `maxDeposit`/`previewMint`/`asset` was never reported. (#3233)
_INTERFACE_SPEC: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "ERC-20": (
        ("totalSupply", "balanceOf", "transfer", "transferFrom", "approve",
         "allowance"),
        ("Transfer", "Approval"),
    ),
    "ERC-721": (
        ("balanceOf", "ownerOf", "safeTransferFrom", "transferFrom", "approve",
         "setApprovalForAll", "getApproved", "isApprovedForAll",
         "supportsInterface"),
        ("Transfer", "Approval", "ApprovalForAll"),
    ),
    # EIP-4626 §"Methods": the ERC-20 base is checked under "ERC-20" (a vault
    # share token is detected as one in its own right), so this spec holds the
    # vault-specific surface only.
    "ERC-4626": (
        ("asset", "totalAssets", "convertToShares", "convertToAssets",
         "maxDeposit", "previewDeposit", "deposit",
         "maxMint", "previewMint", "mint",
         "maxWithdraw", "previewWithdraw", "withdraw",
         "maxRedeem", "previewRedeem", "redeem"),
        ("Deposit", "Withdraw"),
    ),
    "ERC-1155": (
        ("safeTransferFrom", "safeBatchTransferFrom", "balanceOf",
         "balanceOfBatch", "setApprovalForAll", "isApprovedForAll",
         "supportsInterface"),
        ("TransferSingle", "TransferBatch", "ApprovalForAll", "URI"),
    ),
    # EIP-2612 defines three selectors and no events.
    "ERC-2612": (
        ("permit", "nonces", "DOMAIN_SEPARATOR"),
        (),
    ),
}

#: Selectors whose presence identifies a file as an *implementation* of the
#: standard rather than a consumer of it.
#:
#: Detection is deliberately loose — a zapper calling `vault.convertToShares()`
#: and `vault.convertToAssets()` scores two ERC-4626 hits, and an EIP-712 helper
#: holding only `nonces` + `DOMAIN_SEPARATOR` scores two ERC-2612 hits (the
#: #2787 shape). Diffing those against the full interface reports 14 "missing"
#: selectors against a router, which describes a zapper exactly as well as it
#: describes a broken vault. Where the file declares no anchor and inherits no
#: base that could supply one, withhold the diff rather than emit the guess;
#: the orchestrator records the withheld standard as `not-applicable` so it
#: still cannot read as clean. (#3233)
#:
#: ERC-20 and ERC-721 were MISSING from this table, so the guard below — which
#: is written as `if anchors and …` — short-circuited false and never ran for
#: the two most common standards in the world. #3233 was implemented for three
#: standards and not for the two it most needed to cover. A staking contract
#: that merely `import`s `IERC20Upgradeable.sol` was graded a broken ERC-20 with
#: eight fabricated non-conformance items, which then routed the p4
#: spec-conformance lane at "this ERC-20 is missing `transfer`". (#3628)
#:
#: The anchor set is the standard's own accessors as well as its transfer half.
#: Narrowing ERC-20 to `transfer`/`approve` alone — on the theory that only
#: those are a claim to BE the token — withholds the diff from
#: `contract MyToken is Ownable { function totalSupply() … }`, which is the
#: shape #1814 added a test for. The staking contract that motivated this
#: declares NONE of the four, so the wider set still withholds there; the
#: `totalSupply`+`balanceOf`-only shape a rewards contract exposes is rejected
#: earlier, by #2656's discriminator in `detect_standards`.
_INTERFACE_ANCHORS: dict[str, tuple[str, ...]] = {
    "ERC-20": ("totalSupply", "balanceOf", "transfer", "transferFrom",
               "approve", "allowance"),
    "ERC-721": ("ownerOf", "balanceOf", "safeTransferFrom",
                "setApprovalForAll", "getApproved"),
    "ERC-4626": ("convertToShares", "convertToAssets", "totalAssets"),
    "ERC-1155": ("balanceOfBatch", "safeBatchTransferFrom"),
    "ERC-2612": ("permit",),
}

#: Standards with no canonical single interface to diff against. An ERC-4337
#: file may be an account (`validateUserOp`), a paymaster
#: (`validatePaymasterUserOp`), a factory or an EntryPoint consumer — each with
#: a different required surface — so asserting one of them would fire on the
#: other three. The per-check ERC-4337 rules in `_check_erc4337_validation`
#: carry that lane instead. (#3233)
_NO_INTERFACE_SPEC_REASON: dict[str, str] = {
    "ERC-4337": "no single canonical interface. An account, paymaster, factory "
                "and EntryPoint consumer each expose a different surface; see "
                "the ERC4337-VALIDATE-* checks",
}

# Functions that EIP-20 requires to return bool. USDT & friends omit the
# return value entirely — SafeERC20 wrappers then revert and raw callers
# misread success. (docs "Common Deviation #2" / erc20-safety.md)
_ERC20_BOOL_FUNCTIONS = ("transfer", "transferFrom", "approve")


def _check_erc20_conformance(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-20 behavioural conformance (no-return-bool / USDT-style)."""
    checks: list[ErcComplianceCheck] = []

    for fn in _ERC20_BOOL_FUNCTIONS:
        if not _fn_declared(source, fn):     # a getter has no return text (#2798)
            continue
        ok = _fn_returns_bool(source, fn)
        checks.append(ErcComplianceCheck(
            checkId=f"ERC20-RETBOOL-{fn.upper()}",
            ercStandard="ERC-20",
            requirement=f"{fn} MUST return bool (EIP-20)",
            contract=contract,
            function=fn,
            status="pass" if ok else "fail",
            detail="Returns bool" if ok
                   else f"{fn} does not return bool (USDT-style), so "
                        "SafeERC20 reverts and raw callers misread success",
            severity="" if ok else "medium",
        ))

    return checks


def _check_erc721_conformance(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-721 receiver-hook + ERC-165 conformance."""
    checks: list[ErcComplianceCheck] = []

    # The #1814 inheritance-suppression fix was applied only to
    # `build_erc_conformance`; these two checks asserted absence with no such
    # guard, so a stock `contract MyNFT is ERC721Enumerable` — whose
    # supportsInterface and receiver hook provably live in the OZ base — got two
    # false findings. Per-file analysis can't resolve a base, so soften rather
    # than assert. (#2802)
    inherits = _inherits_base(source)
    inherit_note = (" (inherits a base contract; may be provided there)"
                    if inherits else "")

    # ERC-165 supportsInterface is mandatory for ERC-721 discovery.
    has_supports = _fn_present(source, "supportsInterface")
    checks.append(ErcComplianceCheck(
        checkId="ERC721-ERC165-01",
        ercStandard="ERC-721",
        requirement="ERC-721 MUST implement ERC-165 supportsInterface(bytes4)",
        contract=contract,
        function="supportsInterface",
        status="pass" if has_supports else ("warning" if inherits else "fail"),
        detail="supportsInterface found" if has_supports
               else "No ERC-165 supportsInterface, so wallets/marketplaces "
                    "cannot detect ERC-721 support" + inherit_note,
        # `status` softened `fail` to `warning` for an inheriting contract while
        # `severity` kept keying off `has_supports` alone, so `MochiNFT` — which
        # gets ERC-165 through `ERC721Enumerable`'s standard OpenZeppelin chain
        # — still emitted MEDIUM. A medium "missing supportsInterface" on a
        # contract that plainly has it via inheritance is the kind of finding
        # that costs credibility on the whole ERC-compliance section if it
        # reaches a client report. Severity follows status. (#3566)
        severity="" if has_supports or inherits else "medium",
    ))

    # safeTransferFrom MUST invoke the onERC721Received receiver hook.
    if re.search(r"\bsafeTransferFrom\b", source):
        has_hook = bool(re.search(
            r"\bonERC721Received\b|_checkOnERC721Received", source,
        ))
        checks.append(ErcComplianceCheck(
            checkId="ERC721-RECEIVER-01",
            ercStandard="ERC-721",
            requirement="safeTransferFrom MUST call onERC721Received on contract recipients",
            contract=contract,
            function="safeTransferFrom",
            status="pass" if has_hook else "warning",
            detail="onERC721Received receiver-hook check found" if has_hook
                   else "No onERC721Received receiver-hook, so tokens may lock "
                        "in non-aware contracts (may be in parent)",
            severity="" if has_hook or inherits else "medium",
        ))

    return checks


def _inherits_base(source: str) -> bool:
    """True if any contract in the source declares an inheritance (``is``) clause.

    Per-file analysis can't resolve base contracts, so ``contract Foo is ERC721``
    means the required selectors/events may simply be inherited (the common
    OpenZeppelin case) rather than genuinely absent. (#1814)

    But inheriting *only* non-interface mixins (Ownable/Pausable/AccessControl/…)
    cannot supply a token's selectors/events, so those must not excuse an absent
    interface — otherwise ``contract T is Ownable`` with no transfer/Transfer is
    falsely reported conformant. We therefore require at least one base that is
    not a known mixin (a base that *could* be the standard's implementation).
    """
    return any(not _is_mixin_base(b) for b in _base_names(source))


# OZ (and common) mixins that add roles/guards/upgradeability but never provide
# a token's ERC-20/721/1155 selectors or events. The ``Upgradeable`` suffix is
# stripped before lookup so the upgradeable variants match too.
_KNOWN_MIXIN_BASES = frozenset({
    "ownable", "ownable2step", "pausable", "accesscontrol",
    "accesscontrolenumerable", "accesscontroldefaultadminrules",
    "reentrancyguard", "reentrancyguardtransient", "context", "initializable",
    "uupsupgradeable", "erc1967upgrade", "multicall", "multicallable",
    "eip712", "nonces", "erc2771context", "erc165", "erc165storage",
    "votes", "timelockcontroller", "pullpayment", "escrow",
})


def _is_mixin_base(name: str) -> bool:
    # Check BOTH forms: stripping "upgradeable" first turned "UUPSUpgradeable"
    # into "uups", which is not in the set (the set holds the un-stripped
    # "uupsupgradeable"), so that entry was dead and a UUPS-only contract was
    # treated as inheriting a real interface base — excusing every missing
    # selector and reporting it fully conformant. (#2667)
    n = name.lower()
    return n in _KNOWN_MIXIN_BASES or n.removesuffix("upgradeable") in _KNOWN_MIXIN_BASES


def _defines_contract(source: str) -> bool:
    """True when the file defines an implementation (not only interfaces). (#2805)"""
    return bool(re.search(r"\b(?:abstract\s+)?contract\s+\w+", source))


def _base_names(source: str) -> list[str]:
    """Extract the inherited base names from every ``X is …`` clause
    (constructor args stripped, ``A.B`` reduced to ``B``).

    Matches ``interface``/``library`` as well as ``contract``: keying on the
    ``contract`` keyword alone meant OpenZeppelin's own ``interface IERC721 is
    IERC165`` registered no base at all, so the canonical reference interface
    for the standard was reported non-conformant with a missing
    ``supportsInterface``. (#2805)
    """
    names: list[str] = []
    for m in re.finditer(
        r"\b(?:contract|interface|library)\s+\w+\s+is\b([^{;]*)\{", source
    ):
        clause = re.sub(r"\([^)]*\)", "", m.group(1))  # drop constructor args
        for part in clause.split(","):
            part = part.strip()
            if not part:
                continue
            ident = part.split()[0].split(".")[-1]
            if ident:
                names.append(ident)
    return names


def build_erc_conformance(
    standard: str, source: str, contract: str,
) -> ErcConformance | None:
    """Compute the interface/selector/event conformance diff for a standard.

    Returns ``None`` when no sound diff can be produced — the standard has no
    canonical interface spec (ERC-4337), or the file merely *references* the
    standard without implementing any of it. Callers must record that as
    "not checked" rather than treat the absent record as clean. (#3233)
    """
    spec = _INTERFACE_SPEC.get(standard)
    if spec is None:
        return None
    functions, events = spec

    # A file that declares none of the standard's anchor selectors and inherits
    # no base that could supply them is a consumer, not an implementation —
    # every required selector would be reported "missing". (#3233)
    anchors = _INTERFACE_ANCHORS.get(standard, ())
    if (
        anchors
        and not any(_fn_present(source, a) for a in anchors)
        and not _inherits_base(source)
    ):
        return None

    missing_selectors = [fn for fn in functions if not _fn_present(source, fn)]
    missing_events = [ev for ev in events if not _event_present(source, ev)]

    deviations: list[str] = []
    if standard == "ERC-20":
        for fn in _ERC20_BOOL_FUNCTIONS:
            if _fn_declared(source, fn) and not _fn_returns_bool(source, fn):
                deviations.append(f"{fn} does not return bool (USDT-style)")
    elif standard == "ERC-721" and _defines_contract(source):
        # Only assertable against an implementation: an interface file declares
        # `safeTransferFrom` with no body at all, so "does not call
        # onERC721Received" is vacuously true of every canonical interface —
        # including OpenZeppelin's own IERC721. (#2805)
        if re.search(r"\bsafeTransferFrom\b", source) and not re.search(
            r"\bonERC721Received\b|_checkOnERC721Received", source,
        ):
            deviations.append(
                "safeTransferFrom does not call onERC721Received receiver hook"
            )

    # A base contract (e.g. `is ERC721`) likely provides the absent selectors/
    # events; per-file analysis can't resolve inheritance, so don't assert
    # non-conformance from their absence alone (the false-positive OpenZeppelin
    # case). Only behavioural deviations in code actually present here are
    # load-bearing when the contract inherits. (#1814)
    if _inherits_base(source) and (missing_selectors or missing_events):
        return ErcConformance(
            ercStandard=standard,
            contract=contract,
            conformant=not deviations,
            missingSelectors=[],
            missingEvents=[],
            deviations=deviations,
            detail=(
                "inherits base contract(s); missing selectors/events likely "
                "provided by an unresolved base. "
                + ("behavioural deviations detected in overriding code"
                   if deviations else
                   "no behavioural deviations in overriding code")
            ),
        )

    conformant = not (missing_selectors or missing_events or deviations)
    return ErcConformance(
        ercStandard=standard,
        contract=contract,
        conformant=conformant,
        missingSelectors=missing_selectors,
        missingEvents=missing_events,
        deviations=deviations,
        detail="interface, selectors and events conform" if conformant
               else "selector/event/behaviour deviations detected",
    )


def unchecked_conformance(
    standard: str, source: str, contract: str,
) -> ErcComplianceCheck:
    """The explicit "conformance not established" record for a detected standard.

    ``ercConformance[]`` carries no status field, so a standard with no diff
    used to leave *nothing* behind — indistinguishable from a standard that was
    checked and found conformant. Emit a `not-applicable` check (which counts
    towards neither pass, fail nor warning) naming the standard and the reason,
    so an unchecked interface is a recorded decision. (#3233)
    """
    reason = _NO_INTERFACE_SPEC_REASON.get(standard)
    if reason is None:
        anchors = _INTERFACE_ANCHORS.get(standard, ())
        reason = (
            "file references the standard but declares none of its "
            f"selectors ({', '.join(anchors)}) and inherits no base that could "
            "provide them. This is likely a consumer, not an implementation"
        )
    return ErcComplianceCheck(
        checkId="ERC-CONFORMANCE-UNCHECKED",
        ercStandard=standard,
        requirement="Interface conformance (selectors + events) SHOULD be "
                    "diffed against the canonical spec",
        contract=contract,
        function="(interface)",
        status="not-applicable",
        detail=f"no ercConformance record produced for {standard}: {reason}",
    )


_CHECK_DISPATCHERS: dict[str, Callable[..., list]] = {
    "ERC-20": _check_erc20_conformance,
    "ERC-721": _check_erc721_conformance,
    "ERC-4626": _check_erc4626_rounding,
    "ERC-2612": _check_erc2612_replay,
    "ERC-4337": _check_erc4337_validation,
    "ERC-1155": _check_erc1155_batch,
}


# ── Orchestrator ────────────────────────────────────────────────────────

def _fingerprint_ercs(fingerprint: dict) -> list[str]:
    """The ``ercsDetected`` list of fingerprint.json, normalised to our names.

    fingerprint.json spells the standards both ways in practice ("ERC-4626" and
    "ERC4626"), so compare on the hyphen-less form. ``or []`` — an explicit
    ``null`` is not covered by ``get()``'s default.
    """
    out: list[str] = []
    known = {s.replace("-", "").upper(): s for s in _ERC_PATTERNS}
    for raw in ((fingerprint or {}).get("ercsDetected") or []):
        std = known.get(str(raw).replace("-", "").upper())
        if std and std not in out:
            out.append(std)
    return out


def _write_artefact(
    output_dir: Path | None, result: ErcComplianceMatrix,
) -> None:
    """Write ``erc-compliance.json`` under ``output_dir``.

    The full artefact JSON used to go through ``save_raw``, the helper for raw
    *external-tool* output — so `output_dir` produced only
    ``raw/erc-compliance.txt`` and the documented
    ``p1_fingerprinting/erc-compliance.json`` was never written by this
    function. Every caller other than the MCP wrapper (which writes the JSON
    itself) got no artefact at all, and each MCP run duplicated the payload on
    disk under two names. Write the documented path, as the other artefact
    producers do. (#3239)
    """
    if output_dir is None:
        return
    import json
    out = output_dir / "erc-compliance.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result.to_dict(), indent=2) + "\n")


def _scope_paths(scope: dict, key: str) -> list[str]:
    """The non-empty ``inScope``/``outOfScope`` entries of scope.json.

    ``or []`` — an explicit ``null`` in scope.json is not covered by ``get()``'s
    default.
    """
    return [str(x) for x in ((scope or {}).get(key) or []) if x]


def run_erc_compliance(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
) -> ErcComplianceMatrix:
    """Scan source files for ERC compliance issues.

    ``scope`` narrows the file set to the engagement's declared
    ``inScope``/``outOfScope``, and ``fingerprint``'s ``ercsDetected`` is
    reconciled against what this scan localised. Both were accepted and never
    read: the MCP wrapper loaded scope.json and fingerprint.json on every call
    only to discard them, so this was the one p1 module that reported ERC
    deviations against explicitly out-of-scope contracts. (#3235)

    Returns an :class:`ErcComplianceMatrix` with per-check results.
    """
    _log("starting ERC compliance scan")

    # Collect Solidity files (scope + test/mock exclusions are the shared
    # selector's job now — see below)
    sol_files: list[Path] = []
    excluded = 0
    out_of_scope = 0
    # `rglob` yields directory-entry order, which is not stable across
    # filesystems or re-clones, so two runs over identical sources emitted
    # `checks`/`ercConformance` in different orders — a spurious diff in the
    # compared artefact and in any downstream reaudit-delta/report diff. Sort,
    # as the sibling p1 modules do. (#3237)
    # Use the SHARED selector rather than a private test/mock heuristic. The
    # private one matched `lib` at any depth, so `contracts/lib/*.sol` — the
    # target's OWN libraries, and on Connext where the ERC-20 handling actually
    # lives (`LibERC20.wrapCall` is a hand-rolled SafeERC20) — was dropped as
    # "test/mock/script". That is the same nested-`lib` misclassification #3306
    # fixed for `sol_scope`; this producer simply had its own copy. (#3308)
    from audit_core.sol_scope import select_sol_sources

    selection = select_sol_sources(repo, scope if isinstance(scope, dict) else None)
    for reason in selection.excluded.values():
        if "scope" in reason:
            out_of_scope += 1
        else:
            excluded += 1

    # Iterate the selector's own file list. This used to walk only the first of
    # `src`/`contracts`/… that held any `.sol` and intersect it with the
    # selection, so a repo with a one-file `src/` beside the real
    # `contracts/Token.sol` scanned 1 file, reported `no-standard-surface`, and
    # never counted the dropped token as excluded: the selector had kept it and
    # the walk silently threw it away.
    for sol in sorted(repo / rel for rel in selection.files):
        # A bare `Test` *prefix* is not a test-file convention: it dropped
        # in-scope production contracts — `TestnetUSDC.sol`, `TestableVault.sol`
        # — from the scan entirely, and silently, since an excluded file never
        # reached the `scanned N files` count either. Match the real
        # conventions instead; test *directories* are handled by the `parts`
        # filter above. The exclusions are now counted into `notes` so a
        # dropped file is a recorded decision, not an invisible one. (#3121)
        if sol.name.endswith((".t.sol", ".test.sol")) or sol.stem.endswith("Test"):
            excluded += 1
            continue
        sol_files.append(sol)

    if not sol_files:
        # "no source files" and "every source file was excluded as a test" are
        # different answers to an auditor — say which one this is. (#3121)
        note = "no Solidity source files found"
        reasons = []
        if excluded:
            reasons.append(f"{excluded} test/mock/script file(s) excluded")
        if out_of_scope:                                          # (#3235)
            reasons.append(f"{out_of_scope} file(s) excluded by scope.json")
        if reasons:
            note += " (" + ", ".join(reasons) + ")"
        _log(note)
        # `coverage` must be set on this path too: an early return with the
        # default "checked" says the scan looked and found no standards, which
        # is the opposite of what happened. (#3308)
        result = ErcComplianceMatrix(
            coverage="nothing-scanned",
            excludedFiles=dict(sorted(selection.excluded.items())[:200]),
            notes=note,
        )
        _write_artefact(output_dir, result)                       # (#3239)
        return result

    _log(f"scanning {len(sol_files)} files")

    all_standards: set[str] = set()
    all_checks: list[ErcComplianceCheck] = []
    all_conformance: list[ErcConformance] = []

    for sol in sol_files:
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue

        contract_name = sol.stem
        # The checks match body text (`_fn_bodies`, the round-up idioms, the
        # inflation-mitigation names), and they were handed the RAW file while
        # detection already stripped comments (#3566). A doc comment saying
        # "never use Math.Rounding.Ceil here" on a Floor-rounding
        # `convertToShares` was reported as a high-severity round-up failure,
        # and a `// TODO: add virtual shares` passed the inflation check.
        # String literals stay: the EIP-712 typehash check reads them.
        code = strip_noncode(text, strings=False)
        standards = detect_standards(text)
        all_standards.update(standards)

        for std in standards:
            checker = _CHECK_DISPATCHERS.get(std)
            # A caller of the standard is not a candidate for its compliance
            # checks — detection stays loose on purpose (#3233), the CHECKS do
            # not. (#3566)
            if checker and implements_standard(std, text):
                checks = checker(code, contract_name)
                all_checks.extend(checks)

            conformance = build_erc_conformance(std, code, contract_name)
            if conformance is not None:
                all_conformance.append(conformance)
            else:
                # An absent ercConformance record is indistinguishable from a
                # conformant one; say explicitly that nothing was diffed. (#3233)
                all_checks.append(
                    unchecked_conformance(std, text, contract_name)
                )

    pass_count = sum(1 for c in all_checks if c.status == "pass")
    fail_count = sum(1 for c in all_checks if c.status == "fail")
    warn_count = sum(1 for c in all_checks if c.status == "warning")

    # Standards p1 fingerprinting reported that this scan never localised to an
    # in-scope file — a coverage gap (an out-of-scope path, an unparsed layout),
    # not a clean result. (#3235)
    unlocalised = sorted(
        std for std in _fingerprint_ercs(fingerprint) if std not in all_standards
    )

    notes = (
        f"scanned {len(sol_files)} files, {len(all_standards)} standards detected"
        + (f", {excluded} test/mock/script file(s) excluded" if excluded else "")
        + (f", {out_of_scope} file(s) excluded by scope.json"
           if out_of_scope else "")
    )
    if unlocalised:
        notes += (
            "; DISAGREEMENT: fingerprint reports " + ", ".join(unlocalised)
            + " but no scanned file was identified as implementing "
            + ("them" if len(unlocalised) > 1 else "it")
            + ". Two producers disagree about whether this target implements the "
            "standard; neither has been believed. See coverage/"
            "fingerprintDisagreement"
        )
    notes += ("; docCoverage (doc-to-code drift, 1B.3) deferred pending "
              "doc/NatSpec parsing (see #916)")

    # A fingerprint/scanner disagreement is a first-class verdict, not prose.
    # `detectedStandards: 0` covered three different situations — nothing was
    # scanned, nothing implements a standard, and "the fingerprint says ERC-20
    # but I could not find it" — and serialised them identically. (#3308)
    if not sol_files:
        coverage = "nothing-scanned"
    elif unlocalised:
        coverage = "disagreement"
    elif all_standards:
        coverage = "checked"
    else:
        coverage = "no-standard-surface"

    result = ErcComplianceMatrix(
        detectedStandards=sorted(all_standards),
        checks=all_checks,
        ercConformance=all_conformance,
        passCount=pass_count,
        failCount=fail_count,
        warningCount=warn_count,
        coverage=coverage,
        fingerprintDisagreement=list(unlocalised),
        excludedFiles=dict(sorted(selection.excluded.items())[:200]),
        notes=notes,
    )

    _write_artefact(output_dir, result)

    _log(f"done: {pass_count} pass, {fail_count} fail, {warn_count} warning")
    return result
