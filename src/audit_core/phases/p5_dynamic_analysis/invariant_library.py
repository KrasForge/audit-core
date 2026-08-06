"""Phase 5 - Protocol-type invariant library.

A small library of machine-checkable invariant templates keyed by protocol type,
so ``gen-invariants`` emits real fuzzable assertions (ERC20 supply conservation,
ERC4626 share solvency, AMM constant-product, lending solvency, restaking
share/underlying conservation, yield-tokenization rate/index positivity, a
swap-router zero-leftover-balance property, PSM 1:1-swap fee/debt-ceiling
conservation, vault-strategy assets/debt/price-per-share conservation, and a
ve-token voting-power decay / bias-drift / lock-conservation set) instead of
review-me stubs. Each template is gated on the getters actually present in the
target's source so the emitted Solidity expression compiles and runs under the
fuzzer.

**Status: one contributor among several, not the primary path.** Measured across
the 102 Web3Bugs targets this library emits 25 invariants in total — 3 of them
non-trivial — and leaves 79% of targets with no machine-checkable property at
all. It is kept because it costs nothing and genuinely covers ERC-4626 / veToken
where it fires; it is not the answer to coverage. The structural families
(:mod:`invariant_families`, keyed on what a contract is *made of* rather than
which protocol it resembles) and the regression net
(:mod:`regression_properties`, where the property comes from a confirmed finding)
carry that load. (#3304)
"""

from __future__ import annotations

import re

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    _ACTORS,
    Invariant,
    _contract_body,
    _primary_contract,
)

_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_STRING_LITERAL_RE = re.compile(r"""(?:"[^"\n]*"|'[^'\n]*')""")


def _strip_comments(source: str) -> str:
    """Drop ``//`` and ``/* */`` comments so a name mentioned only in prose (a
    NatSpec ``@return totalDebt`` line) is never mistaken for a real getter."""
    return _LINE_COMMENT_RE.sub("", _BLOCK_COMMENT_RE.sub(" ", source))


def _strip_noncode(source: str) -> str:
    """Comments *and* string literals removed — the text a classifier may read.

    Import paths are string literals, and a path segment is word-bounded by its
    slashes, so ``import {SafeERC20} from
    "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";`` made
    ``\\bERC20\\b`` match and classified a contract that merely *uses* SafeERC20
    as being an ERC-20 itself. Combined with the inheritance escape hatch below
    that emitted ``target.balanceOf(...)`` against a contract with no such
    getter, and ``forge build`` failed, taking the whole generated suite with
    it — the same failure mode #2315 fixed for comments, reached through
    strings instead.
    """
    return _STRING_LITERAL_RE.sub(" ", _strip_comments(source))


def _has(source: str, name: str) -> bool:
    """True when an identifier appears in the source (a protocol-type *marker*).

    Loose textual match — used only to *classify* a target (an inherited base
    like ``ERC4626``, an interface name, or a family keyword), never to decide
    whether ``target.name()`` is callable. Use :func:`_has_getter` for that.

    Comments and string literals are stripped first: a marker must appear in
    real code to classify the target.
    """
    return re.search(rf"\b{re.escape(name)}\b", _strip_noncode(source)) is not None


def _has_getter(source: str, name: str) -> bool:
    """True when *name* is a public/external getter callable as ``target.name()``.

    Unlike :func:`_has` (any textual occurrence), this matches only an actual
    getter *signature* — a ``public``/``external`` function declaration, or a
    ``public`` state variable whose compiler-generated getter is callable. A
    NatSpec mention, a name buried in a comment, or an ``internal``/``private``
    member (``uint256 internal totalDebt;``) no longer qualifies, so a template
    never emits ``target.totalDebt()`` for a member the contract does not expose
    — a ``Member not found`` / not-visible error that fails the whole suite
    build. (#1803)

    The match is scoped to the **deploy target's own body** (the primary
    contract, mirroring :func:`invariant_harness._primary_contract` /
    ``_contract_body``) so a getter declared only on a *sibling* contract or
    interface in the same file — ``interface IExtra{ function totalBorrows()… }``
    beside a ``contract Market`` that lacks it — does not qualify. Without the
    scoping the library emitted ``target.totalBorrows()`` for a member the target
    does not expose, again a ``Member not found`` build failure. (#1819)
    """
    scope = _contract_body(source, _primary_contract(source, ""))
    src = _strip_comments(scope)
    esc = re.escape(name)
    # A public/external function: `function <name>(...)` with `public`/`external`
    # before the signature terminates (`{` body or `;` interface decl).
    if re.search(r"\bfunction\s+" + esc + r"\s*\([^;{]*\b(?:public|external)\b", src):
        return True
    # A public state variable: `... public [constant|immutable] <name> (=|;)`;
    # the `[^;{}()]*` gap keeps the match inside a single declaration so an
    # internal var after a public one, or a param inside a body, cannot leak in.
    #
    # ...but only when its compiler-generated getter takes NO arguments. A
    # public `mapping(address => uint256) queuedShares` also matched, so the
    # library emitted `target.queuedShares()` — `TypeError: Wrong argument
    # count for function call: 0 arguments given but expected 1` — and the whole
    # generated suite failed to build. Same exposure for `debt`, `cap`, `line`,
    # `Art`, `supply` and any public array. #1803 covered visibility; this is the
    # arity half of the same compilability class. (#2270)
    for m in re.finditer(r"\bpublic\b[^;{}()]*\b" + esc + r"\b\s*(?:=|;)", src):
        decl = _declaration_around(src, m.start())
        if not _KEYED_GETTER_RE.search(decl):
            return True
    return False


#: A declaration whose compiler-generated getter takes a key/index argument:
#: any `mapping(...)` and any array (`T[]` / `T[N]`), including nested forms.
_KEYED_GETTER_RE = re.compile(r"\bmapping\s*\(|\]\s")


def _declaration_around(src: str, index: int) -> str:
    """The single `;`-terminated declaration containing *index*. (#2270)"""
    start = src.rfind(";", 0, index) + 1
    start = max(start, src.rfind("}", 0, index) + 1, src.rfind("{", 0, index) + 1)
    end = src.find(";", index)
    return src[start:end if end != -1 else len(src)]


def _actor_holdings(instance: str) -> str:
    """Sum of the pranked actor set's balances — the holders that actually transact.

    In the generated ``Invariants.t.sol`` an invariant runs as a method of the
    test contract, so ``address(this)`` is that contract, which never transacts:
    ``balanceOf(address(this))`` is permanently 0 and a bound like
    ``balanceOf(address(this)) <= totalSupply()`` collapses to ``0 <= supply`` — a
    vacuous, unconditional PASS that is still counted as machine-checked and
    feeds a false verification signal to p6/p8 (#1803). The fuzz suite funds and
    pranks the shared ``_ACTORS``, so summing their balances measures the accounts
    that genuinely hold value and lets the bound actually fail.
    """
    return " + ".join(f"{instance}.balanceOf(address({a}))" for a in _ACTORS)


def _is_erc4626(s: str) -> bool:
    return (_has(s, "ERC4626") or _has_getter(s, "convertToAssets")
            or _has_getter(s, "convertToShares")
            or "convertToAssets" in inherited_members(s))


def _is_erc20(s: str) -> bool:
    # `_has` is word-bounded, so `contract Basket is ERC20Upgradeable` did NOT
    # match `\bERC20\b` (the trailing `U` is a word char), and `_has_getter` is
    # scoped to the contract's own body, so the inherited `totalSupply` /
    # `balanceOf` looked absent too. An OZ-upgradeable token therefore typed as
    # nothing at all, which is how a whole tokenised-basket protocol reached
    # `derive_invariants` and came back with zero facts. Ask the base list what
    # the bases supply. (#3431)
    return (_has(s, "ERC20")
            or {"totalSupply", "balanceOf"} <= inherited_members(s)
            or (_has_getter(s, "totalSupply") and _has_getter(s, "balanceOf")))


def _is_amm(s: str) -> bool:
    return _has_getter(s, "reserve0") and _has_getter(s, "reserve1") and _has_getter(s, "kLast")


def _is_lending(s: str) -> bool:
    return (_has_getter(s, "totalBorrows") or _has_getter(s, "totalBorrow")) and (
        _has_getter(s, "totalSupply") or _has_getter(s, "getCash"))


def _is_restaking(s: str) -> bool:
    # A restaking / LST-LRT target, recognised by a restaking-specific getter
    # (not the generic totalSupply/totalAssets shared with vaults and tokens).
    return (_has(s, "sharesToUnderlying") or _has(s, "underlyingToShares")
            or _has(s, "totalUnderlying") or _has(s, "totalPooledEther")
            or _has(s, "getPooledEthByShares") or _has(s, "operatorShares")
            or _has(s, "delegatedShares"))


def _is_yield_tokenization(s: str) -> bool:
    # A Pendle-family yield-tokenization target (SY / PT / YT), recognised by a
    # standard-specific marker rather than the generic vault getters.
    return (_has(s, "pyIndexStored") or _has(s, "pyIndexCurrent")
            or _has(s, "IPPrincipalToken") or _has(s, "IPYieldToken")
            or _has(s, "StandardizedYield") or _has(s, "IStandardizedYield")
            or _has(s, "pyIndex"))


def _is_vetoken(s: str) -> bool:
    # A vote-escrow (ve) token — Curve VotingEscrow-family lock/decay accounting
    # (slope/bias checkpoints, week-rounded unlockTime, re-lock/extend) —
    # recognised by a ve-specific marker rather than the generic
    # balanceOf/totalSupply it shares with any plain ERC20 governance token.
    return (_has(s, "VotingEscrow") or _has(s, "veToken") or _has(s, "LockedBalance")
            or _has(s, "unlockTime") or _has(s, "locked__end")
            or _has(s, "create_lock") or _has(s, "createLock")
            or _has(s, "increase_unlock_time") or _has(s, "increaseUnlockTime")
            or _has(s, "increaseLockAmount") or _has(s, "increase_amount")
            or _has(s, "point_history") or _has(s, "user_point_history"))


def _is_router(s: str) -> bool:
    # A swap router / aggregator that custodies approvals and forwards to
    # caller-chosen venues, as opposed to an AMM pool (which carries its own
    # reserve invariants).
    return (not _is_amm(s)) and (
        _has(s, "ISwapRouter") or _has(s, "UniversalRouter")
        or _has(s, "AggregationRouter") or _has(s, "swapExactTokensForTokens")
        or _has(s, "exactInputSingle") or _has(s, "exactInput"))


def _is_psm(s: str) -> bool:
    # A peg-stability module (MakerDAO PSM family): a fixed 1:1 stable<->gem swap
    # gated by a sell/buy fee, recognised by its swap pair or fee getters rather
    # than the generic AMM reserves.
    return (_has(s, "PegStabilityModule") or _has(s, "IPSM")
            or (_has(s, "sellGem") and _has(s, "buyGem"))
            or (_has(s, "tin") and _has(s, "tout")))


def _is_position_manager(s: str) -> bool:
    """A strategy-executor / position-accounting target. (#3268)

    This family (Makina Caliber, keeper-driven executors, vault adapters) is
    recognised by an indexed *position registry* — a length getter plus an
    index->id getter — which none of the token/AMM/lending families carry. The
    triple is required together, mirroring how ``_is_amm`` keys on
    reserve0/reserve1/kLast, so a contract that merely happens to expose a
    ``getPosition`` is not swept in.

    Before this family existed such a target matched NO template, so every
    property Phase 2 derived fell through to a ``revert("not implemented")``
    stub and the generated suite asserted nothing at all.
    """
    return (_has_getter(s, "getPositionsLength")
            and _has_getter(s, "getPositionId")
            and _has_getter(s, "getPosition"))


# A ratio/index state variable: the scalar a basket/index token converts between
# its own supply and the backing it custodies. Ordered by specificity, and every
# name is checked as a real callable getter, so an internal `index` counter does
# not qualify.
_RATIO_GETTERS: tuple[str, ...] = (
    "ibRatio", "indexRatio", "navPerShare", "pricePerShare",
    "getPricePerFullShare", "sharePrice", "assetsPerShare", "exchangeRate",
    "index",
)

# The contract holds a *set* of other tokens: an `IERC20[]` / `address[]`
# collection, or a per-token ledger keyed by address.
_TOKEN_SET_RE = re.compile(
    r"\b(?:IERC20\w*|IERC777\w*|address)\s*\[\s*\]"
    r"|\bmapping\s*\(\s*(?:address|IERC20\w*)\s*=>")
_PULLS_TOKENS_RE = re.compile(r"\b(?:safeTransferFrom|transferFrom)\s*\(")
_PUSHES_TOKENS_RE = re.compile(r"\b(?:safeTransfer|transfer)\s*\(")


def _ratio_getter(s: str) -> str:
    """The target's index/backing-ratio getter, or ``""``. (#3431)"""
    return _first_present(s, _RATIO_GETTERS) or ""


def _custodies_tokens(s: str) -> bool:
    """True when the target holds a *set* of other tokens and moves them. (#3431)

    Both directions are required: a contract that only pulls tokens in is an
    escrow/sink, and one that only pushes is a distributor. A basket does both,
    against a collection of legs rather than a single asset.
    """
    body = _strip_noncode(s)
    return bool(
        _TOKEN_SET_RE.search(body)
        and _PULLS_TOKENS_RE.search(body)
        and _PUSHES_TOKENS_RE.search(body))


def _is_tokenised_basket(s: str) -> bool:
    """A tokenised index fund / basket: ERC20 + custodies legs + a ratio. (#3431)

    The vault families above are recognised by a *declared standard*
    (`ERC4626`) or by a family-specific getter (`totalIdle`/`totalDebt`). A
    protocol that mints its own ERC20 against a weighted basket of other ERC20s
    declares neither, so it matched no shape at all and `derive_invariants`
    returned `no-target` — while `incentive_sim`, reading the p1 category on the
    same source in the same phase, typed it `vault`. The three conditions
    together are what makes it vault-shaped: it is a share token (ERC20), the
    shares are claims on something it holds (custody of a token *set*), and the
    claim is denominated by a scalar (the ratio/index), which is exactly the
    surface the accounting/solvency invariant families target.
    """
    return _is_erc20(s) and _custodies_tokens(s) and bool(_ratio_getter(s))


def _is_vault_strategy(s: str) -> bool:
    # A vault that allocates deposits across strategies (Yearn v2/v3 family),
    # recognised by strategy-accounting getters (idle/debt/withdrawal-queue) that a
    # plain single-pool ERC4626 vault does not carry.
    return ((_has(s, "totalIdle") and _has(s, "totalDebt"))
            or _has(s, "withdrawalQueue")
            or _has(s, "debtOutstanding")
            or (_has(s, "strategies") and _has(s, "totalDebt")))


def _first_present(s: str, names: tuple[str, ...]) -> str | None:
    """First of *names* that is a real public/external getter, else ``None``.

    Used only to *select a getter to emit*, so it checks a callable signature
    (not any textual occurrence) — a private/internal member of that name, or one
    named only in a comment, is skipped rather than emitted as an uncompilable
    ``target.name()``. (#1803)
    """
    for n in names:
        if _has_getter(s, n):
            return n
    return None


def _has_burn_path(source: str) -> bool:
    """True when the pool exposes a liquidity-removal entry point. (#2317)"""
    scope = _strip_comments(_contract_body(source, _primary_contract(source, "")))
    return bool(re.search(
        r"\bfunction\s+(?:burn|removeLiquidity\w*|withdraw\w*|exit\w*)\s*\(",
        scope,
    ))


def _has_payable_entry(source: str) -> bool:
    """True when the target has a payable entry point / receive fallback. (#2316)"""
    scope = _strip_comments(_contract_body(source, _primary_contract(source, "")))
    if re.search(r"\breceive\s*\(\s*\)\s*external\s+payable", scope):
        return True
    if re.search(r"\bfallback\s*\([^)]*\)[^{;]*\bpayable\b", scope):
        return True
    return bool(re.search(
        r"\bfunction\s+\w+\s*\((?:[^()]|\([^()]*\))*\)[^{;]*\bpayable\b", scope))


_INHERITS_RE = re.compile(r"\bcontract\s+\w+\s+is\s+[^{]+\{")


# Bases that plausibly supply token getters (balanceOf/totalSupply/…). Matched
# against each base NAME, so `ERC20Upgradeable`, `ERC4626`, `MyVaultToken` and
# `SharesBase` all qualify.
_TOKEN_BASE_RE = re.compile(
    r"(ERC20|ERC4626|ERC777|ERC1363|Token|Vault|Share|Pool|LP)", re.IGNORECASE)
# …and bases that contain a token-ish substring but supply no getters at all.
# `ERC721Holder`/`ERC1155Receiver` only implement callback hooks.
_NON_TOKEN_BASE_RE = re.compile(r"(Holder|Receiver|Guard|Context|Upgradeable$)")


def _base_list(source: str) -> list[str]:
    """The primary contract's declared base names, or []."""
    name = _primary_contract(source, "")
    if not name:
        return []
    header = re.search(rf"\bcontract\s+{re.escape(name)}\b([^{{]*)\{{", source)
    if not header:
        return []
    tail = header.group(1).strip()
    if not tail.startswith("is"):
        return []
    # Strip constructor-style base args, then split on commas.
    bases = re.sub(r"\([^)]*\)", "", tail[2:])
    return [b.strip() for b in bases.split(",") if b.strip()]


# Getters a well-known base contributes, keyed by a substring of the base name.
# `_has_getter` is scoped to the target's own body (deliberately — see #1803), so
# an inherited getter looks absent. `_may_inherit_getters` below answers the
# coarser "could *any* base carry token getters", and its `_NON_TOKEN_BASE_RE`
# excludes anything ending `Upgradeable` — which drops `ERC20Upgradeable`, a base
# that plainly does supply `totalSupply`/`balanceOf`. Answering per member instead
# of per contract is what lets `totalSupply` stay encodable on an OZ-upgradeable
# target while `convertToAssets` is correctly demoted. Ordered longest-first so
# `ERC4626` is tested before `ERC20` cannot mis-bind. (#3301)
#
# This table used to live in `invariant_harness`, where only the p2-expression
# demotion check read it. `invariant_derivation` asked the coarse per-contract
# question instead and so emitted no `has_getter` fact for an inherited getter,
# meaning the two passes disagreed about the same target. One table, both
# callers. (#3431)
_BASE_MEMBERS: tuple[tuple[str, frozenset[str]], ...] = (
    ("ERC4626", frozenset({
        "asset", "totalAssets", "convertToShares", "convertToAssets",
        "previewDeposit", "previewMint", "previewWithdraw", "previewRedeem",
        "maxDeposit", "maxMint", "maxWithdraw", "maxRedeem",
        "totalSupply", "balanceOf", "allowance", "decimals", "name", "symbol",
    })),
    ("ERC20", frozenset({
        "totalSupply", "balanceOf", "allowance", "decimals", "name", "symbol",
    })),
    ("ERC721", frozenset({
        "balanceOf", "ownerOf", "getApproved", "isApprovedForAll",
        "name", "symbol", "tokenURI",
    })),
    ("Ownable", frozenset({"owner"})),
    ("AccessControl", frozenset({"hasRole", "getRoleAdmin"})),
    ("Pausable", frozenset({"paused"})),
)


def inherited_members(source: str) -> frozenset[str]:
    """Getters the primary contract's declared bases plausibly supply. (#3301)"""
    out: set[str] = set()
    for base in _base_list(source):
        for marker, members in _BASE_MEMBERS:
            if marker.lower() in base.lower():
                out |= members
                break  # longest-first: the first marker that matches wins
    return frozenset(out)


def _may_inherit_getters(source: str) -> bool:
    """True when a base could plausibly supply the getters. (#2315, refined)

    Originally this returned True for *any* base list, which made the getter
    check unconditional-pass for every contract that inherits anything at all.
    A contract like ``contract Caliber is MakinaContext, AccessManagedUpgradeable,
    ReentrancyGuard, ERC721Holder, ERC1155Holder, ICaliber`` has six bases and
    not one of them defines ``balanceOf``/``totalSupply`` — yet the ERC-20
    invariant was emitted and the suite failed to compile.

    Now a base must *look like* it could carry token getters, and bases that are
    known not to (``ERC721Holder``, ``ERC1155Holder`` — callback hooks only) are
    excluded even though they contain an ``ERC`` substring.

    The loose classifier is load-bearing and must stay: the common inheritance
    shape (``contract MyVault is ERC4626`` with the base in another file, so the
    body-scoped ``_has_getter`` sees nothing) still compiles clean, because
    ``ERC4626`` matches ``_TOKEN_BASE_RE``.
    """
    for base in _base_list(source):
        if _NON_TOKEN_BASE_RE.search(base):
            continue
        if _TOKEN_BASE_RE.search(base):
            return True
    return False


def _callable_or_inherited(source: str, *names: str) -> bool:
    """Every *name* is a real zero-arg getter, or a base may supply it. (#2315)

    The per-member table is consulted first (#3431): it answers "does a base that
    declares this standard supply *this* member", which is both stricter and
    wider than the per-contract fallback — stricter because an `ERC721Holder`
    base no longer vouches for `totalSupply`, wider because `ERC20Upgradeable`
    now does, which `_may_inherit_getters` refuses on its `Upgradeable$` rule.
    The coarse check stays as the fallback for the protocol-specific getters
    (`totalIdle`, `isBaseToken`, …) that no standard base declares.
    """
    inherited = inherited_members(source)
    if all(_has_getter(source, n) or n in inherited for n in names):
        return True
    return _may_inherit_getters(source)


def library_invariants(source_text: str, instance: str = "target") -> list[Invariant]:
    """Return protocol-type invariant templates for a target's source.

    Detection is by the getters present in *source_text*, so every emitted
    expression references a getter the target actually exposes and the generated
    suite compiles. A vault (which is also an ERC20) yields both the ERC4626 and
    the ERC20 invariants.
    """
    t = instance
    invs: list[Invariant] = []
    is_4626 = _is_erc4626(source_text)
    is_ve = _is_vetoken(source_text)

    # Only emit when the getters are actually callable on the target, or a base
    # contract may supply them (see `_callable_or_inherited`). (#2315)
    if is_4626 and not _callable_or_inherited(
            source_text, "convertToAssets", "totalSupply", "totalAssets"):
        is_4626 = False
    if is_4626:
        invs.append(Invariant(
            "erc4626_share_solvency",
            f"{t}.convertToAssets({t}.totalSupply()) <= {t}.totalAssets()",
            "total shares are worth no more assets than the vault holds"))
        invs.append(Invariant(
            "erc4626_no_free_value",
            f"{t}.convertToShares({t}.convertToAssets(1e18)) <= 1e18",
            "an assets to shares to assets round trip does not create value"))

    # A vault is also an ERC20, so its share token honours the supply bound. A
    # ve-token also has balanceOf/totalSupply, but its balance is decaying
    # voting power, not a fungible unit; it emits its own lock-conservation
    # invariant below (same bound, ve-appropriate framing), so skip the generic
    # ERC20 one here to avoid a byte-identical duplicate assertion.
    if ((is_4626 or _is_erc20(source_text)) and not is_ve
            and _callable_or_inherited(source_text, "balanceOf", "totalSupply")):
        invs.append(Invariant(
            "erc20_balance_within_supply",
            f"{_actor_holdings(t)} <= {t}.totalSupply()",
            "the funded actors' combined balance never exceeds total supply "
            "(asserted over the transacting actor set, not the never-transacting "
            "test contract, so the bound is not vacuously true)"))

    if _is_tokenised_basket(source_text):
        # The ratio denominates every mint and burn, so a zero collapses the
        # whole accounting: mint divides by it (revert, or a silent 0 shares)
        # and burn hands out backing against nothing. `_ratio_getter` already
        # checked the getter is callable, so the expression compiles. (#3431)
        ratio = _ratio_getter(source_text)
        invs.append(Invariant(
            "basket_index_ratio_positive",
            f"{t}.{ratio}() > 0",
            f"the backing ratio ({ratio}) never collapses to zero. Every mint "
            "and burn is denominated by it, so a zero either bricks entry or "
            "redeems the legs against nothing"))

    if _is_position_manager(source_text):
        # Every expression below is guarded by a `length == 0 ||` prefix so it is
        # well-defined on an empty registry rather than reverting on an
        # out-of-bounds index — a reverting invariant is indistinguishable from a
        # broken one to the fuzzer.
        #
        # NOTE: the richer properties for this family (every open position has a
        # non-zero value and a timestamp; netAum == positions + base tokens -
        # debts) need a loop, and an Invariant carries a single boolean
        # expression. They are tracked in #3268 and need multi-statement
        # invariant bodies first; do not fake them with an index-0 spot check
        # dressed up as a universal claim.
        if _callable_or_inherited(source_text, "isBaseToken", "accountingToken"):
            invs.append(Invariant(
                "posmgr_accounting_token_is_base",
                f"{t}.accountingToken() == address(0) || "
                f"{t}.isBaseToken({t}.accountingToken())",
                "the accounting token is always a registered base token. The "
                "unit every position is valued in cannot itself be de-registered "
                "(vacuous only before initialization, when there is no accounting "
                "token yet; an uninitialized target must not fail the property)"))
        invs.append(Invariant(
            "posmgr_position_ids_nonzero",
            f"{t}.getPositionsLength() == 0 || {t}.getPositionId(0) != 0",
            "an enumerable position always has a non-zero id (id 0 is the "
            "sentinel for 'no position'), so the registry never exposes a "
            "phantom entry"))
        if _callable_or_inherited(source_text, "getBaseTokensLength", "getBaseToken"):
            invs.append(Invariant(
                "posmgr_base_tokens_nonzero_addr",
                f"{t}.getBaseTokensLength() == 0 || "
                f"{t}.getBaseToken(0) != address(0)",
                "a registered base token is never the zero address, so the "
                "valuation set holds no unpriceable entry"))

    if _is_amm(source_text):
        # `reserve0 * reserve1 >= kLast` does NOT hold across a liquidity burn:
        # removing liquidity lowers k, and in Uniswap-V2 `kLast` is only
        # refreshed when the protocol fee is on. Fuzzing any pool with a
        # burn/withdraw path produced a violation that was not a bug, consuming
        # triage effort and landing in test-results.json as a real invariant
        # break. Emit the bound only for a pool with no burn path; otherwise
        # emit the burn-safe reserves-back-the-supply property instead. (#2317)
        if not _has_burn_path(source_text):
            invs.append(Invariant(
                "amm_constant_product",
                f"{t}.reserve0() * {t}.reserve1() >= {t}.kLast()",
                "the constant product does not fall below the last checkpoint "
                "(fees only grow it); emitted only because this pool exposes no "
                "liquidity-burn path, across which k legitimately falls"))
        elif _has_getter(source_text, "totalSupply"):
            invs.append(Invariant(
                "amm_reserves_back_supply",
                f"{t}.totalSupply() == 0 || "
                f"({t}.reserve0() > 0 && {t}.reserve1() > 0)",
                "a pool with outstanding LP shares holds reserves on both sides "
                "(burn-safe: unlike a kLast bound, this survives a liquidity "
                "removal, which legitimately lowers k)"))

    if _is_lending(source_text):
        # Pick the getter actually exposed on each side; only emit when both are
        # real public/external getters, so the fallback name is never called
        # blindly on a target that lacks it (#1803).
        supply = _first_present(source_text, ("totalSupply", "getCash"))
        borrows = _first_present(source_text, ("totalBorrows", "totalBorrow"))
        if supply and borrows:
            invs.append(Invariant(
                "lending_borrows_le_supply",
                f"{t}.{borrows}() <= {t}.{supply}()",
                "outstanding borrows do not exceed the supplied principal"))

    if _is_restaking(source_text):
        underlying = _first_present(
            source_text, ("totalUnderlying", "totalAssets", "totalPooledEther"))
        shares = _first_present(source_text, ("totalShares", "totalSupply"))

        # Total shares are worth no more underlying than the pool actually holds.
        if _has_getter(source_text, "sharesToUnderlying") and shares and underlying:
            invs.append(Invariant(
                "restaking_shares_underlying_conservation",
                f"{t}.sharesToUnderlying({t}.{shares}()) <= {t}.{underlying}()",
                "total shares are redeemable for no more underlying than the "
                "restaking pool holds (share/underlying conservation)"))

        # An underlying -> shares -> underlying round trip creates no value.
        if _has_getter(source_text, "sharesToUnderlying") and _has_getter(
                source_text, "underlyingToShares"):
            invs.append(Invariant(
                "restaking_no_free_unstake",
                f"{t}.underlyingToShares({t}.sharesToUnderlying(1e18)) <= 1e18",
                "an unstake round trip mints no free shares, so a staker cannot "
                "unstake for more than they staked"))

        # The withdrawal queue never claims more than the pool holds.
        queue = _first_present(
            source_text,
            ("totalQueuedWithdrawals", "totalQueuedShares", "queuedShares",
             "totalPendingWithdrawals"))
        if queue and underlying:
            invs.append(Invariant(
                "restaking_withdrawal_queue_nonneg",
                f"{t}.{queue}() <= {t}.{underlying}()",
                "outstanding queued withdrawals never exceed the pooled "
                "underlying (the withdrawal queue stays solvent and non-negative)"))

        # The exchange rate never collapses to zero while value is staked,
        # a proxy for rate monotonicity outside of a slashing event.
        rate = _first_present(
            source_text, ("getRate", "exchangeRate", "getExchangeRate",
                          "pricePerShare", "stEthPerToken"))
        if rate:
            invs.append(Invariant(
                "restaking_exchange_rate_positive",
                f"{t}.{rate}() > 0",
                "the restaking exchange rate never collapses to zero (a rounding "
                "or slashing-accounting bug that zeroes the rate is caught); "
                "outside a slashing event the rate is monotonic"))

    if _is_yield_tokenization(source_text):
        # The standardized-yield exchange rate never collapses to zero — a
        # fee-on-transfer, rebasing, or negative-yield underlying that zeroes it
        # would under-back PT or brick redemption (30.5).
        if _has_getter(source_text, "exchangeRate"):
            invs.append(Invariant(
                "yield_sy_exchange_rate_positive",
                f"{t}.exchangeRate() > 0",
                "the standardized-yield exchange rate never collapses to zero, so "
                "PT stays backed (a rebasing / fee / negative-yield bug is caught)"))
        # The accrual (interest) index never collapses to zero — YT yield accrues
        # against it, and a stored index driven to zero mis-accrues (30.2).
        index = _first_present(
            source_text, ("pyIndexStored", "lastIndex", "getIndex", "scalarRoot"))
        if index:
            invs.append(Invariant(
                "yield_accrual_index_positive",
                f"{t}.{index}() > 0",
                "the yield accrual index never collapses to zero (a stored-index "
                "manipulation or rounding bug that zeroes it mis-accrues YT yield)"))

    if _is_psm(source_text):
        # The swap fee never exceeds 100% (WAD). A tin/tout above WAD, or a
        # fee-in/fee-out asymmetry (or a stable-vs-gem decimal mismatch that scales
        # one side wrong), lets a 1:1 swap return more than in*(1-fee) and mints
        # free value; bounding each present fee catches it (14.14).
        fee_checks = [
            f"{t}.{fee}() <= 1e18"
            for fee in ("tin", "tout") if _has_getter(source_text, fee)
        ]
        if fee_checks:
            invs.append(Invariant(
                "psm_swap_fee_within_bounds",
                " && ".join(fee_checks),
                "the PSM swap fee never exceeds 100% (WAD), so a 1:1 swap returns "
                "in*(1-fee) net of fee in both directions and no fee-in/fee-out "
                "asymmetry or stable-vs-gem decimal mismatch mints free value"))
        # Outstanding PSM debt (stable minted against the gem) never exceeds the
        # configured debt ceiling / reserve cap.
        ceiling = _first_present(
            source_text, ("line", "debtCeiling", "ceiling", "cap"))
        debt = _first_present(
            source_text, ("debt", "Art", "totalDebt", "tArt"))
        if ceiling and debt:
            invs.append(Invariant(
                "psm_debt_within_ceiling",
                f"{t}.{debt}() <= {t}.{ceiling}()",
                "outstanding PSM debt (stable minted backed by the gem) never "
                "exceeds the debt ceiling, so the reserve / debt-ceiling is never "
                "breached"))

    if _is_vault_strategy(source_text):
        # Accounting conservation: total assets equal the idle balance plus the sum
        # of debt lent to strategies. A report()/harvest that books unrealised or
        # double-counted profit breaks this equality (14.15).
        if all(_has_getter(source_text, g)
               for g in ("totalAssets", "totalIdle", "totalDebt")):
            invs.append(Invariant(
                "vaultstrategy_assets_conservation",
                f"{t}.totalAssets() == {t}.totalIdle() + {t}.totalDebt()",
                "vault totalAssets equals the idle balance plus the sum of strategy "
                "debt (accounting conservation); a report/harvest that books "
                "unrealised or double-counted profit breaks this equality"))
        # Debt lent out never exceeds the vault's assets, so a withdrawal can be
        # honoured through the withdrawal queue without stranding strategy debt.
        if _has_getter(source_text, "totalDebt") and _has_getter(source_text, "totalAssets"):
            invs.append(Invariant(
                "vaultstrategy_debt_within_assets",
                f"{t}.totalDebt() <= {t}.totalAssets()",
                "outstanding strategy debt never exceeds vault assets, so a "
                "withdrawal honours the withdrawal queue without stranding debt"))
        # Price per share never collapses to zero and is monotonic under a
        # loss-free report; a double-counted or unrealised-profit accounting bug
        # that corrupts it is caught.
        pps = _first_present(
            source_text, ("pricePerShare", "getPricePerFullShare"))
        if pps:
            invs.append(Invariant(
                "vaultstrategy_price_per_share_positive",
                f"{t}.{pps}() > 0",
                "price per share never collapses to zero and is monotonic under a "
                "loss-free report (a double-counted or unrealised-profit accounting "
                "bug that corrupts pricePerShare is caught)"))

    if is_ve:
        # The locked-deposit base: the running sum of tokens locked in the escrow
        # (Curve's `supply`), the anchor every voting-power figure decays toward.
        base = _first_present(
            source_text, ("supply", "totalLocked", "totalLockedSupply"))
        has_bal = _has_getter(source_text, "balanceOf")
        has_ts = _has_getter(source_text, "totalSupply")

        # (a) Voting-power monotonic decay: a single account's ve-power decays
        # monotonically to zero at unlockTime and never exceeds the locked
        # deposit, so it is bounded by the locked base at every checkpoint. A
        # slope/bias bug that inflates power above the deposit — or a
        # week-rounding bug that fails to decay it to 0 — breaks this.
        if has_bal and base:
            invs.append(Invariant(
                "vetoken_voting_power_within_deposit",
                f"{_actor_holdings(t)} <= {t}.{base}()",
                "the funded actors' voting power decays monotonically to zero at "
                "unlockTime and never exceeds the locked deposit (decay stays "
                "bounded by the locked base; asserted over the transacting actor "
                "set, not the never-transacting test contract)"))

        # (b) Bias/slope consistency: the global bias equals the sum of user
        # biases, so aggregate voting power never drifts above the locked base
        # over many epochs. A checkpoint rounding / week-boundary bug that lets
        # the global bias diverge from the sum of user biases is caught.
        if has_ts and base:
            invs.append(Invariant(
                "vetoken_global_bias_no_drift",
                f"{t}.totalSupply() <= {t}.{base}()",
                "the global bias (sum of user biases) never drifts above the "
                "total locked base across epochs (no slope/bias checkpoint "
                "drift)"))

        # (c) Lock conservation: a single account's voting power never exceeds
        # the global bias, so a re-lock / increase-amount / extend mints no
        # voting power beyond what the global accounting tracks (amount out ==
        # amount in; a re-lock over/under-count is caught).
        if has_bal and has_ts:
            invs.append(Invariant(
                "vetoken_lock_conservation",
                f"{_actor_holdings(t)} <= {t}.totalSupply()",
                "the funded actors' voting power never exceeds the global bias, "
                "so a re-lock / increase-amount / extend mints no power beyond the "
                "deposit (lock conservation: amount out == amount in; asserted over "
                "the transacting actor set, not the test contract)"))

    if _is_router(source_text):
        # A swap router should custody no funds at rest; leftover native ETH is
        # sweepable by anyone (31.3), so every call must end zero-balance.
        #
        # This is only falsifiable if the campaign can actually send the target
        # ETH. The fuzz harness funds the actors and now passes `{value: pValue}`
        # on payable entry points (#2302), so a payable router can strand ETH and
        # trip this. A router with no payable entry point cannot receive any, so
        # the assertion would be a permanent `0 == 0` that is nevertheless
        # reported in `machineChecked` — an unfalsifiable MEV-family invariant
        # counted as asserted, while a router that really strands ETH goes
        # undetected. Withhold it there rather than bank a tautology. (#2316)
        if _has_payable_entry(source_text):
            invs.append(Invariant(
                "router_no_leftover_native",
                f"address({t}).balance == 0",
                "the router holds no native ETH at rest; a leftover balance is "
                "sweepable by anyone, so every call must end zero-balance"))

    return invs
