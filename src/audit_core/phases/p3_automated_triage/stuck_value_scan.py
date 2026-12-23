"""Phase 3 - Stuck-value ("sink with no drain") pass.

A *negative-space* bug: the defect is the **absence** of a required mechanism.
Value-holding storage — a `protocolReward` / accrued-fee / escrow / owed mapping
— is credited (incremented) but there is **no reachable outflow**: no decrement,
no reset, no `delete`, and no external transfer that spends it. The funds are
permanently stuck. Every other phase reads code that *exists*; there is nothing
to read for an absent withdrawal function, so this class leaves no trace for a
code-reader or a present-code detector — it must be found by predicting the
egress that *should* exist for each value sink and flagging the gap.

Deliberately conservative (zero-false-positive discipline): a candidate is
silenced by ANY sign of egress anywhere in the source — a `-=`, a `= 0` reset, a
`delete`, or the variable appearing in a transfer/mint statement — and pure
rate accumulators (`accRewardPerShare`, `rewardPerToken`, indices) are excluded
because they are monotonic by design, not recoverable balances. A surviving
finding is a *suspicious sink* (confidence low): "credited but no drain — confirm
recoverability", since an intentional burn / permanent donation looks identical
without the intent signal. Folds into triage. (#1980)
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from audit_core.logic import Datalog
from audit_core.logic.rules import load as load_ruleset

from ._solparse import blank_member_bodies, decl_start, strip_noncode
from ._solparse import line_of as _line_of

# A state variable whose name marks it as holding *recoverable, credited* value.
# Deliberately narrow on the generic words — a bare ``balance`` is too broad
# (balances are almost always transferable) — so a generic root only counts when
# it carries an accrual / aggregation / ownership qualifier.
#
# The narrow list alone gave a **false clean** on a protocol that is entirely
# value flow: Reality Cards' custody variables are ``marketPot``,
# ``totalMarketPots`` and ``marketBalance``, none of which matched, so the pass
# reported "0 value node(s)" with no ``skippedReason`` and the negative-space
# class went unchecked. ``pot`` / ``pool`` / ``escrowed stake`` are as much a
# credited sink as ``reward``, and a *qualified* ``balance`` (``marketBalance``,
# ``totalBalance``, ``pendingBalance``) is a protocol-held aggregate rather than
# a per-holder transferable balance. (#3290)
_VALUE_NAME_RE = re.compile(
    # unambiguous value roots — a match anywhere in the name is enough
    r"reward|fee|accru|owed|pending|unclaimed|escrow|payout|refund|earned"
    r"|redeemable|withdrawable|claimable|dividend|revenue|proceeds|deposits?\b"
    r"|reserve|\bpot\b|pots?\b|premium|bounty|tribute|surplus|donation"
    # generic roots that only count when qualified as an aggregate/protocol-held
    # amount, so a plain per-holder ``balance``/``funds`` stays out
    r"|(?:total|market|protocol|pending|locked|unallocated|undistributed|residual"
    r"|accrued|escrowed|stuck|orphan\w*|leftover)"
    r"[_A-Z]?\w*?(?:balance|funds?|amount|value|stake|collateral|principal|credit)",
    re.IGNORECASE,
)

# Rate / index accumulators are monotonic by design and never "drained" — they
# are a per-share/per-token growth number, not a balance. Excluded so the
# MasterChef / Synthetix accumulator pattern is not mis-flagged.
_ACCUMULATOR_RE = re.compile(
    r"per_?share|per_?token|per_?sec|index|cumulative|growth|\brate\b"
    r"|acc\w*(?:share|token)",
    re.IGNORECASE,
)

# ``\brate\b`` above cannot see a camelCase hump: in ``rewardRate`` the ``R`` is
# preceded by a word character, so the accumulator exclusion never fired and the
# rate was treated as a drainable balance purely because ``reward`` matched the
# value-name list. Case-sensitive by necessity — the hump *is* the signal — so it
# is a separate pattern rather than another branch of the ignore-case one. (#3290)
_ACCUMULATOR_CAMEL_RE = re.compile(r"[a-z0-9](?:Rate|Index|PerShare|PerToken|PerSec)\b")


def _is_accumulator(name: str) -> bool:
    """True when *name* is a monotonic rate/index accumulator, not a balance."""
    return bool(_ACCUMULATOR_RE.search(name) or _ACCUMULATOR_CAMEL_RE.search(name))

# Modifiers that may sit between the type/visibility and the variable name, in
# any order and any combination: ``uint256 public override totalDeposits;``,
# ``uint256 internal immutable cap;``, ``mapping(...) public override marketPot;``.
# Omitting ``override`` made both declaration regexes miss every state variable
# on a contract that implements an interface — which is most of them, and was
# half of the Reality Cards false clean. (#3290)
_DECL_MODIFIERS = r"(?:(?:override|immutable|constant|transient)\s+)*"
_VISIBILITY = r"(?:public|private|internal|external)"

# A ``mapping( ... => T )[)…] [visibility] [modifiers] NAME ;`` declaration —
# mappings are always state variables, so no local-vs-state disambiguation is
# needed. Nested mappings are allowed (the inner ``=> T`` matches; trailing
# ``)`` are consumed first).
#
# The value type used to be pinned to ``uint\d*``, on the reasoning that "the
# value type must be a uint (it holds value)". True of ``mapping(address =>
# uint256)`` and false as a general rule: once a ledger carries more than one
# number per key it becomes ``mapping(id => Position)`` /
# ``mapping(user => Account)``, which holds value just as directly. A real
# staking target kept its ENTIRE per-validator and per-delegator accounting in
# one ``mapping(uint128 => Validator)`` and both value-flow producers recorded
# nothing. The type is captured instead and resolved by
# :func:`value_struct_names` below, so a struct with at least one numeric member
# counts and a ``mapping(address => bool)`` still does not. (#3626)
_MAPPING_DECL_RE = re.compile(
    r"\bmapping\s*\([^;{}]*?=>\s*(?P<value>[\w.]+)\s*(?:\[\s*\])?\s*\)[\s)]*"
    rf"(?:{_VISIBILITY}\s+)?{_DECL_MODIFIERS}(?P<name>\w+)\s*;",
)

#: A ``struct Name { ... }`` body, so a struct-valued mapping can be resolved
#: against what the struct actually holds. Non-greedy to the first ``}``: a
#: nested struct definition inside a struct is not legal Solidity, so the first
#: close is the right one, and a nested MAPPING member (``mapping(a => b) m;``)
#: contains no brace. (#3626)
_STRUCT_DECL_RE = re.compile(r"\bstruct\s+(\w+)\s*\{([^{}]*)\}")

#: A numeric member inside a struct body — what makes the struct a value holder.
_NUMERIC_MEMBER_RE = re.compile(r"(?:^|;)\s*u?int\d*\s+\w+\s*;", re.MULTILINE)


def value_struct_names(text: str) -> set[str]:
    """Structs in *text* that hold value, i.e. declare a numeric member. Pure.

    Deliberately shallow: a struct whose only numeric content sits inside
    another struct it embeds is not resolved, and is therefore not counted. That
    under-counts rather than over-counts, which is the right direction for a
    zero-false-positive pass — and unlike the old blanket ``uint``-only rule it
    is recorded as a *decision* about a named type rather than an invisible
    drop. (#3626)
    """
    out: set[str] = set()
    for m in _STRUCT_DECL_RE.finditer(text):
        body = m.group(2)
        if _NUMERIC_MEMBER_RE.search(";" + body):
            out.add(m.group(1))
    return out


def value_struct_names_across(texts: Iterable[str]) -> set[str]:
    """Union of :func:`value_struct_names` over a whole corpus. Pure.

    A struct is a **type definition**, not a value-flow fact, and Solidity's
    ubiquitous layout puts it in a different file from the mapping that uses it:
    ``struct DepositInfo`` in ``IStakeManager.sol``, ``mapping(address =>
    DepositInfo) private deposits`` in ``StakeManager.sol``. Resolving the value
    type against the *declaring file alone* therefore made the ledger of the
    ERC-4337 EntryPoint — its entire native-ETH accounting surface — invisible,
    while the byte-identical contract with the struct inlined was seen. Callers
    that hold the corpus resolve against this instead. (#3766)
    """
    out: set[str] = set()
    for text in texts:
        if isinstance(text, str):
            out |= value_struct_names(text)
    return out


#: Mapping value types that hold value on their own, without a struct lookup.
_NUMERIC_VALUE_TYPE_RE = re.compile(r"^u?int\d*$")


def _mapping_holds_value(value_type: str, structs: set[str]) -> bool:
    """Whether a ``mapping(K => value_type)`` is a value ledger. Pure."""
    t = (value_type or "").rsplit(".", 1)[-1]
    return bool(_NUMERIC_VALUE_TYPE_RE.match(t)) or t in structs

# A scalar ``uintN [visibility] [modifiers] NAME ;`` state variable.
#
# Visibility is OPTIONAL. It used to be mandatory, on the stated theory that
# "the explicit visibility keyword is what distinguishes a state variable from a
# local (locals never carry one)". Locals indeed never carry one — but neither
# must a state variable: Solidity defaults it to `internal`. On a real Code4rena
# staking target that declared all eleven of its accounting scalars bare
# (`uint128 totalGlobalShares;`), this matched nothing, and the phase reported
# "this contract keeps no internal accounting state in scope" over a funnel that
# had seen zero declarations. The local-versus-state question is answered
# structurally instead, by `blank_member_bodies` in `_candidate_text` — the way
# `storage_slot_map` has always done it. (#3625, was #3290)
_SCALAR_DECL_RE = re.compile(
    rf"(?:^|(?<=[;{{}}]))\s*\buint\d*\s+(?:{_VISIBILITY}\s+)?{_DECL_MODIFIERS}"
    r"(?P<name>\w+)\s*(?:=[^;]*)?;",
    re.MULTILINE,
)

# Tokens that mean value is leaving via this variable — its presence in a
# statement referencing the variable is treated as a drain (conservative).
_TRANSFER_RE = re.compile(
    r"\btransfer\b|\btransferFrom\b|\bsafeTransfer\b|\bsafeTransferFrom\b"
    r"|\bsend\b|\bsendValue\b|\bcall\s*\{|\b_mint\b|\bmint\b|\bwithdraw",
)


# A contract / library / interface header, with its inheritance list. The
# credited-vs-drained decision has to be scoped to a *contract*, not a file:
# scoping it to the file made an outflow in another file invisible (the
# ubiquitous base/derived split fired `value-sink-no-drain` on the base), while
# two unrelated contracts sharing one file silenced each other's real sinks.
# (#2575)
_CONTRACT_RE = re.compile(
    r"\b(?:abstract\s+)?(?:contract|library|interface)\s+(\w+)\s*"
    r"(?:is\s+([^{]*?))?\{",
)


@dataclass(frozen=True)
class _Contract:
    """One contract body plus the names it inherits from. (#2575)"""

    name: str
    bases: tuple[str, ...]
    body: str
    start: int      # absolute offset of the header keyword, for line anchoring
    brace: int      # absolute offset of the body's opening `{`


def _bases_of(clause: str | None) -> tuple[str, ...]:
    """Base-contract names from an ``is A, B(arg)`` clause."""
    if not clause:
        return ()
    return tuple(m.group(1) for m in re.finditer(r"\b([A-Za-z_]\w*)", clause))


def _contracts(text: str) -> list[_Contract]:
    """Every contract/library/interface body in *text*, with its bases. (#2575)"""
    out: list[_Contract] = []
    for m in _CONTRACT_RE.finditer(text):
        brace = text.index("{", m.end() - 1)
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append(_Contract(
            m.group(1), _bases_of(m.group(2)), text[brace:j + 1], m.start(), brace))
    return out


def _related_text(name: str, by_name: dict[str, _Contract]) -> str:
    """The inheritance closure of *name* — its bases and everything deriving
    from it — concatenated.

    Egress for a value sink declared in a base contract routinely lives in a
    derived one (and vice versa), so both directions belong to the same
    reasoning unit; an unrelated contract that merely shares a file does not.
    (#2575)
    """
    closure: set[str] = set()
    stack = [name]
    while stack:                       # ancestors
        cur = stack.pop()
        if cur in closure or cur not in by_name:
            continue
        closure.add(cur)
        stack.extend(by_name[cur].bases)
    changed = True
    while changed:                     # descendants, transitively
        changed = False
        for cname, c in by_name.items():
            if cname not in closure and closure.intersection(c.bases):
                closure.add(cname)
                changed = True
    return "\n".join(by_name[c].body for c in sorted(closure) if c in by_name)


@dataclass(frozen=True)
class StuckValueIssue:
    """A value sink that is credited but has no reachable outflow."""

    shape: str      # "value-sink-no-drain"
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


def _statements(text: str) -> list[str]:
    """Rough split into statements on ``;`` — enough for per-statement checks."""
    return text.split(";")


def _has_inflow(text: str, name: str) -> bool:
    """True when *name* is credited (incremented) somewhere."""
    n = re.escape(name)
    idx = r"(?:\[[^\]]*\])*"  # optional mapping index(es)
    if re.search(rf"\b{n}{idx}\s*\+=", text):
        return True
    # name = <expr containing name> + <expr>  (manual increment)
    if re.search(rf"\b{n}{idx}\s*=\s*[^;]*\b{n}\b[^;]*\+", text):
        return True
    return False


def _has_egress(text: str, name: str) -> bool:
    """True when value can leave *name* — decrement, reset, delete, or transfer.

    Deliberately broad so the deliberately-recoverable shape stays quiet: ANY of
    these silences the finding.
    """
    n = re.escape(name)
    idx = r"(?:\[[^\]]*\])*"
    # decrement
    if re.search(rf"\b{n}{idx}\s*-=", text):
        return True
    # subtract-reassign: name = <...name...> - <...>
    if re.search(rf"\b{n}{idx}\s*=\s*[^;]*\b{n}\b[^;]*-", text):
        return True
    # reset to zero
    if re.search(rf"\b{n}{idx}\s*=\s*0\b", text):
        return True
    # delete
    if re.search(rf"\bdelete\s+{n}\b", text):
        return True
    # the variable appears in a statement that also transfers/mints/withdraws —
    # treat as a (possible) drain rather than risk a false positive.
    for stmt in _statements(text):
        if re.search(rf"\b{n}\b", stmt) and _TRANSFER_RE.search(stmt):
            return True
    return False


def _decl_line(text: str, contract: _Contract, name: str) -> int:
    """The line of *name*'s own declaration inside *contract*.

    The old anchor required a bare ``<type> NAME ;``, so an initialised state
    variable (``uint256 public escrowTotal = 1;``) never matched and the finding
    fell back to the *first* value-holding declaration anywhere in the file —
    pointing the auditor at an unrelated variable. Both declaration regexes
    already tolerate an ``= …`` initializer, so re-run them and take the match
    that actually captures this name. (#2680)
    """
    scoped = blank_member_bodies(contract.body)
    for rx in (_MAPPING_DECL_RE, _SCALAR_DECL_RE):
        for m in rx.finditer(scoped):
            if m.group("name") == name:
                # `decl_start` skips the anchor's leading whitespace, without
                # which every scalar reports one line early. (#3625)
                at = decl_start(scoped, m.start())
                return _line_of(text, contract.brace + at)
    return _line_of(text, contract.start)


def value_holding_names(
    text: str, *, extra_structs: Iterable[str] = (),
) -> list[str]:
    """Every value-holding state variable, selected by **type** alone.

    The whole value surface — including a plain per-holder ledger like
    ``mapping(address => mapping(address => uint256)) routerBalances`` — with no
    name heuristic applied. This is the *survey* set: what a value-flow map must
    cover to describe how much of the contract it examined.

    Distinct from :func:`_candidate_names`, which narrows this by name for the
    sink-with-no-drain template. Conflating the two made ``nodesAnalyzed`` count
    the narrow set, so a contract whose entire value surface is a per-holder
    ledger reported "0 value node(s)" — a vacuous map that read as a clean
    survey. (#3306)

    *extra_structs* are value-holding struct names resolved from OUTSIDE *text*
    — a caller that holds the whole corpus passes
    :func:`value_struct_names_across` so that a mapping to a struct declared in
    an imported interface still resolves. (#3766)
    """
    # Contract scope only. The scalar pattern no longer demands a visibility
    # keyword (#3625), so a local `uint256 amount = x;` would otherwise read as
    # a state variable; blanking the member bodies is the structural answer and
    # is length-preserving, so `_decl_line`'s offsets still hold.
    scoped = blank_member_bodies(text)
    # Struct bodies are blanked by `blank_member_bodies`, so resolve the
    # struct-valued mappings against the ORIGINAL text. (#3626)
    structs = value_struct_names(text) | set(extra_structs)
    names: list[str] = []
    seen: set[str] = set()
    for rx in (_MAPPING_DECL_RE, _SCALAR_DECL_RE):
        for m in rx.finditer(scoped):
            if "value" in (rx.groupindex or {}) and not _mapping_holds_value(
                    m.group("value"), structs):
                continue   # mapping(K => bool) / (K => address): not a ledger
            name = m.group("name")
            if name in seen:
                continue
            if _is_accumulator(name):
                continue  # rate/index accumulator, not a balance
            seen.add(name)
            names.append(name)
    return names


def _candidate_names(
    text: str, *, extra_structs: Iterable[str] = (),
) -> list[str]:
    """Value-holding state-variable names worth checking for a missing drain.

    A strict subset of :func:`value_holding_names`: the name filter keeps a
    plain per-holder ``balance``/``funds`` out, because such a ledger normally
    *does* have a withdraw path and flagging it would be noise. Deliberate for
    this template — see ``_VALUE_NAME_RE``.
    """
    return [
        n for n in value_holding_names(text, extra_structs=extra_structs)
        if _VALUE_NAME_RE.search(n)
    ]


# The credited-but-no-drain decision is delegated to the shared negative-space
# ruleset (#1990): each candidate yields an ``inflow`` fact when credited and an
# ``outflow`` fact when it has egress, and ``sink_no_drain(N) :- inflow(N, _),
# not has_drain(N)`` fires exactly when it is credited with no drain — the same
# ``has_inflow ∧ ¬has_egress`` condition, now declarative. (#1999)
_SITE = "file"  # stuck-value reasons file-wide; the site arg is a placeholder


def find_stuck_value_issues(sources: list[tuple[str, str]]) -> list[StuckValueIssue]:
    """Return every value-sink-with-no-drain across the given ``(path, text)`` sources.

    The credited-but-no-drain condition is evaluated by the shared negative-space
    Datalog ruleset (#1990); fact extraction (candidate names, inflow/egress) and
    the finding output are unchanged. (#1999)

    Graceful-degradation house rule: coerce + guard every access — never crash
    on ``None``, a non-``str`` body, or an otherwise malformed upstream row.
    """
    issues: list[StuckValueIssue] = []
    ruleset = load_ruleset("negative_space")
    # Parse every source once, then reason per *contract* over its inheritance
    # closure. Reasoning per file made the outflow in a derived contract's own
    # file invisible to the base that declares the sink. (#2575)
    stripped: list[tuple[str, str]] = []
    by_name: dict[str, _Contract] = {}
    for entry in sources or ():
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            continue  # malformed row — skip, never crash
        path, text = entry
        if not isinstance(text, str):
            continue
        # strip_noncode blanks comments/strings in place (length- and
        # line-number-preserving) so a match inside a comment/string is never
        # mistaken for live code.
        text = strip_noncode(text)
        stripped.append((path, text))
        for contract in _contracts(text):
            by_name.setdefault(contract.name, contract)

    # Struct types resolve against the whole corpus, not the contract body the
    # candidate names are read from: `struct UserInfo` almost always lives in an
    # interface or a types file, and resolving per body dropped every ledger
    # written that way. (#3766)
    corpus_structs = value_struct_names_across(t for _p, t in stripped)

    for path, text in stripped:
        for contract in _contracts(text):
            names = _candidate_names(
                contract.body, extra_structs=corpus_structs)
            # Egress may live anywhere in the inheritance closure; an unrelated
            # contract that merely shares the file is not part of it. (#2575)
            scope = _related_text(contract.name, by_name) or contract.body
            # A candidate is a stuck sink iff credited (inflow) with no egress.
            engine = Datalog().add_rules(ruleset)
            for name in names:
                if _has_inflow(scope, name):
                    engine.add_fact("inflow", (name, _SITE))
                if _has_egress(scope, name):
                    engine.add_fact("outflow", (name, _SITE))
            model = engine.run()
            for name in names:  # declaration order, as the pre-migration output
                if not model.contains("sink_no_drain", (name,)):
                    continue
                line = _decl_line(text, contract, name)
                issues.append(StuckValueIssue(
                    shape="value-sink-no-drain",
                    file=path,
                    line=line,
                    snippet=name,
                    rationale=(
                        f"'{name}' is credited (incremented) but has no reachable "
                        f"outflow in this contract: no decrement, reset, delete, "
                        f"or transfer that spends it. If the credited value is "
                        f"meant to be recoverable this is a permanent fund lock; "
                        f"confirm recoverability (a deliberate burn/donation looks "
                        f"identical)."
                    ),
                ))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "stuck-value"
# shape -> (severity, confidence). Severity is lower-case; the runner normalises
# it downstream. Confidence is LOW: this is a suspicious sink pending an intent
# signal (a recoverable sink is a permanent-freeze bug; a burn/donation is fine).
_META: dict[str, tuple[str, str]] = {
    "value-sink-no-drain": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_stuck_value_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "low"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="stuck-value-scan", command="audit-core stuck-value-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
