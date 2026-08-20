"""Phase 1 — value-flow completeness (negative-space / missing-mechanism analysis).

Code-reading and detectors find what is *present*; this finds what should be
present but isn't. The defect is the **absence** of a required mechanism — a
value sink with no payout path, a lock set but never released, a mapping written
but never read — and since there is nothing to "read" for an absent function,
these classes leave no trace for a code-reader or a present-code detector (LEND
H-2, the stuck ``protocolReward``, was genuinely undetected).

The p3 ``stuck_value_scan`` detector already emits the cheap, single-file
``value-sink-no-drain`` line finding. This producer does the graph-level,
cross-contract job the detector cannot: it builds a value-flow graph over
value-holding storage across the *whole* in-scope source, enumerates each node's
**inflows** (functions that credit it) vs **outflows** (functions that drain it +
external transfers that spend it), and flags three negative-space templates:

1. **sink-no-drain** — a value node credited somewhere but with *no reachable
   outflow anywhere in the contract set* (cross-contract, so a drain in a sibling
   contract correctly clears it — stricter than the single-file detector).
2. **lock-never-cleared** — a toggle flag (reentrancy lock / pause / freeze) set
   true but never reset false / cleared / deleted → permanent DoS / freeze.
3. **write-only-mapping** — a private value mapping written but never read on any
   key → a dead write, usually a mis-keyed accounting bug.

A sink is only a *bug* if the value was meant to be recoverable; an intentional
burn / permanent donation looks identical. So this consumes the intent signal
from ``expected-policies.json`` (#1979): a node a policy marks as an intentional
sink is moved to ``suppressed`` rather than reported. Deterministic; emits a
map/artifact (``value-flow-completeness.json``), not a static-analysis finding,
so it does not double-report the p3 detector. (#1980)
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.logic import Datalog
from audit_core.logic.rules import load as load_ruleset
from audit_core.models import NegativeSpaceFinding, ValueFlowCompleteness
from audit_core.phases.p1_fingerprinting.composability_detectors import (
    _path_in_scope,
    _scope_paths,
)
from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
from audit_core.phases.p3_automated_triage._solparse import decl_start, strip_noncode
from audit_core.phases.p3_automated_triage._solparse import line_of as _line_of
from audit_core.phases.p3_automated_triage.stuck_value_scan import (
    _ACCUMULATOR_RE,
    _MAPPING_DECL_RE,
    _SCALAR_DECL_RE,
    _candidate_names,
    _has_egress,
    _has_inflow,
    value_holding_names,
    value_struct_names_across,
)
from audit_core.runner import log

PHASE = "1-value-flow-completeness"

# ``receive()`` / ``fallback()`` / a ``constructor`` / a ``modifier`` all hold
# value-crediting code, and the old ``function``-only pattern made every one of
# them invisible: the canonical stuck-ETH sink
# (``receive() external payable { pendingFees += msg.value; }``) produced no
# inflow at all, so the node was dropped by the "never credited" guard and
# sink-no-drain could never fire on it — while the byte-identical body written
# as a named function was flagged. The anonymous bodies are named after their
# keyword. (#2966)
_FUNC_RE = re.compile(
    r"(?<![.\w])(?:function\s+(\w+)|modifier\s+(\w+)"
    r"|(receive|fallback|constructor))\s*\("
)
_CONTRACT_RE = re.compile(r"\b(?:contract|library|abstract\s+contract)\s+(\w+)")

# A ``struct``/``enum`` body. Its members are not state variables, so it is
# blanked out of the declaration space along with the callable bodies before the
# lock template looks for a toggle flag. (#3188)
_BLOCK_RE = re.compile(r"\b(?:struct|enum)\s+\w+\s*\{")

# A crediting site the function parser could not attribute to a body — used as
# the inflow site for the corpus-level backstop below, so a node that is
# demonstrably credited is never silently dropped for want of an owning
# function. (#2966)
_CORPUS_SITE = "<corpus>"

# A toggle flag meant to alternate — a stuck one is a permanent DoS/freeze. Names
# are restricted to genuine toggles; a one-time ``used``/``claimed`` nullifier is
# *supposed* never to clear, so those are deliberately excluded to stay zero-FP.
#
# The visibility keyword is *optional*: Solidity state variables default to
# ``internal`` when it is omitted, and ``bool locked;`` — the most common way a
# reentrancy guard is written — is exactly that spelling. Requiring an explicit
# ``public|private|internal`` made every default-visibility guard invisible, so a
# genuinely stuck lock (set true, never released → permanent DoS on every call
# after the first) emitted nothing, while the byte-identical ``bool private
# locked;`` was flagged. Locals and struct members, which the keyword used to
# exclude by accident, are now excluded structurally instead — the pattern only
# runs over ``_state_var_text``, the declaration space outside every callable and
# struct/enum body. (#3188)
_LOCK_DECL_RE = re.compile(
    r"\bbool\s+(?:(?:public|private|internal)\s+)?"
    r"(\w*(?:locked|_lock|entered|paused|frozen|halted|suspended|stopped)\w*)"
    r"\s*(?:=[^;]*)?;",
    re.IGNORECASE,
)
# ...but that alternation also matches the *negated* spellings — ``unlocked``,
# ``unpaused``, ``notFrozen`` — whose intended lifecycle is exactly
# set-true-once-and-never-cleared (a one-way trading/launch switch). Flagging one
# inverted the semantics and reported correct code as a "permanent lock/freeze"
# at severity high, so they are excluded the same way the one-time
# ``used``/``claimed`` nullifiers already are. (#2956)
_NEGATED_LOCK_RE = re.compile(
    r"(?:un|not)_?(?:lock|paus|freez|frozen|halt|suspend|stop)",
    re.IGNORECASE,
)
# A private/internal value mapping — public mappings have an auto getter, so
# "never read in code" wouldn't mean unused; restricting to non-public keeps the
# write-only template honest.
_PRIVATE_VALUE_MAP_RE = re.compile(
    r"\bmapping\s*\([^;{}]*?=>\s*uint\d*\s*\)[\s)]*"
    r"(?:private|internal)\s+(\w+)\s*;",
)

# Words in a policy statement that mark a value sink as *intentional* — a burn, a
# permanent donation, a protocol-owned reserve that is deliberately never paid
# out. A node named by such a policy is suppressed, not reported.
_INTENTIONAL_SINK_WORDS = (
    "burn", "burned", "donat", "permanent", "irrecoverable", "non-recoverable",
    "not recoverable", "unrecoverable", "protocol-owned", "protocol owned",
    "sink", "forfeit", "one-way", "one way", "sacrifice",
)

# Clause boundaries inside a policy statement. Intent binds to the clause it is
# written in, not to the whole sentence — "the burn() function destroys tokens;
# protocolFees accrue to the treasury and MUST be withdrawable" declares an
# intentional sink in its *first* clause only. (#2960)
_CLAUSE_SPLIT_RE = re.compile(r"[;.!?\n]|\bbut\b|\bwhile\b|\bwhereas\b|\bhowever\b")


def _log(msg: str) -> None:
    log(PHASE, msg)


#: `address[] memory path = new address[](2);` — a memory array whose length is a
#: literal, so every index into it is decidable at read time.
_FIXED_MEM_ARRAY_RE = re.compile(
    r"\b\w[\w.\[\]]*\s+memory\s+(\w+)\s*=\s*new\s+[\w.]+\s*\[\s*\]\s*\(\s*(\d+)\s*\)")

#: A write to a literal index of that array.
_LITERAL_INDEX_WRITE_RE = re.compile(r"\b(\w+)\s*\[\s*(\d+)\s*\]\s*=")


def constant_oob_writes(text: str) -> list[tuple[str, int, int, int]]:
    """``(array, length, index, offset)`` for provably out-of-bounds writes. Pure.

    A drain that exists in source but reverts on every call is not a drain, and
    the negative-space rules cannot see that: `has_drain` holds because the
    function is *there*. On the Mochi target `ReferralFeePoolV0` allocates
    `new address[](2)` and then writes `path[2]`, so its only payout path panics
    with `Panic(0x32)` every time and the pool is a one-way accumulator of every
    referral fee the protocol ever takes. That is precisely the shape
    `sink_no_drain` exists to catch.

    Decidable with no analysis: both the length and the index are literals in the
    same body. Anything computed is left alone, so this cannot fire on code whose
    bounds depend on runtime state.
    """
    out: list[tuple[str, int, int, int]] = []
    code = strip_noncode(text or "")
    lengths: dict[str, int] = {}
    for m in _FIXED_MEM_ARRAY_RE.finditer(code):
        lengths[m.group(1)] = int(m.group(2))
    if not lengths:
        return out
    for m in _LITERAL_INDEX_WRITE_RE.finditer(code):
        name, idx = m.group(1), int(m.group(2))
        length = lengths.get(name)
        if length is not None and idx >= length:
            out.append((name, length, idx, m.start()))
    return out


#: What this pass structurally cannot reach — stamped on EVERY run, not only the
#: vacuous ones.
#:
#: `status: "run"` + `findingCount: 0` + `suppressed: 0` are three affirmative
#: signals, and they were emitted by a pass that queries THREE of the eleven
#: heads `negative_space.dl` declares, over `uintN` state variables only. The two
#: honest degradation paths fire only when the analysis is EMPTY; as soon as one
#: node survives, the note became the affirmative one. On the Mochi target that
#: read as "no missing-mechanism bugs" over a tree with at least 15 by hand —
#: including `ReferralFeePoolV0`, whose only drain writes `path[2]` on a
#: `new address[](2)`, so every call reverts `Panic(0x32)` and the pool is a
#: one-way accumulator of every referral fee the protocol takes. That is exactly
#: the shape `sink_no_drain` exists to catch, and it is invisible because the
#: drain EXISTS in source; it just cannot execute.
#:
#: `suppressed: 0` does not mean "nothing was filtered" either. It counts one
#: thing: nodes an `expected-policies.json` clause declared an intentional burn.
#: Nodes with no `+=` inflow, survey nodes failing the value-name filter,
#: rate/index accumulators, negated locks, scope-excluded files, public
#: mappings, and anything cleared by the corpus-wide egress backstop are all
#: dropped and counted nowhere. (#3560)
COVERAGE_LIMITATION = (
    "Three of the eleven negative-space rules are queried: sink-no-drain, "
    "lock-never-cleared, write-only-mapping (plus suppressed-sink). "
    "read-never-written, unguarded-sink, oracle-no-staleness and "
    "unpausable-mutation are declared in the ruleset but no facts are fed to "
    "them, so they can never fire. A node is a `uintN` state variable "
    "(visibility optional, #3625), a `mapping(... => uintN)`, a `mapping(... => "
    "Struct)` whose struct declares a numeric member (resolved across the whole "
    "corpus, #3766), or a `bool` on the lock word list: arrays, enums, locals, "
    "struct FIELDS reached through a storage pointer, `address`/`bytes` state "
    "and raw `balanceOf(address(this))` custody are all out of scope. A node is "
    "kept only if a crediting site can be attributed to it by NAME, so a ledger "
    "written as `Info storage i = m[k]; i.amount = ...` is seen as a "
    "declaration and dropped as a node. Out-of-bounds "
    "writes, unconditional reverts and partial accounting (one `-=` anywhere in "
    "the corpus asserts outflow, so no rule compares the credit-site set against "
    "the debit-site set) are not modelled. A drain that exists in source but "
    "cannot execute still counts as a drain. `findingCount: 0` therefore means "
    "'these three rules found nothing', NOT 'no missing-mechanism bugs'. "
    "`suppressed` counts only policy-declared intentional burns, never the "
    "wider set of nodes dropped before the rules ran; see `nodeFunnel`"
)


#: Shapes that evidence custody held OUTSIDE the contract's own storage — the
#: token balance is the ledger. Ordered most to least specific.
_EXTERNAL_CUSTODY_RE: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)"),
     "reads balanceOf(address(this))"),
    (re.compile(r"safeTransferFrom\s*\(\s*[^,)]+,\s*address\s*\(\s*this\s*\)"),
     "pulls tokens to address(this)"),
    (re.compile(r"transferFrom\s*\(\s*[^,)]+,\s*address\s*\(\s*this\s*\)"),
     "pulls tokens to address(this)"),
    (re.compile(r"safeTransfer\s*\("), "pays out with SafeERC20"),
)


def _external_custody_evidence(sources: list[tuple[str, str]]) -> str:
    """Describe how the contract custodies value when it keeps no ledger.

    Turns "0 value nodes" from a shrug into a statement: the value surface is
    real, it just is not in this contract's storage. Returns "" when there is no
    such evidence either. (#3311)
    """
    hits: list[str] = []
    for _, text in sources:
        for rx, label in _EXTERNAL_CUSTODY_RE:
            if rx.search(text) and label not in hits:
                hits.append(label)
    return "; ".join(hits)


def _match_brace(text: str, brace: int) -> int:
    """Offset of the ``}`` closing the ``{`` at *brace* (last offset if unbalanced)."""
    depth, j = 0, brace
    while j < len(text):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _func_bodies(text: str) -> list[tuple[str, str, int, int]]:
    """(name, sig+body, 1-based line, start offset) for each callable, brace-matched.

    "Callable" covers functions, modifiers and the anonymous
    ``receive``/``fallback``/``constructor`` bodies (#2966) — all of them can
    credit a value node. The start offset lets the lock template blank these
    spans out of the source to get at the contract-level declaration space
    without a second parse. (#3188)
    """
    out: list[tuple[str, str, int, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # interface / abstract declaration, no body
        j = _match_brace(text, brace)
        name = m.group(1) or m.group(2) or m.group(3)
        out.append((name, text[m.start():j + 1],
                    text.count("\n", 0, m.start()) + 1, m.start()))
    return out


def _state_var_text(text: str, bodies: list[tuple[str, str, int, int]]) -> str:
    """*text* with every callable and ``struct``/``enum`` body blanked to spaces.

    What is left is the contract-level declaration space — where state variables
    actually live. Newlines are preserved so offsets and therefore ``_line_of`` /
    ``_contract_at`` still resolve against the original source. (#3188)
    """
    spans = [(start, start + len(body)) for _n, body, _ln, start in bodies]
    for m in _BLOCK_RE.finditer(text):
        spans.append((m.start(), _match_brace(text, m.end() - 1) + 1))
    if not spans:
        return text
    out: list[str] = []
    pos = 0
    for a, b in sorted(spans):
        if b <= pos:
            continue  # already inside a blanked span
        a = max(a, pos)
        out.append(text[pos:a])
        out.append(re.sub(r"[^\n]", " ", text[a:b]))
        pos = b
    out.append(text[pos:])
    return "".join(out)


def _decl_match(text: str, name: str) -> re.Match[str] | None:
    """The declaration site of value node *name*, or None.

    Locating it with ``\\b\\w[\\w\\s()=>,]*\\b<name>\\s*;`` matched *any* statement
    made of word/whitespace/``()=>,`` characters, so an earlier
    ``return protocolFees;`` in an unrelated (often abstract) contract won the
    ``re.search`` and the finding was anchored to that line and attributed to
    that contract — a reviewer opening it landed on a pure function that does not
    even declare the node, and the ``contract`` field used downstream for lane
    routing named the wrong contract. The declaration is now found with the same
    patterns ``_candidate_names`` used to find the node in the first place, so
    the two can no longer disagree. (#3196)
    """
    for rx in (_MAPPING_DECL_RE, _SCALAR_DECL_RE):
        for m in rx.finditer(text):
            if m.group("name") == name:
                return m
    return None


def _contract_at(text: str, pos: int) -> str:
    """The name of the contract/library whose declaration most recently precedes *pos*."""
    name = ""
    for m in _CONTRACT_RE.finditer(text):
        if m.start() > pos:
            break
        name = m.group(1)
    return name


def _intentional_sink_nodes(
    expected_policies: dict | None, known_nodes: set[str],
) -> set[str]:
    """Lower-cased node names a policy marks as an intentional (non-recoverable) sink.

    Intent binds to the *clause* that carries the sink word and to tokens that
    are really declared value nodes (*known_nodes*, lower-cased). The old version
    tokenised the **whole** statement as soon as any sink word appeared anywhere
    in it, so "the burn() function destroys tokens; protocolFees accrue to the
    treasury and MUST be withdrawable by the owner" turned every 4+-char word —
    ``protocolfees`` included — into a suppression key and silenced a genuine
    permanent fund lock the same sentence said had to be recoverable. Suppressing
    a real stuck-value finding is the expensive direction, so the binding is now
    narrow. (#2960)
    """
    out: set[str] = set()
    for p in (expected_policies or {}).get("policies") or []:
        if not isinstance(p, dict):
            continue
        stmt = str(p.get("statement", "") or "").lower()
        for clause in _CLAUSE_SPLIT_RE.split(stmt):
            if not any(w in clause for w in _INTENTIONAL_SINK_WORDS):
                continue
            for tok in re.findall(r"[A-Za-z_]\w{3,}", clause):
                name = tok.lower()
                if name in known_nodes:
                    out.add(name)
    return out


def _index_chain_end(text: str, pos: int) -> int:
    """Offset just past the balanced ``[..][..]`` index chain at *pos*, else -1.

    Both mapping predicates used to delimit the key with ``\\[[^\\]]*\\]``, which
    stops at the *first* ``]`` and so cannot span a nested index: in
    ``_ledger[owners[id]] = a`` the match ended at the inner bracket, the next
    character was ``]`` rather than ``=``, and a pure write was therefore
    classified as a *read* while no ``writes`` fact was asserted at all — the
    write-only-mapping template went silent on exactly the mis-keyed accounting
    bug it exists to catch, though the flat-key spelling was reported. Depth
    counting spans the whole key expression, the way ``_func_bodies`` already
    does for braces. (#3190)
    """
    n, i = len(text), pos
    while i < n and text[i].isspace():
        i += 1
    if i >= n or text[i] != "[":
        return -1
    while i < n and text[i] == "[":
        depth = 0
        while i < n:
            if text[i] == "[":
                depth += 1
            elif text[i] == "]":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
        if depth != 0:
            return -1  # unbalanced — no honest end offset, treat as no use
        while i < n and text[i].isspace():
            i += 1
    return i


def _index_uses(text: str, name: str) -> list[str]:
    """The text immediately following each ``name[...]`` index use of *name*."""
    out: list[str] = []
    for m in re.finditer(rf"\b{re.escape(name)}\b", text):
        end = _index_chain_end(text, m.end())
        if end != -1:
            out.append(text[end:end + 8].lstrip())
    return out


def _reads_mapping(text: str, name: str) -> bool:
    """True when mapping *name* is read (appears in a non-write ``name[...]`` position)."""
    for after in _index_uses(text, name):
        # a write is name[..] =|+=|-=  ; anything else is a read.
        if after.startswith(("=", "+=", "-=")) and not after.startswith("=="):
            continue
        return True
    return False


def _writes_mapping(text: str, name: str) -> bool:
    for after in _index_uses(text, name):
        # ``==`` is a comparison, not an assignment — the read side already
        # excluded it, so counting it as a write here made the two predicates
        # disagree about the same occurrence. (#3190)
        if after.startswith(("+=", "-=")):
            return True
        if after.startswith("=") and not after.startswith("=="):
            return True
    return False


def _emit(result: ValueFlowCompleteness, output_dir: Path | None) -> dict:
    """Write ``value-flow-completeness.json`` when *output_dir* is given."""
    if output_dir is not None:
        out = output_dir / "value-flow-completeness.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


def run_value_flow_completeness(
    repo: Path,
    *,
    scope: dict | None = None,
    expected_policies: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Phase 1 — build the value-flow completeness map and flag negative-space gaps.

    Deterministic — no LLM call. Restricts the analysed corpus to *scope*'s
    ``inScope``/``outOfScope`` paths when given, and consumes
    ``expected-policies.json`` (when passed) to suppress intentional sinks.
    Writes ``value-flow-completeness.json`` when *output_dir* is given.
    """
    _log("building value-flow completeness graph")
    raw_sources = gather_sources(Path(repo))
    # (path, stripped-text) for every in-scope source.
    #
    # *scope* was accepted, loaded from disk by both the CLI (``--scope``) and
    # the MCP tool, and then never read: the corpus was unconditionally whatever
    # ``.sol`` lives under src/ and contracts/. An engagement that excludes
    # vendored code still had it analysed — producing findings the client
    # rejects — and worse, an out-of-scope contract's drain cleared an in-scope
    # sink through the corpus-level egress backstop, hiding real stuck value.
    # The parameter now does what its name promises. (#3192)
    in_scope = _scope_paths(scope, "inScope")
    out_scope = _scope_paths(scope, "outOfScope")
    sources = [
        (path, strip_noncode(text))
        for path, text in (raw_sources or ())
        if isinstance(text, str) and _path_in_scope(path, in_scope, out_scope)
    ]

    # "empty ≠ clean": ``gather_sources`` only looks under src/ and contracts/,
    # so a monorepo laid out as packages/core/contracts/Vault.sol (or a scope
    # that excludes everything) read *no source at all* — and the run still
    # emitted status "run", findingCount 0 and "no negative-space gaps found
    # across 0 value node(s)", an affirmative clean verdict for code it never
    # opened. A reviewer or a downstream consumer cannot tell that apart from a
    # real all-clear, so it degrades instead. (#3194)
    if not sources:
        why = (
            "every candidate source is excluded by scope"
            if raw_sources else
            "no Solidity found under src/ or contracts/"
        )
        note = (
            f"value-flow completeness did not run: {why}. The negative-space "
            f"result is UNKNOWN, not clean"
        )
        _log(note)
        return _emit(
            ValueFlowCompleteness(status="degraded", notes=note), output_dir,
        )

    corpus = "\n".join(text for _, text in sources)

    # Candidate value nodes per file, resolved once: the sink loop walks them and
    # the policy-intent binding needs the set of *real* node names so a stray word
    # in a policy sentence cannot suppress a finding (#2960).
    # The SURVEY set (type-selected, every value-holding state variable) is what
    # the map covers and what ``nodesAnalyzed`` counts; the narrower
    # name-filtered set below is what may raise a sink-with-no-drain *finding*.
    # Using the narrow set for both made the map vacuous on any contract whose
    # value surface is a plain per-holder ledger — Connext's `routerBalances`
    # yielded "0 value node(s)" while being the only thing the contract
    # custodies. Widening the survey does NOT widen the findings. (#3306)
    # Struct value types resolve against EVERY gathered source, not the
    # scope-filtered corpus and not the declaring file: `struct DepositInfo`
    # lives in `IStakeManager.sol` while `mapping(address => DepositInfo)
    # deposits` lives in `StakeManager.sol`, and an engagement routinely puts
    # the interface out of scope. A type name is not a value-flow fact, so
    # looking it up cannot let an out-of-scope drain clear an in-scope sink the
    # way #3192 guards against — it only decides whether an IN-SCOPE
    # declaration is a ledger. Resolving per file made the ERC-4337 EntryPoint's
    # entire native-ETH ledger invisible, and the artefact then asserted the
    # target "keeps no internal accounting state". (#3766)
    corpus_structs = value_struct_names_across(
        strip_noncode(text) for _p, text in (raw_sources or ())
        if isinstance(text, str)
    )
    candidates = [
        (path, text, value_holding_names(text, extra_structs=corpus_structs))
        for path, text in sources
    ]
    drain_candidates = {
        path: set(_candidate_names(text, extra_structs=corpus_structs))
        for path, text in sources
    }
    known_nodes = {n.lower() for _, _, names in candidates for n in names}

    suppress = _intentional_sink_nodes(expected_policies, known_nodes)

    findings: list[NegativeSpaceFinding] = []
    suppressed: list[NegativeSpaceFinding] = []
    # ``nodesAnalyzed`` is how much of the value surface was actually examined,
    # so it now counts the nodes of all three templates and only the ones that
    # survived their filters. It used to be populated solely inside the sink loop
    # and *above* the "never credited" guard, so a run that flagged a stuck lock
    # reported "1 negative-space gap(s) across 0 value node(s)" — self-
    # contradictory, and read as zero coverage by anything using the field —
    # while candidates dropped for having no inflow still inflated it elsewhere.
    # Dedup keeps its own set so the count cannot double as a visited marker
    # again. (#3199)
    nodes_seen: set[str] = set()
    seen_keys: set[str] = set()
    #: Every candidate declaration considered, before the inflow/name filters.
    #: Reported as `nodeFunnel` so the drop is legible. (#3560)
    declarations_seen: set[str] = set()

    # The three #1980 templates are now *decided* by the declarative negative-space
    # ruleset (#1990/#2018): fact extraction and the rich finding construction
    # (file/line/contract/rationale) stay here, only the "is this a missing-
    # mechanism gap?" decision moves into logic/rules/negative_space.dl — the same
    # refactor-behind-the-tests migration the p3 detectors use. The rule is the
    # single source of truth for sink-no-drain / lock-never-cleared /
    # write-only-mapping, so value_flow_completeness and the negative_space_rules
    # pilot can no longer drift.
    engine = Datalog().add_rules(load_ruleset("negative_space"))

    # ── template 1 facts: sink-no-drain (cross-contract inflow/outflow accounting)
    # A node's name may recur across contracts; analyse each (file, name) decl but
    # check egress against the whole corpus so a sibling-contract drain clears it.
    #
    # Every source's callable bodies are brace-parsed **once**, before the
    # candidate loop, and reused for every node. The parse used to sit inside the
    # per-candidate loop, so the whole corpus was re-parsed once per candidate —
    # measurably quadratic (96 s on a 1 MB / 600-candidate target). The
    # per-function ``outflow`` facts that loop also built are gone: ``outflows``
    # is reported empty anyway, and any drain inside a body is by construction
    # also a drain in the corpus that contains it, so the corpus-level backstop
    # below already decides ``has_drain`` — same verdict, half the work. (#2963)
    parsed = [(path, text, _func_bodies(text)) for path, text in sources]

    sink_records: list[tuple[str, str, str, int, list[str]]] = []
    for path, text, names in candidates:
        for name in names:
            key = f"{path}::{name}"
            if key in seen_keys:
                continue
            seen_keys.add(key)
            declarations_seen.add(key)

            inflow_fns: list[str] = []
            for fpath, _ftext, bodies in parsed:
                for fn_name, body, _ln, _start in bodies:
                    # cheap substring reject before the regex work (#2963)
                    if name in body and _has_inflow(body, name):
                        inflow_fns.append(f"{fpath}:{fn_name}")
            # Corpus-level inflow backstop, mirroring the egress one: a node the
            # corpus shows being credited is credited, even when the crediting
            # site is not inside a body this parser recognises. "No attributable
            # function" must not read as "never credited". (#2966)
            if not inflow_fns and _has_inflow(corpus, name):
                inflow_fns.append(_CORPUS_SITE)

            if not inflow_fns:
                continue  # never credited — not a value sink, no fact
            nodes_seen.add(key)
            for fn in inflow_fns:
                engine.add_fact("inflow", (name, fn))
            # Corpus-level egress backstop (module-level delete/reset, or a drain
            # outside any parsed function body) — conservative, avoids false sinks.
            if _has_egress(corpus, name):
                engine.add_fact("outflow", (name, "corpus"))
            if name.lower() in suppress:
                engine.add_fact("intentional_sink", (name,))

            # Only the name-filtered subset may raise a sink-with-no-drain
            # finding. The wider survey set above is for the map only, so
            # widening coverage cannot introduce a per-holder-ledger false
            # positive. (#3306)
            if name not in drain_candidates.get(path, ()):
                continue

            m = _decl_match(text, name)
            # `decl_start` skips the anchor's leading whitespace — without it
            # the offset sits on the previous line's newline, so both the
            # reported line and `_contract_at` come out one declaration early.
            # (#3625)
            at = decl_start(text, m.start()) if m else 0
            line = _line_of(text, at) if m else 1
            sink_records.append(
                (name, _contract_at(text, at), path, line, inflow_fns))

    # ── template 2 facts: lock-never-cleared (stuck toggle → permanent DoS/freeze)
    # The declaration space (callable and struct/enum bodies blanked) is what the
    # toggle pattern runs over, so a default-visibility ``bool locked;`` state
    # variable is a candidate while a same-named local or struct member is not.
    # (#3188)
    lock_records: list[tuple[str, str, str, int]] = []
    for path, text, bodies in parsed:
        for m in _LOCK_DECL_RE.finditer(_state_var_text(text, bodies)):
            name = m.group(1)
            if _ACCUMULATOR_RE.search(name):
                continue
            if _NEGATED_LOCK_RE.search(name):
                continue  # one-way ``unlocked``/``unpaused`` switch, not a lock
            declarations_seen.add(f"{path}::{name}")
            nodes_seen.add(f"{path}::{name}")
            n = re.escape(name)
            idx = r"(?:\[[^\]]*\])*"
            if re.search(rf"\b{n}{idx}\s*=\s*(?:true|1)\b", corpus):
                engine.add_fact("sets_lock", ("corpus", name))
            if (re.search(rf"\b{n}{idx}\s*=\s*(?:false|0)\b", corpus)
                    or re.search(rf"\bdelete\s+{n}\b", corpus)):
                engine.add_fact("clears_lock", ("corpus", name))
            lock_records.append(
                (name, _contract_at(text, m.start()), path,
                 _line_of(text, m.start())))

    # ── template 3 facts: write-only-mapping (mis-keyed / dead write) ──
    map_records: list[tuple[str, str, str, int]] = []
    for path, text in sources:
        for m in _PRIVATE_VALUE_MAP_RE.finditer(text):
            name = m.group(1)
            if _ACCUMULATOR_RE.search(name):
                continue
            declarations_seen.add(f"{path}::{name}")
            nodes_seen.add(f"{path}::{name}")
            if _writes_mapping(corpus, name):
                engine.add_fact("writes", ("corpus", name))
            if _reads_mapping(corpus, name):
                engine.add_fact("reads", ("corpus", name))
            map_records.append(
                (name, _contract_at(text, m.start()), path,
                 _line_of(text, m.start())))

    model = engine.run()

    # ── template 1 emission ── (sink_no_drain → finding; suppressed_sink → suppressed)
    for name, contract, path, line, inflow_fns in sink_records:
        normal = model.contains("sink_no_drain", (name,))
        supp = model.contains("suppressed_sink", (name,))
        if not (normal or supp):
            continue
        nsf = NegativeSpaceFinding(
            template="sink-no-drain",
            node=name,
            contract=contract,
            file=path,
            line=line,
            inflows=inflow_fns,
            outflows=[],
            severity="high",
            confidence="low",
            rationale=(
                f"'{name}' is credited by {sorted(set(inflow_fns))} but no "
                f"function anywhere in scope drains it (no decrement, reset, "
                f"delete, or transfer). If the value is meant to be "
                f"recoverable this is a permanent fund lock; confirm "
                f"recoverability."
            ),
        )
        if supp:
            nsf.intentSuppressed = True
            nsf.rationale = (
                f"'{name}' has no drain, but a documented policy marks it an "
                f"intentional sink (burn/donation/protocol-owned). It is "
                f"surfaced as suppressed, so confirm the policy is authoritative."
            )
            suppressed.append(nsf)
        else:
            findings.append(nsf)

    # ── template 2 emission ──
    for name, contract, path, line in lock_records:
        if not model.contains("lock_never_cleared", (name,)):
            continue
        findings.append(NegativeSpaceFinding(
            template="lock-never-cleared",
            node=name,
            contract=contract,
            file=path,
            line=line,
            severity="high",
            confidence="low",
            rationale=(
                f"toggle flag '{name}' is set true but never reset to "
                f"false/deleted anywhere in scope. A path that sets it and "
                f"reverts/returns before clearing leaves it stuck, a permanent "
                f"lock/freeze. Confirm every set has a matching clear."
            ),
        ))

    # ── template 3 emission ──
    for name, contract, path, line in map_records:
        if not model.contains("write_only_mapping", (name,)):
            continue
        findings.append(NegativeSpaceFinding(
            template="write-only-mapping",
            node=name,
            contract=contract,
            file=path,
            line=line,
            severity="medium",
            confidence="low",
            rationale=(
                f"private mapping '{name}' is written but never read on any "
                f"key anywhere in scope, a dead write. Often a mis-keyed "
                f"accounting bug (written on key X, meant to be read on X but "
                f"read on a different key, or never consumed). Confirm the "
                f"intended reader exists and uses the same key."
            ),
        ))

    # ── template 4 emission: a drain that cannot execute is not a drain ──
    # The three rules above all reason about whether a mechanism EXISTS. This one
    # asks whether the one that exists can run. `has_drain` held on the Mochi
    # referral pool because the payout function was there; every call to it
    # reverted `Panic(0x32)`. (#3560)
    for oob_path, oob_text in sources:
        for arr, arr_len, arr_idx, at in constant_oob_writes(oob_text):
            findings.append(NegativeSpaceFinding(
                template="unreachable-drain",
                node=arr,
                contract=_contract_at(oob_text, at),
                file=oob_path,
                line=_line_of(oob_text, at),
                severity="high",
                confidence="high",
                rationale=(
                    f"'{arr}' is allocated with length {arr_len} and then "
                    f"written at index {arr_idx}, so every call to this function "
                    f"reverts with Panic(0x32) (array out of bounds). Both the "
                    f"length and the index are literals in the same body, so "
                    f"this is decidable without analysis. A payout path that "
                    f"cannot execute is not a payout path: whatever this "
                    f"function was meant to drain is permanently locked."
                ),
            ))

    # "0 gaps across 0 nodes" is not a clean result — it is the absence of one.
    # Every template here reasons about INTERNAL accounting state: a sink with no
    # drain, a lock never cleared, a write-only mapping. A contract that keeps no
    # internal ledger offers none of them a subject, so all three vacuously hold
    # and the run emitted "no negative-space gaps found across 0 value node(s)" —
    # an affirmative all-clear whose own sentence says nothing was examined. That
    # shape appeared on a bridge custodying every bridged asset on Ethereum,
    # where solvency lives in `balanceOf(address(this))` and there is no ledger
    # by design. The reader most needs to know that here, not least. (#3311)
    # `findings` can be non-empty with no nodes: the unreachable-drain
    # template reads function bodies, not the value-node set. (#3560)
    if not nodes_seen and not findings:
        custody = _external_custody_evidence(sources)
        # Two different facts, and they used to be conflated into one sentence.
        # "This contract keeps no internal accounting state in scope" is a claim
        # about the TARGET; it is only supportable when the funnel actually saw
        # declarations and the value-node filter rejected them all. Off a
        # `declarationsSeen: 0` funnel it is a claim about THIS PASS wearing the
        # target's clothes — and on the run that exposed it the claim was
        # false: eleven accounting scalars, every one invisible because the
        # declaration pattern demanded a visibility keyword. (#3625)
        if not declarations_seen:
            why = (
                "the value-node pattern matched no declaration at all "
                "(declarationsSeen: 0), so whether this contract keeps "
                "accounting state is UNDETERMINED here"
            )
        else:
            # Everything in `declarations_seen` at this point ALREADY PASSED the
            # value-node type filter — the only drop between the funnel's two
            # counters is the "never credited" guard, which asks whether a
            # textual credit site exists, not whether the variable is accounting
            # state. So "this contract keeps no internal accounting state in
            # scope (14 declaration(s) seen, none kept)" contradicted itself on
            # its own terms, and on the ERC-4337 EntryPoint it was flatly false:
            # `deposits` is the whole native-ETH ledger, credited exclusively
            # through a `DepositInfo storage info = deposits[account]` pointer
            # that no name-keyed pattern can see. Report the drop REASON, which
            # the pass can support, instead of a verdict about the target, which
            # it cannot. (#3767, was #3625)
            why = (
                f"{len(declarations_seen)} value-holding declaration(s) were "
                f"seen and every one was dropped before the rules ran, because "
                f"no crediting site could be attributed to it (a ledger written "
                f"through a storage pointer or a struct field looks exactly "
                f"like this). Whether this contract keeps recoverable internal "
                f"accounting state is UNDETERMINED here"
            )
        if custody:
            # "its value surface IS external custody" is an inference that only
            # holds under the retracted premise that there is no internal
            # ledger. With declarations in hand it is an additional observation,
            # not a characterisation of the target. (#3767)
            why += (
                f"; its value surface is external custody ({custody})"
                if not declarations_seen else
                f"; the corpus also shows externally-held value ({custody})"
            )
        note = (
            f"value-flow completeness decided nothing: {why}. All three "
            f"negative-space templates reason about internal accounting state, "
            f"so each holds vacuously. This is UNKNOWN, not clean"
        )
        _log(note)
        return _emit(ValueFlowCompleteness(
            status="undecided",
            nodesAnalyzed=0,
            findingCount=0,
            coverageLimitation=COVERAGE_LIMITATION,
            nodeFunnel={
                "declarationsSeen": len(declarations_seen),
                "nodesKept": 0,
            },
            notes=note,
        ), output_dir)

    note = (
        f"{len(findings)} negative-space gap(s) across {len(nodes_seen)} value "
        f"node(s); {len(suppressed)} suppressed as intentional per policy"
        if findings or suppressed else
        f"{len(findings)} of the three queried templates fired across "
        f"{len(nodes_seen)} value node(s). Read `coverageLimitation` before "
        f"treating this as clean"
    )
    _log(note)
    return _emit(ValueFlowCompleteness(
        status="run",
        nodesAnalyzed=len(nodes_seen),
        findingCount=len(findings),
        findings=findings,
        suppressed=suppressed,
        coverageLimitation=COVERAGE_LIMITATION,
        nodeFunnel={
            "declarationsSeen": len(declarations_seen),
            "nodesKept": len(nodes_seen),
        },
        notes=note,
    ), output_dir)
