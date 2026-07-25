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
from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
from audit_core.phases.p3_automated_triage._solparse import line_of as _line_of
from audit_core.phases.p3_automated_triage._solparse import strip_noncode
from audit_core.phases.p3_automated_triage.stuck_value_scan import (
    _ACCUMULATOR_RE,
    _candidate_names,
    _has_egress,
    _has_inflow,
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

# A crediting site the function parser could not attribute to a body — used as
# the inflow site for the corpus-level backstop below, so a node that is
# demonstrably credited is never silently dropped for want of an owning
# function. (#2966)
_CORPUS_SITE = "<corpus>"

# A toggle flag meant to alternate — a stuck one is a permanent DoS/freeze. Names
# are restricted to genuine toggles; a one-time ``used``/``claimed`` nullifier is
# *supposed* never to clear, so those are deliberately excluded to stay zero-FP.
_LOCK_DECL_RE = re.compile(
    r"\bbool\s+(?:public|private|internal)\s+"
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


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    """(name, sig+body, 1-based line) for each callable via brace matching.

    "Callable" covers functions, modifiers and the anonymous
    ``receive``/``fallback``/``constructor`` bodies (#2966) — all of them can
    credit a value node.
    """
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # interface / abstract declaration, no body
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        name = m.group(1) or m.group(2) or m.group(3)
        out.append((name, text[m.start():j + 1],
                    text.count("\n", 0, m.start()) + 1))
    return out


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


def _reads_mapping(text: str, name: str) -> bool:
    """True when mapping *name* is read (appears in a non-write ``name[...]`` position)."""
    n = re.escape(name)
    for m in re.finditer(rf"\b{n}\s*(\[[^\]]*\])+", text):
        after = text[m.end():m.end() + 8].lstrip()
        # a write is name[..] =|+=|-=  ; anything else is a read.
        if after.startswith(("=", "+=", "-=")) and not after.startswith("=="):
            continue
        return True
    return False


def _writes_mapping(text: str, name: str) -> bool:
    n = re.escape(name)
    return bool(re.search(rf"\b{n}\s*(\[[^\]]*\])+\s*(?:=|\+=|-=)", text))


def run_value_flow_completeness(
    repo: Path,
    *,
    scope: dict | None = None,
    expected_policies: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Phase 1 — build the value-flow completeness map and flag negative-space gaps.

    Deterministic — no LLM call. Consumes ``expected-policies.json`` (when passed)
    to suppress intentional sinks. Writes ``value-flow-completeness.json`` when
    *output_dir* is given.
    """
    _log("building value-flow completeness graph")
    raw_sources = gather_sources(Path(repo))
    # (path, stripped-text) for every in-scope source.
    sources = [
        (path, strip_noncode(text))
        for path, text in (raw_sources or ())
        if isinstance(text, str)
    ]
    corpus = "\n".join(text for _, text in sources)

    # Candidate value nodes per file, resolved once: the sink loop walks them and
    # the policy-intent binding needs the set of *real* node names so a stray word
    # in a policy sentence cannot suppress a finding (#2960).
    candidates = [(path, text, _candidate_names(text)) for path, text in sources]
    known_nodes = {n.lower() for _, _, names in candidates for n in names}

    suppress = _intentional_sink_nodes(expected_policies, known_nodes)

    findings: list[NegativeSpaceFinding] = []
    suppressed: list[NegativeSpaceFinding] = []
    nodes_seen: set[str] = set()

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
    parsed = [(path, _func_bodies(text)) for path, text in sources]

    sink_records: list[tuple[str, str, str, int, list[str]]] = []
    for path, text, names in candidates:
        for name in names:
            key = f"{path}::{name}"
            if key in nodes_seen:
                continue
            nodes_seen.add(key)

            inflow_fns: list[str] = []
            for fpath, bodies in parsed:
                for fn_name, body, _ln in bodies:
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
            for fn in inflow_fns:
                engine.add_fact("inflow", (name, fn))
            # Corpus-level egress backstop (module-level delete/reset, or a drain
            # outside any parsed function body) — conservative, avoids false sinks.
            if _has_egress(corpus, name):
                engine.add_fact("outflow", (name, "corpus"))
            if name.lower() in suppress:
                engine.add_fact("intentional_sink", (name,))

            m = re.search(rf"\b\w[\w\s()=>,]*\b{re.escape(name)}\s*;", text)
            line = _line_of(text, m.start()) if m else 1
            sink_records.append(
                (name, _contract_at(text, m.start() if m else 0), path, line,
                 inflow_fns))

    # ── template 2 facts: lock-never-cleared (stuck toggle → permanent DoS/freeze)
    lock_records: list[tuple[str, str, str, int]] = []
    for path, text in sources:
        for m in _LOCK_DECL_RE.finditer(text):
            name = m.group(1)
            if _ACCUMULATOR_RE.search(name):
                continue
            if _NEGATED_LOCK_RE.search(name):
                continue  # one-way ``unlocked``/``unpaused`` switch, not a lock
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
                f"intentional sink (burn/donation/protocol-owned) — surfaced "
                f"as suppressed, confirm the policy is authoritative."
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
                f"false/deleted anywhere in scope — a path that sets it and "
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
                f"key anywhere in scope — a dead write. Often a mis-keyed "
                f"accounting bug (written on key X, meant to be read on X but "
                f"read on a different key, or never consumed). Confirm the "
                f"intended reader exists and uses the same key."
            ),
        ))

    note = (
        f"{len(findings)} negative-space gap(s) across {len(nodes_seen)} value "
        f"node(s); {len(suppressed)} suppressed as intentional per policy"
        if findings or suppressed else
        f"no negative-space gaps found across {len(nodes_seen)} value node(s)"
    )
    _log(note)
    result = ValueFlowCompleteness(
        status="run",
        nodesAnalyzed=len(nodes_seen),
        findingCount=len(findings),
        findings=findings,
        suppressed=suppressed,
        notes=note,
    )
    if output_dir is not None:
        out = output_dir / "value-flow-completeness.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()
