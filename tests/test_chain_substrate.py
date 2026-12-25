"""Tests for the exploit-chain edge substrate (#3691 and its stages).

The governing property every test here defends: **an edge must be able to
fail.** A predicate over free auditor prose cannot, and that one fact is what
made ``exploit_chains`` emit 68 chains glued on ``material`` / ``that`` /
``with`` while ``optimal_exploit_chains`` admitted 0 transitions over the same
findings.

THE ANTI-GOAL, restated because it governs how these tests are written: no
stage is validated by a particular expected chain appearing. Each acceptance
check below is MECHANICAL -- a stopword can never be a sole linking atom, a
derivation invents no writes, an unauthored field is distinguishable from a
decided-empty one, a chain is publishable only at 100% executed transitions. A
correct implementation that produces FEWER chains passes.
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from audit_core.phases.p6_exploit_development.chain_execution import (
    SEPARABLE_ASSERT,
    SEPARABLE_ATTACK,
    SEPARABLE_SETUP,
    consecutive_pairs,
    execute_transitions,
    is_separable,
    transition_blocker,
)
from audit_core.phases.p6_exploit_development.chain_substrate import (
    MAX_ENABLER_SHARE,
    REQUIRES_BROKEN,
    SELF_CONTAINED,
    TargetVocabulary,
    authored_requires_broken,
    finding_effects,
    ground_atoms,
    invariant_atoms,
    invariant_ids,
    is_stopword_only,
    parse_target_vocabulary,
    pool_exclusion,
    requires_broken_coverage,
    scorecard,
)
from audit_core.phases.p6_exploit_development.chained_exploit import (
    BASIS_CLUSTERING,
    _state_evidence,
    run_chained_exploit,
)
import pytest

from audit_core.phases.p6_exploit_development.exploit_chain_asp import (
    _facts,
    run_optimal_exploit_chains,
)

pytestmark = pytest.mark.usefixtures("reference_logos")

# A target with a real write→read dependency (`unlock` writes
# `globalLockedAmount`, `mintToAddress` reads it) and one function that writes
# state NOBODY reads (`setPaused`). The second is the negative control: it is
# what proves an edge can fail.
_TARGET = """
pragma solidity ^0.8.0;
contract Vault {
    uint256 public globalLockedAmount;
    uint256 public globalBurnedAmount;
    mapping(address => uint256) public balances;
    bool paused;

    function lock(address who, uint256 amt) external {
        uint256 scratch = amt * 2;
        balances[who] += scratch;
        globalLockedAmount += scratch;
    }
    function unlock(uint256 amt) external {
        globalBurnedAmount -= amt;
        globalLockedAmount -= amt;
    }
    function mintToAddress(address to) external {
        uint256 r = globalLockedAmount;
        balances[to] += r;
    }
    function setPaused(bool p) external { paused = p; }
}
"""


def _target(tmp_path: Path) -> Path:
    repo = tmp_path / "target"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "Vault.sol").write_text(_TARGET)
    return repo


def _vocab(tmp_path: Path) -> TargetVocabulary:
    return parse_target_vocabulary(_target(tmp_path))


#: An enabler that WRITES `globalLockedAmount` and an extractor that READS it.
_ENABLER = {
    "id": "F-1", "title": "unlock collapses the ratio",
    "classification": "access-control", "severity": "high",
    "callSequence": ["unlock(100)"], "poc": {"verified": True},
    "preconditions": ["attacker holds a locked balance"],
    "impact": "ratio collapses",
}
_EXTRACTOR = {
    "id": "F-2", "title": "boosted mint drains", "classification": "theft",
    "severity": "high", "callSequence": ["mintToAddress(attacker)"],
    "poc": {"verified": True}, "preconditions": ["the ratio is collapsed"],
    "impact": "theft of deposits",
}
#: Writes `paused`, which no other function reads. THE NEGATIVE CONTROL.
_UNRELATED = {
    "id": "F-4", "title": "pause toggle",
    "classification": "misconfiguration", "severity": "medium",
    "callSequence": ["setPaused(true)"], "poc": {"verified": True},
    "preconditions": ["is admin"], "impact": "protocol paused",
}


# ── Stage 0 (#3692): restrict the pool, and stop grading ─────────────────────


def test_a_finding_with_no_poc_and_no_precondition_is_held_out_of_the_pool():
    """On the reported run all 250 enabler-role steps came from findings with
    `status: "investigation"`, `poc.verified: false` and empty preconditions --
    so the chains were BUILT out of the findings that state nothing. A finding
    that is neither demonstrated nor characterised gives the composition check
    nothing to run on. (#3692)"""
    assert pool_exclusion(
        {"id": "X", "status": "investigation", "poc": {"verified": False}})
    # Either qualification is enough on its own.
    assert not pool_exclusion({"id": "X", "poc": {"verified": True}})
    assert not pool_exclusion({"id": "X", "preconditions": ["a funded vault"]})
    assert not pool_exclusion({"id": "X", REQUIRES_BROKEN: ["solvency"]})


def test_a_self_contained_marker_is_not_a_precondition():
    """"none (self-contained)" is the DECISION that a finding needs nothing.
    It used to qualify a finding for the pool on its own, so a finding with no
    PoC and no precondition got in by saying it needs nothing, and could then
    take an enabler slot. It still counts as an authored decision for Stage 3;
    it is just not a precondition. (#3692, #3695)"""
    marker_only = {"id": "X", "status": "investigation",
                   "poc": {"verified": False}, REQUIRES_BROKEN: [SELF_CONTAINED]}
    assert pool_exclusion(marker_only)
    assert authored_requires_broken(marker_only)


#: A mixed pool for the Stage-0 properties. Every finding below either
#: qualifies (verified PoC, prose precondition, or an invariant-naming
#: `requiresBroken`) or plainly does not. The non-qualifying ones share code
#: tokens with the qualifying ones on purpose: that is how they got stapled on
#: as enablers on the reported run.
_STAGE0_POOL = [
    _ENABLER, _EXTRACTOR, _UNRELATED,
    {"id": "N-1", "title": "unlock rounding", "classification": "access-control",
     "severity": "high", "status": "investigation", "poc": {"verified": False},
     "callSequence": ["unlock(1)"], "impact": "globalLockedAmount drifts"},
    {"id": "N-2", "title": "lock griefing", "classification": "access-control",
     "severity": "medium", "status": "investigation",
     "poc": {"verified": False}, REQUIRES_BROKEN: [SELF_CONTAINED],
     "callSequence": ["lock(attacker, 1)"], "impact": "balances skew"},
    {"id": "T-1", "title": "typed enabler", "classification": "access-control",
     "severity": "medium", "status": "investigation",
     "poc": {"verified": False}, REQUIRES_BROKEN: ["noDoubleMintInOneBlock"],
     "callSequence": ["unlock(5)"], "impact": "ratio collapses"},
]


def _qualifies(node: dict) -> bool:
    poc = node.get("poc") or {}
    return bool(poc.get("verified")) or bool(node.get("preconditions")) or bool(
        invariant_atoms(node)[1])


def test_no_unqualified_finding_ever_occupies_an_enabler_slot(tmp_path):
    """STAGE 0 MECHANICAL ACCEPTANCE: a finding with no precondition and no
    verified PoC never occupies an enabler slot. Stated as a property over
    every chain both lanes emit, on both substrates, rather than as a chain
    that has to appear: a run that emits NO chains passes. (#3692)"""
    by_id = {n["id"]: n for n in _STAGE0_POOL}
    findings = {"findings": _STAGE0_POOL}
    runs = [
        run_chained_exploit(findings, repo=_target(tmp_path), output_dir=tmp_path),
        run_chained_exploit(findings),
    ]
    chains = [c for r in runs for c in r["chains"]]
    for result in (run_optimal_exploit_chains(findings, repo=_target(tmp_path)),
                   run_optimal_exploit_chains(findings)):
        chains += [asdict(c) for c in result.chains]   # empty without clingo
    for chain in chains:
        for step in chain["steps"]:
            if step["role"] == "enabler":
                assert _qualifies(by_id[step["findingId"]]), (
                    f"{step['findingId']} took an enabler slot with neither a "
                    f"verified PoC nor a precondition")
    for res in runs:
        held = {e["id"] for e in res["excludedNodes"]}
        assert {"N-1", "N-2"} <= held
        assert "T-1" not in held


def test_no_chain_is_graded_above_its_max_member_without_a_verified_hop(tmp_path):
    """STAGE 0 MECHANICAL ACCEPTANCE, the other half, over both lanes: a chain
    whose severity exceeds its most severe member must have EVERY transition
    executed and held. Nothing here executes, so no chain may exceed it.
    (#3692)"""
    from audit_core.exploit_chaining import severity_rank
    by_id = {n["id"]: n for n in _STAGE0_POOL}
    findings = {"findings": _STAGE0_POOL}
    chains = run_chained_exploit(
        findings, repo=_target(tmp_path), output_dir=tmp_path)["chains"]
    chains += [asdict(c) for c in run_optimal_exploit_chains(
        findings, repo=_target(tmp_path)).chains]
    for chain in chains:
        top = max(severity_rank(by_id[s["findingId"]]["severity"])
                  for s in chain["steps"])
        if severity_rank(chain["combinedSeverity"]) > top:
            lk = chain.get("linkage") or {}
            assert lk.get("transitions") and (
                lk.get("verified") == lk.get("transitions"))


def test_the_excluded_finding_is_recorded_with_its_reason(tmp_path):
    """Held OUT, not silently dropped: a reader has to be able to see which
    findings were not candidates and why. (#3692)"""
    noise = {"id": "F-3", "title": "material change with that thing",
             "classification": "dos", "severity": "medium",
             "status": "investigation", "poc": {"verified": False},
             "impact": "material that with"}
    res = run_chained_exploit(
        {"findings": [_ENABLER, _EXTRACTOR, noise]},
        repo=_target(tmp_path), output_dir=tmp_path)
    excluded = {e["id"]: e["reason"] for e in res["excludedNodes"]}
    assert "F-3" in excluded
    assert "precondition" in excluded["F-3"]
    assert all(s["findingId"] != "F-3"
               for c in res["chains"] for s in c["steps"])


def test_the_heuristic_lane_never_grades_above_its_max_member(tmp_path):
    """STAGE 0 MECHANICAL ACCEPTANCE. No chain is graded above its max member
    without a verified transition -- enforced structurally by making this lane
    a clustering lane that grades NOTHING, so there is no path on which it can
    escalate at all. `exploit_chains` used to rate 22 of 23 chains critical on
    transitions it had never demonstrated. (#3692, #3698, #3490)"""
    res = run_chained_exploit(
        {"findings": [_ENABLER, _EXTRACTOR]},
        repo=_target(tmp_path), output_dir=tmp_path)
    assert res["chains"], "the composing pair must still cluster"
    for chain in res["chains"]:
        assert chain["escalated"] is False
        assert chain["severityBasis"] == BASIS_CLUSTERING
        members = {"high"}
        assert chain["combinedSeverity"] in members
        assert "NOT GRADED" in chain["rationale"]


def test_the_worklist_is_ranked_by_what_was_checked_not_by_severity(tmp_path):
    """Ranking on severity alone put the chain with the most severe MEMBER on
    top regardless of whether anything joined its members, so the first thing a
    reader saw was the least substantiated claim available. (#3692)"""
    res = run_chained_exploit(
        {"findings": [_ENABLER, _EXTRACTOR, _UNRELATED]},
        repo=_target(tmp_path), output_dir=tmp_path)
    verified = [(c["linkage"]["verified"]) for c in res["chains"]]
    assert verified == sorted(verified, reverse=True)


# ── Stage 1 (#3693): code-ground the atoms ───────────────────────────────────


def test_grounding_drops_prose_and_keeps_the_targets_own_identifiers(tmp_path):
    """1981 prose atoms became 90 code atoms on the reported run, and the links
    stopped reading `material` / `that` / `with`. (#3693)"""
    vocab = _vocab(tmp_path)
    grounded = ground_atoms(
        {"material", "that", "with", "globallockedamount", "unlock"}, vocab)
    assert grounded == {"globallockedamount", "unlock"}


def test_grounding_is_fail_closed_it_can_only_remove(tmp_path):
    """The property that makes Stage 1 safe to land without a fresh baseline:
    the result is a SUBSET of the input, so there is no input on which
    grounding invents an edge. (#3693)"""
    vocab = _vocab(tmp_path)
    for tokens in ({"unlock", "material"}, set(), {"zzz"}, {"balances"}):
        assert ground_atoms(tokens, vocab) <= tokens


def test_an_unread_target_does_not_silently_empty_every_atom(tmp_path):
    """The fail-closed TRAP. Filtering everything away when the vocabulary was
    never read reports downstream as "no chains compose", when the truth is
    that the target was never opened -- the same "success while deciding
    nothing" shape this rework exists to remove. The run degrades loudly
    instead. (#3693)"""
    empty = TargetVocabulary()
    assert empty.grounded is False
    assert ground_atoms({"material", "unlock"}, empty) == {"material", "unlock"}
    res = run_chained_exploit({"findings": [_ENABLER, _EXTRACTOR]})
    assert res["scorecard"]["atomsGrounded"] is False
    assert "IDENTIFIERS WERE NOT READ" in res["notes"]
    assert res["scorecard"]["publishable"] is False


def test_a_stopword_can_never_be_the_sole_linking_atom():
    """STAGE 1 MECHANICAL ACCEPTANCE, and the one property that must hold on
    EVERY substrate -- including a target whose identifier table could not be
    read, which is exactly where the `material` / `that` / `with` edges came
    from. Pinned on `_state_evidence` rather than on `ground_atoms` so it
    survives an ungrounded run. (#3693)"""
    assert is_stopword_only({"balance", "token", "amount"})
    assert not is_stopword_only({"balance", "globalLockedAmount"})
    # Overlap made ENTIRELY of common vocabulary buys no verification, on
    # either substrate and at any evidence threshold.
    for grounded in (True, False):
        assert _state_evidence(
            {"balance", "amount"}, {"balance", "amount"}, grounded=grounded,
        ) == set()
    # A single TYPED atom is evidence, though -- that is the point of typing
    # them, and refusing it would discard what the rework produces.
    assert _state_evidence(
        {"globallockedamount"}, {"globallockedamount"}, grounded=True,
    ) == {"globallockedamount"}


#: Findings written the way auditors write them: a sentence or two of narrative
#: per field, naming a function or two along the way. This is the shape that
#: produced 1981 prose atoms on the reported run.
_PROSE_POOL = [
    {"id": f"P-{i}", "classification": cls, "severity": "high",
     "poc": {"verified": True}, "callSequence": [call],
     "title": title, "impact": impact, "preconditions": [pre]}
    for i, (cls, call, title, impact, pre) in enumerate([
        ("access-control", "unlock(100)",
         "Unlock can be called before the lock period has elapsed",
         "An attacker who front-runs the advertised campaign end can withdraw "
         "their entire position early, which collapses the burn ratio enough "
         "that every later minter is priced against stale accounting.",
         "The attacker must already hold a locked position that is large "
         "enough to move the ratio materially within a single block."),
        ("theft", "mintToAddress(attacker)",
         "Boosted mint reads a ratio the same block can manipulate",
         "Rewards minted in the same block as an unlock are computed against "
         "the collapsed ratio, so the recipient receives several times their "
         "fair allocation, paid out of other depositors' share.",
         "Some other transaction in the same block must have reduced the "
         "global locked amount before this mint executes."),
        ("dos", "lock(attacker, 1)",
         "Dust locks inflate the per-user bookkeeping without bound",
         "Repeated one-wei locks grow the attacker's bookkeeping so that any "
         "operation iterating over it eventually exceeds the block gas limit, "
         "permanently freezing the affected position for its owner.",
         "Nothing beyond a funded wallet with enough gas for many small "
         "transactions spread across several blocks."),
        ("misconfiguration", "setPaused(true)",
         "Pause flag can be toggled without any timelock",
         "An administrator, or anyone who compromises that key, can halt "
         "withdrawals instantly with no advance notice to depositors, which "
         "traps funds during exactly the window users would want to exit.",
         "Control of the administrative key, which the documentation describes "
         "as a multisig although nothing on-chain enforces that."),
    ])
]


def test_grounding_cuts_the_pools_atoms_by_more_than_ten_times(tmp_path):
    """STAGE 1 MECHANICAL ACCEPTANCE: on a target with a normal identifier
    surface the atom count drops by more than 10x. Measured on the atoms the
    FINDINGS carry, which is what the reported 1981 -> 90 counts. The card used
    to report the identifier table's size as `atomCount`, so the ratio could
    not be read off any run. (#3693)"""
    from audit_core.phases.p6_exploit_development.chain_substrate import (
        MIN_ATOM_REDUCTION,
    )
    findings = {"findings": _PROSE_POOL}
    grounded = run_chained_exploit(
        findings, repo=_target(tmp_path), output_dir=tmp_path)["scorecard"]
    assert grounded["atomsGrounded"] is True
    assert grounded["atomCount"] > 0, "grounding must not empty the pool"
    assert grounded["proseAtomCount"] > MIN_ATOM_REDUCTION * grounded["atomCount"]
    assert grounded["atomReduction"] > MIN_ATOM_REDUCTION
    # The table size is still reported, under a name that says what it is.
    assert grounded["vocabularySize"] >= grounded["atomCount"]
    # Ungrounded, the two substrates are one and the same, so the ratio is 1.
    prose = run_chained_exploit(findings)["scorecard"]
    assert prose["atomCount"] == prose["proseAtomCount"]
    assert prose["atomReduction"] == 1.0
    # The ASP lane reports the same census.
    asp = run_optimal_exploit_chains(findings, repo=_target(tmp_path))
    if asp.status != "skipped":
        assert asp.scorecard["atomCount"] == grounded["atomCount"]


def test_every_grounded_pool_atom_is_a_target_identifier_or_invariant(tmp_path):
    """The fail-closed property, over the pool rather than over one call: every
    atom a grounded run decides on is a state variable or function the target
    declares, or a namespaced invariant id. No prose survives. (#3693)"""
    from audit_core.phases.p6_exploit_development.chained_exploit import (
        _produced_state,
        _required_state,
    )
    vocab = _vocab(tmp_path)
    for node in _PROSE_POOL:
        for atom in _produced_state(node, vocab) | _required_state(node, vocab):
            assert atom in vocab.atoms or atom.startswith("broken:")


# ── Stage 2 (#3694): direction from read/write sets ──────────────────────────


def test_read_and_write_sets_come_out_of_the_target_source(tmp_path):
    """STAGE 2 MECHANICAL ACCEPTANCE (the unit half; the ten-function
    hand-verification is the other). (#3694)"""
    vocab = _vocab(tmp_path)
    assert vocab.grounded and vocab.source == "source-parse"
    assert {"unlock", "minttoaddress", "setpaused", "lock"} <= vocab.functions
    assert {"globallockedamount", "globalburnedamount", "balances", "paused"} \
        <= vocab.stateVars
    reads, writes = vocab.effects("unlock")
    assert writes == {"globalburnedamount", "globallockedamount"}
    # A compound assignment consumes the prior value, so it is genuinely both.
    assert reads == {"globalburnedamount", "globallockedamount"}
    m_reads, m_writes = vocab.effects("mintToAddress")
    assert "globallockedamount" in m_reads
    assert "globallockedamount" not in m_writes


def test_a_local_variable_is_never_reported_as_a_state_write(tmp_path):
    """The DANGEROUS direction. A write the target does not perform invents a
    composition edge that cannot be falsified, so the declaration scan is
    depth-gated: `uint256 scratch = amt * 2;` inside `lock` is a local, and a
    shape-based regex over the whole contract body reads it as state. (#3694)"""
    vocab = _vocab(tmp_path)
    assert "scratch" not in vocab.stateVars
    assert "r" not in vocab.stateVars
    for func in vocab.functions:
        _reads, writes = vocab.effects(func)
        assert writes <= vocab.stateVars


#: The four false-write mechanisms found by hand-verifying the derivation
#: against real production Solidity. Each one manufactures a `provides` the
#: target does not perform, and therefore an edge that CANNOT FAIL -- the exact
#: defect this whole rework exists to remove, reintroduced one layer down.
_FALSE_WRITE_SHAPES = """
pragma solidity ^0.8.0;

contract Wand {
    // Case-folded collision: atoms are lowercased, so this SCREAMING_CASE
    // constant and the function-local `join` below become one atom, and the
    // local's assignment is credited to the constant. Measured at ~0.2% of all
    // write claims across a 66-contract sweep.
    bytes4 public constant JOIN = bytes4(0x12345678);
    uint256 public counter;
    address public owner;
    uint256 public total;

    function addAsset(address asset) external {
        AccessControl join = AccessControl(asset);
        join.use();
    }

    // String literal: `_strip_comments` keeps literals, so `owner = 0x0` and
    // `total = 0` inside one read as two state assignments. Literals of this
    // shape are common in require/revert messages.
    function describe() external returns (string memory) {
        counter = counter + 1;
        return "owner = 0x0 and total = 0";
    }

    // Named return shadowing a state variable, on a function the compiler
    // guarantees writes nothing.
    function peek() external pure returns (uint256 counter_) {
        counter_ = 7;
    }
}

interface AccessControl { function use() external; }

contract Sibling {
    uint256 public siblingOnly;
    // Same NAME as Wand.addAsset, different contract. A bare-name merge
    // credits each with the other's effects.
    function addAsset(address asset) external { siblingOnly = 1; }
}
"""


def test_the_derivation_invents_no_writes(tmp_path):
    """STAGE 2 MECHANICAL ACCEPTANCE, the half that matters. A MISSED write is
    safe -- it removes an edge. An INVENTED one manufactures a composition that
    cannot be falsified, which is this rework's own failure mode one layer
    down. Each shape below was found by hand-verifying the derivation against
    real production Solidity, not synthesised to pass. (#3694)"""
    repo = tmp_path / "fw"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Wand.sol").write_text(_FALSE_WRITE_SHAPES)
    vocab = parse_target_vocabulary(repo)

    # 1. A constant is not mutable state, so it is not an atom at all.
    assert "join" not in vocab.stateVars
    _r, w = vocab.effects("addAsset")
    assert "join" not in w

    # 2. An assignment inside a string literal is not a write.
    _r, w = vocab.effects("describe")
    assert "owner" not in w
    assert "total" not in w
    assert "counter" in w, "the real write in the same body must survive"

    # 3. A view/pure function writes nothing, by the compiler's own rule.
    _r, w = vocab.effects("peek")
    assert w == frozenset()

    # 4. An ambiguous name takes what its declarations AGREE on, never the
    #    union: `Sibling.addAsset` writes `siblingOnly` and `Wand.addAsset`
    #    does not, so neither may claim it.
    _r, w = vocab.effects("addAsset")
    assert "siblingonly" not in w

    # Whole-target falsifier: every write claimed must be a declared state var.
    for func in vocab.functions:
        _reads, writes = vocab.effects(func)
        assert writes <= vocab.stateVars


#: Ten functions, hand-labelled. Covers a plain assignment, compound
#: assignments, a mapping write, an internal-helper write, `++`, a storage
#: pointer write, a view, an event whose name case-folds onto a state variable,
#: a pure overwrite and a `delete`.
_LEDGER = """
pragma solidity ^0.8.0;
contract Ledger {
    uint256 public totalSupply;
    uint256 public reserve;
    uint256 public nonce;
    address public owner;
    bool public paused;
    mapping(address => uint256) public balanceOf;
    struct Pos { uint256 amount; uint256 since; }
    mapping(address => Pos) public positions;
    event Paused(address who);

    function setOwner(address o) external {
        require(msg.sender == owner, "only owner");
        owner = o;
    }
    function mint(address to, uint256 amt) external {
        require(!paused, "paused");
        balanceOf[to] += amt;
        totalSupply += amt;
    }
    function burn(uint256 amt) external { _burn(msg.sender, amt); }
    function _burn(address from, uint256 amt) internal {
        balanceOf[from] -= amt;
        totalSupply -= amt;
    }
    function bump() external { nonce++; }
    function open(uint256 amt) external {
        Pos storage p = positions[msg.sender];
        p.amount = amt;
        p.since = block.timestamp;
    }
    function quote(uint256 amt) external view returns (uint256) {
        return amt * reserve / totalSupply;
    }
    function pause() external {
        paused = true;
        emit Paused(msg.sender);
    }
    function sync() external { reserve = address(this).balance; }
    function rescue(address to) external {
        require(msg.sender == owner, "owner = only");
        delete balanceOf[to];
    }
}
"""

#: The hand-verified truth, from Solidity semantics including effects through
#: internal calls and storage pointers: function -> (reads, writes).
_LEDGER_TRUTH = {
    "setowner": ({"owner"}, {"owner"}),
    "mint": ({"paused", "balanceof", "totalsupply"}, {"balanceof", "totalsupply"}),
    "burn": ({"balanceof", "totalsupply"}, {"balanceof", "totalsupply"}),
    "_burn": ({"balanceof", "totalsupply"}, {"balanceof", "totalsupply"}),
    "bump": ({"nonce"}, {"nonce"}),
    "open": ({"positions"}, {"positions"}),
    "quote": ({"reserve", "totalsupply"}, set()),
    "pause": (set(), {"paused"}),
    "sync": (set(), {"reserve"}),
    "rescue": ({"owner"}, {"balanceof"}),
}

#: What the SOURCE PARSE is allowed to miss, and nothing else. Both need
#: dataflow: `burn` acts through `_burn`, `open` writes through `Pos storage p`.
#: A miss removes an edge, which is the safe direction.
_LEDGER_PARSE_MISSES = {
    "burn": ({"balanceof", "totalsupply"}, {"balanceof", "totalsupply"}),
    "open": (set(), {"positions"}),
}


def _vars_and_auth(rows: dict[str, set[str]], contract: str = "Ledger") -> dict:
    """A slither `vars-and-auth` JSON payload, in the shape the printer emits:
    one pretty_table per contract, cells rendered as `str(sorted(list))`."""
    return {"results": {"printers": [{"elements": [{
        "type": "pretty_table",
        "name": {"name": contract, "content": {
            "fields_names": ["Function", "State variables written",
                             "Conditions on msg.sender"],
            "rows": [[fn, str(sorted(w)), "[]"] for fn, w in rows.items()],
        }},
    }]}]}}


#: What slither's `all_state_variables_written()` reports for the ledger.
_LEDGER_SLITHER = _vars_and_auth({
    "setOwner": {"owner"}, "mint": {"balanceOf", "totalSupply"},
    "burn": {"balanceOf", "totalSupply"},
    "_burn": {"balanceOf", "totalSupply"}, "bump": {"nonce"},
    "open": {"positions"}, "quote": set(), "pause": {"paused"},
    "sync": {"reserve"}, "rescue": {"balanceOf"},
    "slitherConstructorVariables": {"totalSupply"},
})


def _ledger(tmp_path: Path) -> Path:
    repo = tmp_path / "ledger"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "Ledger.sol").write_text(_LEDGER)
    return repo


def test_ten_functions_hand_verified_against_the_derivation(tmp_path):
    """STAGE 2 MECHANICAL ACCEPTANCE: derived read/write sets hand-verified
    against ten functions of target source. The parse must claim NO read and NO
    write the truth lacks, and may miss only the two enumerated dataflow cases.
    Three false reads were found this way and fixed: the target of a plain
    assignment (`pause`, `sync`) or a `delete` (`rescue`) counted as read, and
    `emit Paused(...)` case-folded onto the state variable `paused`. An edge is
    `writes(A) & reads(B)`, so an invented read manufactures an edge exactly as
    an invented write does. (#3694)"""
    vocab = parse_target_vocabulary(_ledger(tmp_path))
    assert set(_LEDGER_TRUTH) <= vocab.functions
    for fn, (t_reads, t_writes) in _LEDGER_TRUTH.items():
        reads, writes = vocab.effects(fn)
        assert reads <= t_reads, f"{fn}: invented read(s) {set(reads) - t_reads}"
        assert writes <= t_writes, f"{fn}: invented write(s) {set(writes) - t_writes}"
        miss_r, miss_w = _LEDGER_PARSE_MISSES.get(fn, (set(), set()))
        assert t_reads - reads == miss_r, f"{fn}: unexpected read miss"
        assert t_writes - writes == miss_w, f"{fn}: unexpected write miss"


def test_slither_write_sets_close_exactly_the_dataflow_misses(tmp_path):
    """With slither's `vars-and-auth` table merged, every write in the truth
    table is found and still nothing is invented. Reads stay the parse's: no
    slither printer exposes a per-function read set in JSON. (#3694)"""
    from audit_core.phases.p6_exploit_development.chain_substrate import (
        merge_slither_effects,
    )
    vocab = merge_slither_effects(
        parse_target_vocabulary(_ledger(tmp_path)), _LEDGER_SLITHER)
    assert vocab.source.endswith("+slither")
    assert vocab.slitherEffects.startswith("merged (3 write(s)")  # burn: 2, open: 1
    for fn, (_t_reads, t_writes) in _LEDGER_TRUTH.items():
        assert vocab.effects(fn)[1] == t_writes, fn
    # A slither-synthesised constructor is a declaration, not a function.
    assert "slitherconstructorvariables" not in vocab.functions


def test_the_slither_merge_only_adds_and_only_in_scope(tmp_path):
    """A refinement, never a second opinion: it cannot delete a parsed write,
    and a function or variable only slither knows (a dependency the scope
    excluded) does not enter the vocabulary. Sibling contracts that disagree on
    a name contribute only what they agree on. (#3694)"""
    from audit_core.phases.p6_exploit_development.chain_substrate import (
        merge_slither_effects,
    )
    base = parse_target_vocabulary(_ledger(tmp_path))
    payload = _vars_and_auth({"mint": set(), "externalOnly": {"_balances"},
                              "bump": {"nonce", "_vendorSlot"}})
    payload["results"]["printers"][0]["elements"].append(
        _vars_and_auth({"bump": {"reserve"}}, contract="Sibling")
        ["results"]["printers"][0]["elements"][0])
    merged = merge_slither_effects(base, payload)
    assert merged.effects("mint")[1] == base.effects("mint")[1]
    assert "externalonly" not in merged.functions
    assert "_vendorslot" not in merged.stateVars
    # Ledger.bump says {nonce}, Sibling.bump says {reserve}: they agree on
    # nothing, so slither adds nothing to `bump`.
    assert merged.effects("bump")[1] == base.effects("bump")[1]


def test_slither_write_effects_reads_the_printer_not_an_imagined_shape():
    """The old merge looked for `variables_written` keys that no slither
    printer emits, so it found nothing on every input. (#3694)"""
    from audit_core.phases.p6_exploit_development.chain_substrate import (
        slither_write_effects,
    )
    assert slither_write_effects(_LEDGER_SLITHER)[("ledger", "burn")] == {
        "balanceof", "totalsupply"}
    imagined = {"results": {"functions": [
        {"name": "burn", "variables_written": ["totalSupply"]}]}}
    assert slither_write_effects(imagined) == {}
    assert slither_write_effects(None) == {}


def test_the_write_refinement_degrades_and_says_why(tmp_path, monkeypatch):
    """Graceful degradation: no slither, `--skip-tools`, or no p3 capture each
    leave the parse in place and record the reason on the scorecard. A p3
    capture is reused rather than paying for a second ~300 s slither run.
    (#3694)"""
    import json

    import audit_core.runner as runner
    from audit_core.phases.p6_exploit_development.chain_substrate import (
        _VOCAB_CACHE,
        ground_vocabulary,
    )
    repo = _ledger(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(runner, "which", lambda name: False)
    _VOCAB_CACHE.clear()
    vocab = ground_vocabulary(repo, output_dir=out)
    assert vocab.slitherEffects == "not merged: slither not installed"
    assert ground_vocabulary(repo, output_dir=out, skip_tools=True) \
        .slitherEffects == "not merged: skipped (--skip-tools)"

    def _boom(*_a, **_k):
        raise AssertionError("slither must not run when a p3 capture exists")
    monkeypatch.setattr(runner, "which", lambda name: True)
    monkeypatch.setattr(runner, "run_slither_json", _boom)
    (out / "raw").mkdir(parents=True)
    (out / "raw" / "slither-vars-and-auth.txt").write_text(
        "stdout\n--- stderr ---\n\n--- json ---\n" + json.dumps(_LEDGER_SLITHER))
    vocab = ground_vocabulary(repo, output_dir=out)
    assert vocab.slitherEffects.endswith("reused p3 capture")
    assert vocab.effects("burn")[1] == {"balanceof", "totalsupply"}
    res = run_chained_exploit({"findings": [_ENABLER, _EXTRACTOR]},
                              repo=repo, output_dir=out)
    assert "reused p3 capture" in res["scorecard"]["writeEffects"]


def test_an_edge_forms_only_when_a_write_meets_a_read(tmp_path):
    """THE GOVERNING PROPERTY, as a test. `unlock` writes `globalLockedAmount`
    and `mintToAddress` reads it, so that hop composes. `setPaused` writes
    `paused` and nobody reads it, so that hop DOES NOT -- and on the prose
    substrate there was no input at all for which the second answer was
    reachable. (#3694)"""
    vocab = _vocab(tmp_path)
    prov_a, _ = finding_effects(_ENABLER, vocab)
    _, req_b = finding_effects(_EXTRACTOR, vocab)
    prov_u, _ = finding_effects(_UNRELATED, vocab)
    assert "globallockedamount" in prov_a & req_b
    # The edge FAILS. This assertion is the whole rework.
    assert not (prov_u & req_b)


def test_the_verified_transition_names_a_real_state_variable(tmp_path):
    """A reader must be able to see WHAT joined two findings, not just a count.
    On the reported run the entire evidence for the top chain was the English
    relative pronoun `which`. (#3694, #3692)"""
    res = run_chained_exploit(
        {"findings": [_ENABLER, _EXTRACTOR]},
        repo=_target(tmp_path), output_dir=tmp_path)
    linkage = res["chains"][0]["linkage"]
    assert linkage["grounded"] is True
    assert linkage["verified"] == 1
    assert "globallockedamount" in linkage["linkingAtoms"]


def test_a_widely_touched_state_variable_still_links(tmp_path):
    """A prose heuristic applied to typed atoms deletes the true edges. The
    corpus filter drops a token most findings mention -- correct for prose,
    where that is the protocol's narrative, and exactly wrong for a state
    variable, where it is the protocol's core accounting and therefore where
    real chains live. On the reported run `globalLockedAmount` was BOTH the
    linking atom of the one genuine chain AND touched by most of the pool.
    (#3694, #3666)"""
    from audit_core.phases.p6_exploit_development.chained_exploit import (
        chain_linkage,
    )
    vocab = _vocab(tmp_path)
    # Enough findings for `corpus_terms` to engage (it needs >= 4), all of them
    # touching the same core variable.
    pool = [
        {**_ENABLER, "id": f"F-{i}"} for i in range(4)
    ] + [_EXTRACTOR]
    res = run_chained_exploit(
        {"findings": pool}, repo=_target(tmp_path), output_dir=tmp_path)
    assert res["chains"], "a pool that all touches one variable must still chain"
    linkage = chain_linkage([_ENABLER, _EXTRACTOR], vocab=vocab)
    assert linkage["verified"] == 1
    assert "globallockedamount" in linkage["linkingAtoms"]


def test_a_transition_can_be_refuted_only_on_typed_atoms(tmp_path):
    """`refuted` is the verdict the counter never had. Over prose the check
    could come back "verified" or "nothing to check" and nothing else, so
    `unconstrained` absorbed 222 of 257 transitions while reading downstream as
    a checked hop. (#3694, #3696)"""
    vocab = _vocab(tmp_path)
    from audit_core.phases.p6_exploit_development.chained_exploit import (
        chain_linkage,
    )
    # `setPaused` writes state the extractor does not read: a positive
    # statement that this step consumes nothing the earlier one produced.
    grounded = chain_linkage([_UNRELATED, _EXTRACTOR], vocab=vocab)
    assert grounded["refuted"] == 1
    assert grounded["verified"] == 0
    # The same pair over prose cannot reach that verdict at all.
    prose = chain_linkage([_UNRELATED, _EXTRACTOR])
    assert prose["refuted"] == 0
    assert prose["grounded"] is False


# ── Stage 3 (#3695): typed preconditions over the invariant vocabulary ───────


def test_invariant_ids_become_namespaced_provides_and_requires():
    """`invariantViolated` was ALREADY a typed `provides`; the missing half was
    the requires side. Namespaced so an invariant id and a state variable of
    the same name are different atoms. (#3695)"""
    provides, requires = invariant_atoms({
        "invariantViolated": "solvency", REQUIRES_BROKEN: ["ratioHolds"]})
    assert provides == {"broken:solvency"}
    assert requires == {"broken:ratioholds"}
    # A namespaced atom is not confusable with a state variable.
    assert "solvency" not in provides


def test_an_invariant_id_is_extracted_from_the_prose_it_is_embedded_in():
    """p2/p5 DO own a closed vocabulary -- 30 findings on the reported run name
    exactly 13 distinct ids -- but `invariantViolated` holds the id embedded in
    a sentence, not the bare id. Taking the whole string as the atom turned 13
    shared ids into 21 nearly unique sentences, so two findings breaking the
    SAME invariant produced two DIFFERENT atoms and could never link, and a
    hand-authored `requiresBroken` naming the bare id matched none of them. The
    vocabulary was closed all along; it had to be extracted. (#3695)"""
    sentence = ("Exit liveness must not depend on the delegated minter "
                "(p5 invariant_spec_minterCannotBlockExit, VIOLATED).")
    assert invariant_ids(sentence) == {"invariant_spec_mintercannotblockexit"}
    # The bare camelCase convention p2 also emits.
    assert invariant_ids("noDoubleMintInOneBlock") == {"nodoublemintinoneblock"}
    # A finding whose violation is stated as prose and another that names the
    # bare id must produce the SAME atom, or the edge cannot form.
    prov, _ = invariant_atoms({"invariantViolated": sentence})
    _, req = invariant_atoms(
        {REQUIRES_BROKEN: ["invariant_spec_minterCannotBlockExit"]})
    assert prov & req, "the same invariant must yield the same atom either way"
    # Pure prose with no identifier still yields an atom rather than silently
    # contributing nothing -- as weak as the text it came from, which is honest.
    assert invariant_ids("the vault must stay solvent") == {
        "the vault must stay solvent"}


def test_a_typed_precondition_composes_two_findings_with_no_nlp(tmp_path):
    """The requires side, authored over the closed vocabulary p2/p5 already
    own, yields an exact directional edge. (#3695)"""
    vocab = _vocab(tmp_path)
    a = {**_ENABLER, "invariantViolated": "ratioHolds"}
    b = {**_EXTRACTOR, REQUIRES_BROKEN: ["ratioHolds"]}
    prov_a, _ = finding_effects(a, vocab)
    _, req_b = finding_effects(b, vocab)
    assert "broken:ratioholds" in prov_a & req_b


def test_empty_requires_broken_is_a_decision_not_a_default():
    """STAGE 3 MECHANICAL ACCEPTANCE. An unauthored field and "this attack is
    self-contained" are opposite claims that both used to render as `[]`. The
    same failure as the p2 invariant expressions: the field existed, nothing
    asked for it, so it stayed empty and the emptiness read as an answer.
    (#3695)"""
    assert not authored_requires_broken({"id": "X"})
    assert not authored_requires_broken({"id": "X", REQUIRES_BROKEN: []})
    assert authored_requires_broken({"id": "X", REQUIRES_BROKEN: ["solvency"]})
    # An explicit "none" IS a decision, and it contributes no requires atom --
    # a positive statement that the finding needs no prior violation, which
    # leaves it freely usable as step 1.
    decided = {"id": "X", REQUIRES_BROKEN: [SELF_CONTAINED]}
    assert authored_requires_broken(decided)
    assert invariant_atoms(decided)[1] == set()


def test_requires_broken_coverage_measures_the_ninety_percent_criterion():
    """The acceptance criterion computed rather than asserted: >=90% of
    poc-verified findings carry a non-empty `requiresBroken` OR an explicit
    self-contained marker. (#3695)"""
    nodes = [
        {"id": "A", "poc": {"verified": True}, REQUIRES_BROKEN: ["solvency"]},
        {"id": "B", "poc": {"verified": True}, REQUIRES_BROKEN: [SELF_CONTAINED]},
        {"id": "C", "poc": {"verified": True}},
        # Not poc-verified, so outside the denominator.
        {"id": "D", "preconditions": ["x"]},
    ]
    cov = requires_broken_coverage(nodes)
    assert cov["pocVerified"] == 3
    assert cov["requiresBrokenAuthored"] == 2
    assert cov["unauthored"] == ["C"]
    assert cov["coverage"] < 0.9
    assert cov["meetsCriterion"] is False


def test_requires_broken_must_name_an_invariant_the_run_actually_breaks(tmp_path):
    """An id drawn from OUTSIDE the closed vocabulary -- the set of invariants
    some finding's `invariantViolated` names -- is a precondition no step can
    supply: nothing in the run breaks it. It used to read exactly like a real
    precondition. The vocabulary is computed over the WHOLE finding list, so an
    invariant broken only by a finding the pool held out still counts. (#3695)"""
    from audit_core.phases.p6_exploit_development.chain_substrate import (
        invariant_vocabulary,
    )
    nodes = [
        {"id": "A", "poc": {"verified": True}, "invariantViolated": "ratioHolds"},
        {"id": "B", "poc": {"verified": True},
         REQUIRES_BROKEN: ["ratioHolds"]},            # in-vocabulary: fine
        {"id": "C", "poc": {"verified": True},
         REQUIRES_BROKEN: ["raticHolds"]},            # typo: in no finding
    ]
    assert invariant_vocabulary(nodes) == {"ratioholds"}
    cov = requires_broken_coverage(nodes)
    assert cov["offVocabulary"] == ["raticholds"]
    assert cov["vocabularySize"] == 1


def test_the_coverage_criterion_gates_publication_on_both_lanes(tmp_path):
    """STAGE 3 MECHANICAL ACCEPTANCE, as a gate rather than a decoration. Below
    the 90% threshold, or naming an invariant no finding breaks, the chain set
    is not publishable -- the requires half of every typed edge is unauthored,
    so the edges are one-sided. It used to be attached to the card AFTER
    `publishable` had already been decided. (#3695)"""
    from audit_core.phases.p6_exploit_development.chain_substrate import (
        REQUIRES_BROKEN_MIN_COVERAGE,
    )
    assert REQUIRES_BROKEN_MIN_COVERAGE == 0.90
    # Three poc-verified findings touching one shared variable; none decides its
    # requires side, so coverage is 0.
    undecided = [{**_ENABLER, "id": f"U-{i}"} for i in range(3)] + [_EXTRACTOR]
    res = run_chained_exploit(
        {"findings": undecided}, repo=_target(tmp_path), output_dir=tmp_path)
    card = res["scorecard"]
    assert card["requiresBrokenCoverage"]["coverage"] == 0.0
    assert card["publishable"] is False
    assert "requiresBroken" in card["notPublishableBecause"]
    # An off-vocabulary id is named as a blocker too.
    off = [{**_ENABLER, "id": "E-1", "invariantViolated": "ratioHolds",
            "poc": {"verified": True}},
           {**_EXTRACTOR, REQUIRES_BROKEN: ["ratioDoesNotExist"]}]
    res2 = run_chained_exploit(
        {"findings": off}, repo=_target(tmp_path), output_dir=tmp_path)
    assert "no finding breaks" in res2["scorecard"]["notPublishableBecause"]
    # The ASP lane gates on the same coverage.
    asp = run_optimal_exploit_chains(
        {"findings": undecided}, repo=_target(tmp_path))
    if asp.status not in ("skipped",):
        assert asp.scorecard["publishable"] is False
        assert "requiresBroken" in asp.scorecard["notPublishableBecause"]


# ── Stage 4 (#3696): execution as ground truth ───────────────────────────────


def test_unconstrained_means_not_attempted_and_always_says_why():
    """The narrowing that turns `linkage.verified` from a label into a
    measurement. `unconstrained` used to mean "the later finding stated no
    precondition"; it now means "we did not run this", and it is never a bare
    shrug. (#3696)"""
    report = execute_transitions([({"id": "A"}, {"id": "B"})])
    assert report.total == 1
    hop = report.transitions[0]
    assert hop.status == "unconstrained"
    assert not hop.executed
    assert hop.reason
    assert report.executed == 0


def test_a_poc_that_cannot_be_replayed_from_foreign_state_is_named_as_such():
    """The PREREQUISITE, stated as a per-pair reason rather than guessed at. A
    Foundry test that stands up its own protocol in its own `setUp` cannot have
    its attack body replayed against another test's state -- the instances are
    different, and "run B from A's state" is not expressible. (#3696)"""
    assert not is_separable("contract X { function setUp() public {} }")
    assert is_separable(
        f"contract X {{ function {SEPARABLE_ATTACK}() public {{}} "
        f"function {SEPARABLE_ASSERT}() public {{}} }}")


def test_the_generated_chain_scaffold_follows_the_separable_convention(tmp_path):
    """A convention nothing emits is a convention nothing follows, so the
    scaffold this phase writes is the first thing that meets it. (#3696)"""
    res = run_chained_exploit(
        {"findings": [_ENABLER, _EXTRACTOR]},
        repo=_target(tmp_path), output_dir=tmp_path, framework="foundry")
    assert res["chains"]
    code = Path(res["chains"][0]["pocScaffoldPath"]).read_text()
    for phase in (SEPARABLE_SETUP, SEPARABLE_ATTACK, SEPARABLE_ASSERT):
        assert f"function {phase}(" in code
    # Fail-by-default survives the restructuring: an unimplemented scaffold
    # must not pass green.
    assert "revert(" in code


def test_a_missing_forge_is_undecided_never_refuted(tmp_path):
    """Graceful degradation, and the direction of it: an absent binary must
    never convert into a negative verdict about the target. (#3696)"""
    blocker = transition_blocker(
        {"id": "A"}, {"id": "B"}, has_forge=False)
    assert "UNDECIDED, not refuted" in blocker


def test_consecutive_pairs_are_the_hops_of_a_chain():
    assert consecutive_pairs([{"id": "A"}, {"id": "B"}, {"id": "C"}]) == [
        ({"id": "A"}, {"id": "B"}), ({"id": "B"}, {"id": "C"})]


# ── Stage 4: the composed-PoC runner (subprocess mocked) ─────────────────────

#: A separable PoC, so `transition_blocker` is cleared and the runner reached.
def _separable_poc(contract: str) -> str:
    return (
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n"
        'import "forge-std/Test.sol";\n'
        "contract Helper {}\n"                       # a non-test contract first
        f"contract {contract} is Test {{\n"
        f"    function {SEPARABLE_SETUP}() public {{}}\n"
        f"    function {SEPARABLE_ATTACK}() public {{}}\n"
        f"    function {SEPARABLE_ASSERT}() public {{}}\n"
        "}\n"
    )


def _poc_project(tmp_path: Path) -> tuple[dict, dict]:
    """A Foundry project with two separable PoCs. Returns the two finding dicts."""
    proj = tmp_path / "poc"
    (proj / "test").mkdir(parents=True)
    (proj / "foundry.toml").write_text("[profile.default]\n")
    (proj / "test" / "A.t.sol").write_text(_separable_poc("ExploitA"))
    (proj / "test" / "B.t.sol").write_text(_separable_poc("ExploitB"))
    a = {"id": "F-A", "poc": {"verified": True},
         "pocPath": str(proj / "test" / "A.t.sol")}
    b = {"id": "F-B", "poc": {"verified": True},
         "pocPath": str(proj / "test" / "B.t.sol")}
    return a, b


class _FakeProc:
    def __init__(self, stdout: str, returncode: int = 0):
        self.stdout, self.stderr, self.returncode = stdout, "", returncode


def _fake_run(stdout: str, returncode: int = 0):
    """A subprocess runner that records its call and returns fixed output."""
    calls: list = []

    def run(cmd, cwd=None, timeout=None, **kw):
        calls.append({"cmd": cmd, "cwd": cwd})
        return _FakeProc(stdout, returncode)

    run.calls = calls
    return run


def test_poc_test_contract_picks_the_contract_carrying_the_attack():
    """A PoC file declares helper contracts too; the test contract is the one
    whose body holds the attack phase, not the first `contract` line. (#3696)"""
    from audit_core.phases.p6_exploit_development.chain_execution import (
        poc_test_contract,
    )
    assert poc_test_contract(_separable_poc("ExploitA")) == "ExploitA"
    assert poc_test_contract("contract OnlyHelper {}") == ""


def test_forge_verdicts_are_read_per_test_not_per_exit_code():
    """The control and the composition are separate tests precisely so one exit
    code does not have to answer for both. (#3696)"""
    from audit_core.phases.p6_exploit_development.chain_execution import (
        parse_forge_verdicts,
    )
    out = ("[PASS] test_control_B_alone() (gas: 1)\n"
           "[FAIL. Reason: assertion failed] test_composition_A_then_B() (gas: 2)")
    assert parse_forge_verdicts(out) == {
        "test_control_B_alone": "PASS",
        "test_composition_A_then_B": "FAIL"}


def test_a_held_composition_is_verified_by_execution(tmp_path):
    """control PASS + composition PASS = verified. The one path on which a hop
    earns the `verified` label by being RUN, not inferred. (#3696)"""
    from audit_core.phases.p6_exploit_development import chain_execution as ce
    a, b = _poc_project(tmp_path)
    run = _fake_run("[PASS] test_control_B_alone() (gas: 1)\n"
                    "[PASS] test_composition_A_then_B() (gas: 2)\n"
                    "Suite result: ok. 2 passed; 0 failed", 0)
    orig = ce.which
    ce.which = lambda name: True   # forge "present" so the blocker is cleared
    try:
        rep = execute_transitions([(a, b)], run=run)
    finally:
        ce.which = orig
    hop = rep.transitions[0]
    assert hop.status == "verified"
    assert hop.executed
    assert run.calls and run.calls[0]["cmd"][0] == "forge"
    # The composed test is cleaned up, never left in the project tree.
    assert not list((tmp_path / "poc" / "test").glob("ChainTransition_*"))


def test_a_broken_composition_is_refuted_only_when_the_control_holds(tmp_path):
    """control PASS + composition FAIL = refuted. A real result. (#3696)"""
    from audit_core.phases.p6_exploit_development import chain_execution as ce
    a, b = _poc_project(tmp_path)
    run = _fake_run("[PASS] test_control_B_alone() (gas: 1)\n"
                    "[FAIL. Reason: assert] test_composition_A_then_B() (gas: 2)", 1)
    orig = ce.which
    ce.which = lambda name: True
    try:
        hop = execute_transitions([(a, b)], run=run).transitions[0]
    finally:
        ce.which = orig
    assert hop.status == "refuted"
    assert "does not enable" in hop.reason


def test_a_failing_control_is_undecided_never_refuted(tmp_path):
    """control FAIL = the PoC is simply broken, so the composition measured
    nothing. The distinction the two separate tests exist to make. (#3696)"""
    from audit_core.phases.p6_exploit_development import chain_execution as ce
    a, b = _poc_project(tmp_path)
    run = _fake_run("[FAIL. Reason: setup] test_control_B_alone() (gas: 1)\n"
                    "[FAIL. Reason: setup] test_composition_A_then_B() (gas: 2)", 1)
    orig = ce.which
    ce.which = lambda name: True
    try:
        hop = execute_transitions([(a, b)], run=run).transitions[0]
    finally:
        ce.which = orig
    assert hop.status == "unconstrained"
    assert not hop.executed
    assert "on its own" in hop.reason


def test_a_compile_failure_is_undecided_never_refuted(tmp_path):
    """No verdict line for either test means the composed test did not compile,
    so the hop was NOT measured -- distinct from a test that ran and failed.
    (#3696)"""
    from audit_core.phases.p6_exploit_development import chain_execution as ce
    a, b = _poc_project(tmp_path)
    run = _fake_run("Compiler run failed:\nError (1234): ...", 1)
    orig = ce.which
    ce.which = lambda name: True
    try:
        hop = execute_transitions([(a, b)], run=run).transitions[0]
    finally:
        ce.which = orig
    assert hop.status == "unconstrained"
    assert "did not compile" in hop.reason


def test_two_pocs_in_different_projects_cannot_be_composed(tmp_path):
    """B's attack can only be replayed against the deployment A acted on when
    both PoCs live in ONE Foundry project. Different projects = undecided, and
    the runner must not even shell out. (#3696)"""
    from audit_core.phases.p6_exploit_development import chain_execution as ce
    a, _b = _poc_project(tmp_path)
    other = tmp_path / "other"
    (other / "test").mkdir(parents=True)
    (other / "foundry.toml").write_text("[profile.default]\n")
    (other / "test" / "B.t.sol").write_text(_separable_poc("ExploitB"))
    b = {"id": "F-B", "poc": {"verified": True},
         "pocPath": str(other / "test" / "B.t.sol")}
    run = _fake_run("should not be called")
    orig = ce.which
    ce.which = lambda name: True
    try:
        hop = execute_transitions([(a, b)], run=run).transitions[0]
    finally:
        ce.which = orig
    assert hop.status == "unconstrained"
    assert "share one Foundry project" in hop.reason
    assert run.calls == []


def test_the_runner_degrades_when_forge_is_absent(tmp_path):
    """The whole execution lane no-ops to `unconstrained` when forge is not
    installed, and never shells out. (#3696)"""
    from audit_core.phases.p6_exploit_development import chain_execution as ce
    a, b = _poc_project(tmp_path)
    run = _fake_run("unused")
    orig = ce.which
    ce.which = lambda name: False
    try:
        hop = execute_transitions([(a, b)], run=run).transitions[0]
    finally:
        ce.which = orig
    assert hop.status == "unconstrained"
    assert "forge is not installed" in hop.reason
    assert run.calls == []


def test_a_nonseparable_later_poc_blocks_before_the_runner(tmp_path):
    """A PoC that stands up its own protocol in `setUp` is not replayable, so
    the hop is blocked with that reason before any forge run. (#3696)"""
    from audit_core.phases.p6_exploit_development import chain_execution as ce
    a, _b = _poc_project(tmp_path)
    proj = tmp_path / "poc"
    (proj / "test" / "B.t.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract ExploitB { function setUp() public {} }")
    b = {"id": "F-B", "poc": {"verified": True},
         "pocPath": str(proj / "test" / "B.t.sol")}
    run = _fake_run("unused")
    orig = ce.which
    ce.which = lambda name: True
    try:
        hop = execute_transitions([(a, b)], run=run).transitions[0]
    finally:
        ce.which = orig
    assert hop.status == "unconstrained"
    assert SEPARABLE_ATTACK in hop.reason
    assert run.calls == []


# ── Stage 5 (#3697): the ASP lane on typed atoms ─────────────────────────────


def test_the_asp_lane_gets_typed_atoms_when_the_target_is_read(tmp_path):
    """1981 word-atoms became a handful of state atoms, and the census says
    which substrate produced its numbers -- a census over prose and one over
    the target's identifiers are not comparable. (#3697, #3693)"""
    findings = {"findings": [_ENABLER, _EXTRACTOR]}
    grounded = run_optimal_exploit_chains(findings, repo=_target(tmp_path))
    prose = run_optimal_exploit_chains(findings)
    assert grounded.capabilityModel["atomsGrounded"] is True
    assert prose.capabilityModel["atomsGrounded"] is False
    assert (grounded.capabilityModel["capabilityAtoms"]
            < prose.capabilityModel["capabilityAtoms"])


def test_the_initial_self_overlap_repair_applies_only_to_typed_atoms(tmp_path):
    """THE SEQUENCING, as a test. `initial = required - provided` was taken
    across the whole pool INCLUDING the requiring finding, so a token a finding
    both requires and provides was unsatisfiable in every position -- it killed
    CAND-001/008/016/027/057 on tokens as ordinary as `attacker`.

    Fixing it BEFORE the atoms were typed was measured and declined: over prose
    it took the run from 0 admissible transitions to 3, and all 3 were joined
    on the English words `material` and `that`. The repair is correct only in
    the company of a substrate where a token means something, so it is gated on
    exactly that. (#3697)"""
    self_overlapping = [
        {"id": "S1", "callSequence": ["unlock(1)"], "poc": {"verified": True},
         "preconditions": ["a locked balance"]},
        {"id": "S2", "callSequence": ["mintToAddress(a)"],
         "poc": {"verified": True}, "preconditions": ["the ratio is collapsed"]},
    ]
    vocab = parse_target_vocabulary(_target(tmp_path))
    _typed_text, typed = _facts(self_overlapping, vocab)
    # `unlock` both READS and WRITES globalLockedAmount / globalBurnedAmount,
    # which is precisely the self-overlap shape. Under the old baseline every
    # one of those atoms was struck out and S1 could not occupy step 1; with
    # typed atoms the repair applies and it can.
    assert typed.requires[0], "the fixture must actually self-overlap"
    assert typed.requires[0] & typed.provides[0]
    assert typed.requires[0] <= typed.initial


def test_the_prose_baseline_is_left_exactly_as_it_was(tmp_path):
    """The ungrounded path must be byte-for-byte the old behaviour: this PR
    changes what the tool decides only where the atoms are typed. (#3697)"""
    nodes = [
        {"id": "P1", "impact": "the vault is drained",
         "preconditions": ["the vault holds deposits"]},
        {"id": "P2", "impact": "deposits are stranded",
         "preconditions": ["the vault is drained"]},
    ]
    _text, model = _facts(nodes, None)
    provided = set().union(*model.provides) if model.provides else set()
    required = set().union(*model.requires) if model.requires else set()
    assert model.initial == required - provided


def test_a_grounded_zero_is_undetermined_not_a_negative_verdict(tmp_path):
    """Even on typed atoms, 0 admissible transitions is "no chain was
    EXPRESSIBLE", never "no chain exists". Two findings disjoint on typed atoms
    (one writes `paused` that nobody reads, one reads `globalLockedAmount` that
    nobody here writes) must degrade, not return a confident empty. The repair
    does not turn an honest undetermined into a fabricated verdict. (#3697)"""
    res = run_optimal_exploit_chains(
        {"findings": [_UNRELATED, _EXTRACTOR]}, repo=_target(tmp_path))
    if res.status == "skipped":
        return  # clingo absent
    assert res.status == "degraded"
    assert res.capabilityModel["atomsGrounded"] is True
    assert res.capabilityModel["admissibleTransitions"] == 0
    assert "undetermined, not negative" in res.skippedReason
    assert res.chains == []


# ── #3698: the scorecard, and distinct roles for the two lanes ───────────────


def test_the_scorecard_is_computed_on_every_run(tmp_path):
    """A metric nobody computes cannot regress. Every one of these was already
    at its failing value on the run that prompted it, and nothing computed
    them, so the artefact read as a successful pass. (#3698)"""
    res = run_chained_exploit(
        {"findings": [_ENABLER, _EXTRACTOR]},
        repo=_target(tmp_path), output_dir=tmp_path)
    card = res["scorecard"]
    for key in (
        "transitionsExecuted", "topEnablerShare", "stopwordLinkedEdges",
        "poolPocVerified", "atomsGrounded", "publishable",
    ):
        assert key in card


def test_a_chain_is_publishable_only_at_full_execution(tmp_path):
    """STAGE 4 MECHANICAL ACCEPTANCE, enforced as the publication gate. Nothing
    executes on a target whose PoCs predate the separable convention, so
    nothing is publishable -- which is the honest state, and it retires the
    fabricated-critical problem immediately rather than after the runner
    lands. (#3696, #3698)"""
    res = run_chained_exploit(
        {"findings": [_ENABLER, _EXTRACTOR]},
        repo=_target(tmp_path), output_dir=tmp_path)
    card = res["scorecard"]
    assert card["transitions"] >= 1
    assert card["transitionsExecuted"] == 0
    assert card["publishable"] is False
    assert "never executed" in card["notPublishableBecause"]


def test_the_scorecard_reaches_the_rendered_artefact(tmp_path):
    """A gate nobody reads is not a gate. The rendered artefact showed
    "constructed 68 exploit chain(s)" and none of the metrics that were already
    failing. (#3698)"""
    from audit_core.render import render

    res = run_chained_exploit(
        {"findings": [_ENABLER, _EXTRACTOR]},
        repo=_target(tmp_path), output_dir=tmp_path)
    md = render("exploit-chains.json", res)
    assert "Chain-quality scorecard" in md
    assert "**Publishable:** NO." in md
    assert "Transitions executed" in md
    assert "Stopword-linked edges" in md


def test_one_finding_carrying_most_chains_as_enabler_fails_the_gate():
    """CAND-040 was the enabler in 46 of 68 chains (68%), which is the
    signature of a promiscuous token rather than of a pivotal bug. (#3698)"""
    class _Step:
        def __init__(self, fid):
            self.role, self.findingId = "enabler", fid

    class _Chain:
        def __init__(self, fid):
            self.steps = [_Step(fid)]

    chains = [_Chain("HOT") for _ in range(9)] + [_Chain("OTHER")]
    card = scorecard(chains, [], TargetVocabulary(), transitions=10, executed=10)
    assert card["topEnablerFinding"] == "HOT"
    assert card["topEnablerShare"] > MAX_ENABLER_SHARE
    assert card["publishable"] is False
    assert "ceiling" in card["notPublishableBecause"]


def test_a_clustering_chain_is_not_folded_into_the_report_as_an_escalation():
    """The consumer end of the lane split. p8 decided which chains were real by
    GREPPING `rationale` for "not escalated", and the clustering lane's
    rationale says "NOT GRADED" -- so every co-located cluster would have been
    surfaced to a client as a capability→impact chain. p6.7 records `escalated`
    for exactly this reader; a stated verdict must not be re-derived from
    prose. (#3698, #3607)"""
    from audit_core.phases.p8_reporting.manual_report_writing import (
        build_chained_exploits,
    )
    clustered = {
        "id": "CHAIN-01", "escalated": False,
        "severityBasis": BASIS_CLUSTERING,
        "rationale": "chain [F-1, F-2]: NOT GRADED. This lane clusters ...",
        "steps": [{"role": "enabler", "findingId": "F-1"},
                  {"role": "extractor", "findingId": "F-2"}],
    }
    assert build_chained_exploits({"chains": [clustered]}) == []
    # A genuinely escalated chain still reaches the report.
    escalated = {**clustered, "escalated": True,
                 "severityBasis": "capability-to-impact",
                 "rationale": "capability-to-impact chain reaching theft"}
    assert len(build_chained_exploits({"chains": [escalated]})) == 1


def test_typed_atoms_alone_do_not_make_a_chain_severity_bearing(tmp_path):
    """THE REGRESSION THAT ALMOST SHIPPED. Gating this lane's grading on
    `vocab.grounded` looked right and measured wrong: on the real engagement,
    typing the atoms took the search space from 0 to 702 admissible
    transitions, and the lane then composed 132 chains and graded EVERY ONE of
    them Critical -- trading 68 unfalsifiable `high` chains from the heuristic
    lane for 132 unfalsifiable `critical` ones here. The same defect as #3490,
    one lane over and one severity worse.

    Typed atoms make a hop EXPRESSIBLE. Execution is what makes it TRUE. A
    capability-valid chain is one the model cannot rule out, which is a
    statement about the encoding and not about the target. (#3698, #3696)"""
    findings = {"findings": [_ENABLER, _EXTRACTOR]}
    grounded = run_optimal_exploit_chains(findings, repo=_target(tmp_path))
    if not grounded.chains:      # requires clingo; skipped cleanly without it
        return
    for chain in grounded.chains:
        assert chain.escalated is False, (
            "no transition was executed, so no chain here may carry an "
            "escalation verdict")
        assert chain.severityBasis == BASIS_CLUSTERING
        # The hop is recorded as NOT ATTEMPTED, with a reason -- never refuted.
        assert chain.linkage["unconstrained"] == chain.linkage["transitions"]
        assert chain.linkage["executionBlockers"]
    assert grounded.scorecard["transitionsExecuted"] == 0
    assert grounded.scorecard["publishable"] is False


def test_neither_lane_grades_a_chain_nothing_executed(tmp_path):
    """LANE ROLES, stated as the property that actually holds. `exploit_chains`
    clusters and grades nothing, ever. `optimal_exploit_chains` is the lane that
    CAN make the compositional claim -- but only on executed transitions, so
    today it grades nothing either.

    This test used to assert the opposite for the ASP lane (that a GROUNDED run
    grades), and that is precisely the assumption that let 132 Critical chains
    through on the real engagement. It was the wrong contract, so it is
    replaced rather than adjusted. (#3698, #3696)"""
    findings = {"findings": [_ENABLER, _EXTRACTOR]}
    heuristic = run_chained_exploit(
        findings, repo=_target(tmp_path), output_dir=tmp_path)
    grounded = run_optimal_exploit_chains(findings, repo=_target(tmp_path))
    prose = run_optimal_exploit_chains(findings)
    for chain in heuristic["chains"]:
        assert chain["severityBasis"] == BASIS_CLUSTERING
        assert chain["escalated"] is False
    for result in (grounded, prose):
        for chain in result.chains:   # requires clingo; empty without it
            assert chain.severityBasis == BASIS_CLUSTERING
            assert chain.escalated is False
