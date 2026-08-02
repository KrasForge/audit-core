"""Tests for attack-tree leaf enumeration via clingo ASP (#2013).

The cut-set enumeration is clingo-gated; the graceful-degradation path is tested
unconditionally by forcing the module's HAS_CLINGO flag off.
"""

from __future__ import annotations

import pytest

from audit_core.phases.p2_threat_modeling import attack_tree_asp as ata
from audit_core.phases.p2_threat_modeling.attack_tree_asp import (
    _flatten,
    _minimal,
    run_attack_tree_enumeration,
)

# Root OR of: AND(seize pauser[med], bypass timelock[low]); a mitigated direct
# path; and a single high-feasibility oracle leaf.
_TM = {"attackTrees": [{"id": "T1", "root": {
    "goal": "steal funds", "type": "OR", "children": [
        {"goal": "path-1", "type": "AND", "children": [
            {"goal": "seize pauser", "type": "LEAF", "feasibility": "medium"},
            {"goal": "bypass timelock", "type": "LEAF", "feasibility": "low"}]},
        {"goal": "path-2 direct", "type": "LEAF", "feasibility": "high",
         "mitigated": True},
        {"goal": "path-3 oracle", "type": "LEAF", "feasibility": "high"},
    ]}}]}


def test_skipped_when_clingo_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ata, "HAS_CLINGO", False)
    d = run_attack_tree_enumeration(_TM).to_dict()
    assert d["status"] == "skipped"
    assert "clingo" in d["skippedReason"]
    assert d["treesAnalyzed"] == 1
    assert d["scenarios"] == []


@pytest.mark.skipif(not ata.HAS_CLINGO, reason="clingo not installed")
def test_enumerates_minimal_cut_sets_and_excludes_mitigated() -> None:
    d = run_attack_tree_enumeration(_TM).to_dict()
    assert d["status"] == "run"
    got = {(s["plausibility"], tuple(s["leaves"])) for s in d["scenarios"]}
    assert got == {
        ("high", ("path-3 oracle",)),
        ("low", ("bypass timelock", "seize pauser")),
    }
    # ranked: high/size-1 scenario before the low/size-2 one
    assert d["scenarios"][0]["leaves"] == ["path-3 oracle"]


@pytest.mark.skipif(not ata.HAS_CLINGO, reason="clingo not installed")
def test_and_requires_all_leaves() -> None:
    tm = {"attackTrees": [{"id": "T", "root": {
        "goal": "g", "type": "AND", "children": [
            {"goal": "a", "type": "LEAF", "feasibility": "high"},
            {"goal": "b", "type": "LEAF", "feasibility": "medium"}]}}]}
    d = run_attack_tree_enumeration(tm).to_dict()
    assert len(d["scenarios"]) == 1
    assert d["scenarios"][0]["leaves"] == ["a", "b"]
    assert d["scenarios"][0]["plausibility"] == "medium"  # weakest leaf


@pytest.mark.skipif(not ata.HAS_CLINGO, reason="clingo not installed")
def test_fully_mitigated_tree_has_no_scenario() -> None:
    tm = {"attackTrees": [{"id": "T", "root": {
        "goal": "g", "type": "OR", "children": [
            {"goal": "only", "type": "LEAF", "feasibility": "high",
             "mitigated": True}]}}]}
    d = run_attack_tree_enumeration(tm).to_dict()
    assert d["status"] == "run"
    assert d["scenarios"] == []


@pytest.mark.skipif(not ata.HAS_CLINGO, reason="clingo not installed")
def test_mcp_wiring(tmp_path) -> None:
    import asyncio
    import json

    from audit_core.mcp_server import mcp

    p2 = tmp_path / "audit-output" / "p2_threat_modeling"
    p2.mkdir(parents=True)
    (p2 / "threat-model.json").write_text(json.dumps(_TM))
    asyncio.run(mcp.call_tool("attack_scenarios", {"repo": str(tmp_path)}))
    out = p2 / "attack-scenarios.json"
    assert out.exists()
    data = json.loads(out.read_text())
    assert data["status"] == "run"
    assert len(data["scenarios"]) == 2
    assert (p2 / "attack-scenarios.md").exists()


# ── clingo-free unit tests (#2507) ────────────────────────────────────────
#
# Four of the five tests above are `skipif(not HAS_CLINGO)` and no CI job
# installs the `solvers` extra, so the flattening, the AND/OR emission, the
# mitigated/DEFENSE exclusion and the >_MAX_LEAVES truncation shipped with zero
# executed coverage. `_flatten` and `_minimal` are pure Python and the
# truncation path returns before `_enumerate` is ever reached, so all three are
# testable without the solver — only the cut-set enumeration itself needs it.
#
# Three later tests (#3313) crossed that line: they force `HAS_CLINGO = True`
# and then call through to `clingo.Control()`, which raises `NameError` on any
# runner without the extra. Setting the flag does not make the library exist,
# so CI went red on all three interpreters. They are about decomposition,
# origin labelling and the notes — not about solving — so they substitute the
# reference enumerator below and keep running everywhere. (#3348)


def _enumerate_without_clingo(facts: str) -> list[frozenset[int]]:
    """A pure-Python enumerator for the fact language ``_flatten`` emits.

    Not a stub that returns a canned answer: the language is small and total
    (``leaf/1``, ``or_node/1``, ``and_node/1``, ``child/2``, ``root/1``) so this
    computes the same achieve-sets the ASP program does — an OR node is the
    union of its children's sets, an AND node their cross-product union, and a
    node that emitted no fact is unsatisfiable and blocks its branch, which is
    how ``_flatten`` encodes a mitigated/DEFENSE subtree.
    ``test_the_reference_enumerator_matches_clingo`` pins the equivalence
    wherever the real solver is installed.
    """
    leaves: set[int] = set()
    or_nodes: set[int] = set()
    and_nodes: set[int] = set()
    children: dict[int, list[int]] = {}
    root: int | None = None
    for raw in facts.splitlines():
        line = raw.strip().rstrip(".")
        for name, sink in (("leaf", leaves), ("or_node", or_nodes),
                           ("and_node", and_nodes)):
            if line.startswith(f"{name}("):
                sink.add(int(line[len(name) + 1:-1]))
                break
        else:
            if line.startswith("child("):
                parent, child = line[len("child("):-1].split(",")
                children.setdefault(int(parent), []).append(int(child))
            elif line.startswith("root("):
                root = int(line[len("root("):-1])

    def achieve(node: int) -> list[frozenset[int]]:
        if node in leaves:
            return [frozenset({node})]
        kids = children.get(node, [])
        if node in or_nodes:
            return [s for k in kids for s in achieve(k)]
        if node in and_nodes:
            combos: list[frozenset[int]] = [frozenset()]
            for k in kids:
                ksets = achieve(k)
                if not ksets:          # a blocked branch makes the AND unsatisfiable
                    return []
                combos = [c | s for c in combos for s in ksets]
            return combos
        return []                      # emitted no fact → unsatisfiable

    return [] if root is None else achieve(root)


@pytest.mark.skipif(not ata.HAS_CLINGO, reason="clingo not installed")
def test_the_reference_enumerator_matches_clingo() -> None:
    """The double is only trustworthy if it agrees with the solver it replaces."""
    for tree in (_TM["attackTrees"][0]["root"],
                 {"goal": "g", "type": "AND", "children": [
                     {"goal": "a", "type": "OR", "children": [
                         {"goal": "a1", "type": "LEAF"},
                         {"goal": "a2", "type": "LEAF"}]},
                     {"goal": "b", "type": "LEAF"}]}):
        facts = "\n".join(_flatten(tree)[0])
        assert (sorted(map(sorted, _minimal(_enumerate_without_clingo(facts))))
                == sorted(map(sorted, _minimal(ata._enumerate(facts)))))


def test_flatten_or_tree_emits_or_node() -> None:
    # A 2-child OR root must flatten to `or_node(0)` with both leaves as
    # children; the leaf→goal and leaf→feasibility maps drive scenario ranking.
    # (#2507)
    facts, leaf_goal, leaf_feas, n = _flatten({
        "goal": "root", "type": "OR", "children": [
            {"goal": "a", "type": "LEAF", "feasibility": "high"},
            {"goal": "b", "type": "LEAF", "feasibility": "low"}]})
    assert "or_node(0)." in facts
    assert "and_node(0)." not in facts
    assert {"leaf(1).", "leaf(2).", "child(0, 1).", "child(0, 2).",
            "root(0)."} <= set(facts)
    assert leaf_goal == {1: "a", 2: "b"}
    assert leaf_feas == {1: 3, 2: 1}
    assert n == 2


def test_flatten_and_tree_emits_and_node() -> None:
    # Swapping the and_node/or_node emission would make every AND tree
    # enumerate as an OR tree — reporting single-leaf attack scenarios where all
    # leaves are actually required. Nothing caught that. (#2507)
    facts, _, _, n = _flatten({
        "goal": "root", "type": "AND", "children": [
            {"goal": "a", "type": "LEAF"},
            {"goal": "b", "type": "LEAF"}]})
    assert "and_node(0)." in facts
    assert "or_node(0)." not in facts
    assert n == 2


def test_flatten_omits_mitigated_and_defense_nodes() -> None:
    # A mitigated node (and a DEFENSE node) must emit no facts at all so its
    # branch stays unsatisfiable — a mitigated attack does not work. (#2507)
    facts, leaf_goal, _, n = _flatten({
        "goal": "root", "type": "OR", "children": [
            {"goal": "blocked", "type": "LEAF", "mitigated": True},
            {"goal": "defended", "type": "DEFENSE"},
            {"goal": "open", "type": "LEAF", "feasibility": "high"}]})
    assert list(leaf_goal.values()) == ["open"]
    assert n == 1
    # the blocked ids are still wired as children but declare nothing
    assert "leaf(1)." not in facts and "leaf(2)." not in facts


def test_flatten_unfeasible_leaf_defaults_to_low_rank() -> None:
    # An unlabelled / unknown feasibility must floor at "low" rather than
    # inflate a scenario's plausibility. (#2507)
    _, _, leaf_feas, _ = _flatten({"goal": "solo", "type": "LEAF"})
    assert leaf_feas == {0: 1}
    _, _, bogus, _ = _flatten({"goal": "solo", "type": "LEAF",
                               "feasibility": "impossible"})
    assert bogus == {0: 1}


def test_minimal_drops_supersets_and_empty_sets() -> None:
    # Cut sets must be subset-minimal: a superset of another satisfying set is
    # not a distinct attack scenario, and the empty set is not an attack.
    # (#2507)
    got = _minimal([frozenset(), frozenset({1}), frozenset({1, 2}),
                    frozenset({2, 3}), frozenset({1})])
    assert {frozenset({1}), frozenset({2, 3})} == set(got)


def test_oversized_or_tree_is_decomposed_not_dropped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # An OR root is a disjunction, so each branch can be enumerated on its own
    # and the cut sets are identical. Dropping the whole tree at the cap threw
    # away the only tree derived from the target while keeping a generic
    # template's results. (#2507, #3313)
    monkeypatch.setattr(ata, "HAS_CLINGO", True)
    monkeypatch.setattr(ata, "_enumerate", _enumerate_without_clingo)
    leaves = [{"goal": f"leaf-{i}", "type": "LEAF", "feasibility": "high"}
              for i in range(ata._MAX_LEAVES + 1)]
    tm = {"attackTrees": [{"id": "boundary-derived", "root": {
        "goal": "g", "type": "OR", "children": leaves}}]}
    d = run_attack_tree_enumeration(tm).to_dict()
    assert d["status"] == "run"
    assert d["truncated"] == []
    assert len(d["scenarios"]) == ata._MAX_LEAVES + 1
    # Every scenario still names the whole tree's objective.
    assert {s["rootGoal"] for s in d["scenarios"]} == {"g"}


def test_unsplittable_and_subtree_is_still_reported_as_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An AND node's cut sets span its branches, so it cannot be decomposed.
    That case must stay visible rather than silently yielding no scenarios."""
    monkeypatch.setattr(ata, "HAS_CLINGO", True)
    leaves = [{"goal": f"leaf-{i}", "type": "LEAF", "feasibility": "high"}
              for i in range(ata._MAX_LEAVES + 1)]
    tm = {"attackTrees": [{"id": "BIG", "root": {
        "goal": "g", "type": "AND", "children": leaves}}]}
    d = run_attack_tree_enumeration(tm).to_dict()
    assert d["truncated"] == ["BIG"]
    assert d["scenarios"] == []
    assert "cannot be decomposed" in d["notes"]


def test_scenarios_record_whether_they_describe_this_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A template scenario describes the protocol class, not this contract.
    Reporting both without distinction let five flash-loan-governance scenarios
    stand as the analysis of a Cosmos bridge. (#3313)"""
    monkeypatch.setattr(ata, "HAS_CLINGO", True)
    monkeypatch.setattr(ata, "_enumerate", _enumerate_without_clingo)
    leaf = {"goal": "l", "type": "LEAF", "feasibility": "high"}
    tm = {"attackTrees": [
        {"id": "governance-takeover", "protocolType": "governance",
         "root": {"goal": "g", "type": "OR", "children": [leaf]}},
        {"id": "boundary-derived",
         "root": {"goal": "b", "type": "OR", "children": [leaf]}},
    ]}
    d = run_attack_tree_enumeration(tm).to_dict()
    origins = {s["treeId"]: s["derivedFrom"] for s in d["scenarios"]}
    assert origins == {"governance-takeover": "template",
                       "boundary-derived": "target"}
    assert "1 derived from this target" in d["notes"]


def test_an_all_template_run_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ata, "HAS_CLINGO", True)
    monkeypatch.setattr(ata, "_enumerate", _enumerate_without_clingo)
    leaf = {"goal": "l", "type": "LEAF", "feasibility": "high"}
    tm = {"attackTrees": [
        {"id": "governance-takeover", "protocolType": "governance",
         "root": {"goal": "g", "type": "OR", "children": [leaf]}},
    ]}
    d = run_attack_tree_enumeration(tm).to_dict()
    assert "every scenario comes from a protocol template" in d["notes"]


def test_no_attack_trees_is_distinguishable_from_no_scenarios(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # An empty threat model must say so in its notes rather than read as a tree
    # that enumerated to nothing. (#2507)
    monkeypatch.setattr(ata, "HAS_CLINGO", True)
    d = run_attack_tree_enumeration({"attackTrees": []}).to_dict()
    assert d["treesAnalyzed"] == 0
    assert d["notes"] == "no attack trees in the threat model"
