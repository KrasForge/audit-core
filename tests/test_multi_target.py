"""Lock-in tests for Phase 0M — multi-target / monorepo engagement roll-up (#1303).

Pure, offline: exercises :func:`build_targets` over per-target scope dicts.
"""

from __future__ import annotations

from audit_core.models import TargetsArtefact
from audit_core.phases.p0_scoping.multi_target import build_targets


def _scope(repo, commit="", chains=None, deps=None, assumptions=None, client="Acme"):
    return {
        "engagement": {"client": client, "type": "audit", "platform": "evm"},
        "target": {"repository": repo, "commit": commit, "framework": "foundry"},
        "inScope": ["src/"],
        "chains": chains or [],
        "dependencies": deps or [],
        "assumptions": assumptions or [],
    }


def test_empty_input_is_wellformed():
    art = build_targets([])
    assert isinstance(art, TargetsArtefact)
    d = art.to_dict()
    assert d["rollup"]["targetCount"] == 0
    assert d["targets"] == []
    assert d["crossTarget"]["divergentDeployments"] == []


def test_targets_normalised_with_stable_ids():
    art = build_targets([
        _scope("github.com/acme/core.git", commit="abc123"),
        _scope("github.com/acme/periphery"),
    ])
    ids = [t.id for t in art.targets]
    assert ids == ["core", "periphery"]
    assert art.targets[0].commit == "abc123"
    assert art.rollup.targetCount == 2
    assert art.engagement.client == "Acme"


def test_duplicate_ids_are_disambiguated():
    art = build_targets([_scope("acme/core"), _scope("other/core")])
    assert [t.id for t in art.targets] == ["core", "core-2"]


def test_shared_chain_flagged_and_addresses_divergence():
    a = _scope("acme/a", chains=[
        {"name": "ethereum", "chainId": 1, "addresses": {"vault": "0xAAA"}}])
    b = _scope("acme/b", chains=[
        {"name": "ethereum", "chainId": 1, "addresses": {"vault": "0xBBB"}},
        {"name": "arbitrum", "chainId": 42161, "addresses": {}}])
    art = build_targets([a, b])
    assert art.crossTarget.sharedChains == ["ethereum"]
    dd = art.crossTarget.divergentDeployments
    assert len(dd) == 1
    assert dd[0].chain == "ethereum"
    assert dd[0].chainId == 1
    assert sorted(dd[0].targets) == ["a", "b"]
    assert dd[0].divergentAddresses is True
    # arbitrum only on one target -> not shared/divergent
    assert "arbitrum" not in art.crossTarget.sharedChains
    assert art.rollup.chainCount == 2


def test_same_addresses_not_flagged_divergent():
    addrs = {"vault": "0xabc"}
    a = _scope("acme/a", chains=[{"name": "op", "chainId": 10, "addresses": addrs}])
    b = _scope("acme/b", chains=[{"name": "op", "chainId": 10, "addresses": addrs}])
    art = build_targets([a, b])
    dd = art.crossTarget.divergentDeployments
    assert len(dd) == 1
    assert dd[0].divergentAddresses is False


def test_shared_dependency_drift():
    a = _scope("acme/a", deps=[
        {"name": "openzeppelin", "version": "5.0.0", "type": "npm"},
        {"name": "solmate", "version": "6", "type": "submodule"}])
    b = _scope("acme/b", deps=[
        {"name": "openzeppelin", "version": "4.9.0", "type": "npm"},
        {"name": "solmate", "version": "6", "type": "submodule"}])
    art = build_targets([a, b])
    by_name = {x.name: x for x in art.crossTarget.sharedDependencyDrift}
    assert by_name["openzeppelin"].drift is True
    assert by_name["openzeppelin"].versions == ["4.9.0", "5.0.0"]
    assert sorted(by_name["openzeppelin"].targets) == ["a", "b"]
    # solmate shared but pinned identically -> no drift
    assert by_name["solmate"].drift is False


def test_unshared_dependency_not_reported():
    a = _scope("acme/a", deps=[{"name": "only-a", "version": "1", "type": "npm"}])
    b = _scope("acme/b", deps=[])
    art = build_targets([a, b])
    assert art.crossTarget.sharedDependencyDrift == []


def test_bridge_assumptions_surfaced_and_deduped():
    a = _scope("acme/a", assumptions=[
        "The LayerZero bridge relayer is honest", "Owner is trusted"])
    b = _scope("acme/b", assumptions=["The LayerZero bridge relayer is honest"])
    art = build_targets([a, b])
    assert art.crossTarget.bridgeAssumptions == [
        "The LayerZero bridge relayer is honest"]


def test_engagement_override():
    art = build_targets(
        [_scope("acme/a", client="Ignored")],
        engagement={"client": "Override", "type": "review"})
    assert art.engagement.client == "Override"
    assert art.engagement.type == "review"


def test_rollup_frameworks_and_chains():
    a = _scope("acme/a", chains=[{"name": "ethereum", "chainId": 1, "addresses": {}}])
    b = _scope("acme/b", chains=[{"name": "base", "chainId": 8453, "addresses": {}}])
    art = build_targets([a, b])
    assert art.rollup.chains == ["ethereum", "base"]
    assert art.rollup.frameworks == ["foundry"]
