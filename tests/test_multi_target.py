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


# ── Medium: _dedupe_ids must not emit a duplicate when a generated suffix ──────
# collides with a pre-existing base (ids ["core", "core", "core-2"]).


def test_dedupe_ids_no_collision_with_preexisting_suffix():
    # acme/core -> "core"; beta/core -> "core" (renamed); gamma/core.2 -> "core-2"
    # (the "." slugs to "-"). The buggy code renamed t1 to "core-2" and then kept
    # t2's "core-2" as-is, duplicating the id.
    art = build_targets([
        _scope("acme/core"),
        _scope("beta/core"),
        _scope("gamma/core.2"),
    ])
    ids = [t.id for t in art.targets]
    assert len(ids) == len(set(ids)), f"duplicate target ids: {ids}"


def test_dedupe_collision_preserves_cross_target_signal():
    # Two distinct targets that both slug to the colliding "core-2" id share a
    # chain with divergent addresses. With the collision bug they overwrite each
    # other in the per-chain map and the shared/divergent signal is dropped.
    def eth(addr):
        return [{"name": "ethereum", "chainId": 1, "addresses": {"v": addr}}]

    art = build_targets([
        _scope("acme/core"),
        _scope("beta/core", chains=eth("0xAAA")),
        _scope("gamma/core.2", chains=eth("0xBBB")),
    ])
    assert art.crossTarget.sharedChains == ["ethereum"]
    dd = art.crossTarget.divergentDeployments
    assert len(dd) == 1
    assert len(dd[0].targets) == 2
    assert len(set(dd[0].targets)) == 2
    assert dd[0].divergentAddresses is True


# ── Medium: non-numeric chainId must degrade to 0, not crash ───────────────────


def test_hex_and_decimal_string_chain_id_coerced():
    a = _scope("acme/a", chains=[
        {"name": "eth", "chainId": "0x1", "addresses": {}},
        {"name": "poly", "chainId": "137", "addresses": {}},
    ])
    art = build_targets([a])
    by_name = {c.name: c.chainId for c in art.targets[0].chains}
    assert by_name["eth"] == 1
    assert by_name["poly"] == 137


def test_named_and_container_chain_id_degrade_to_zero():
    a = _scope("acme/a", chains=[
        {"name": "mainnet-chain", "chainId": "mainnet", "addresses": {}},
        {"name": "listy", "chainId": [1], "addresses": {}},
        {"name": "dicty", "chainId": {"id": 1}, "addresses": {}},
    ])
    # Must not raise (ValueError/TypeError) — a well-formed-but-stringly-typed
    # scope.json must degrade like corrupt input does.
    art = build_targets([a])
    by_name = {c.name: c.chainId for c in art.targets[0].chains}
    assert by_name["mainnet-chain"] == 0
    assert by_name["listy"] == 0
    assert by_name["dicty"] == 0


# ── Low: non-dict nested target/engagement/addresses must not crash ────────────


def test_non_dict_nested_objects_do_not_crash():
    scope = {
        "name": "acme",
        "target": "acme/core",          # string, not a dict
        "engagement": "acme-client",    # string, not a dict
        "chains": [
            {"name": "eth", "chainId": 1, "addresses": ["0xAAA"]},  # list, not dict
        ],
        "dependencies": [],
        "assumptions": [],
    }
    art = build_targets([scope])
    assert len(art.targets) == 1
    t = art.targets[0]
    assert t.repository == ""          # target was not a dict -> no repository
    assert t.chains[0].chainId == 1
    assert t.chains[0].addresses == {}  # addresses was a list -> dropped, no crash
    assert art.engagement.client == ""  # engagement was not a dict -> empty meta


def test_non_dict_engagement_override_degrades():
    art = build_targets([_scope("acme/a")], engagement="not-a-dict")
    assert art.engagement.client == ""


# ── Low: same physical chain (chainId) named by one target, unnamed by ─────────
# another must merge, not read as two chains.


def test_chain_merges_by_chain_id_when_one_target_leaves_it_unnamed():
    a = _scope("acme/a", chains=[
        {"name": "ethereum", "chainId": 1, "addresses": {"v": "0xAAA"}}])
    b = _scope("acme/b", chains=[
        {"name": "", "chainId": 1, "addresses": {"v": "0xBBB"}}])
    art = build_targets([a, b])
    # Same chainId -> one physical chain, shared across both targets.
    assert art.crossTarget.sharedChains == ["ethereum"]
    dd = art.crossTarget.divergentDeployments
    assert len(dd) == 1
    assert dd[0].chainId == 1
    assert sorted(dd[0].targets) == ["a", "b"]
    assert dd[0].divergentAddresses is True
    # Rollup must count it once, displayed by the known name.
    assert art.rollup.chainCount == 1
    assert art.rollup.chains == ["ethereum"]


def test_named_chain_missing_chain_id_borrows_id_from_sibling():
    a = _scope("acme/a", chains=[
        {"name": "ethereum", "chainId": 1, "addresses": {"v": "0xAAA"}}])
    b = _scope("acme/b", chains=[
        {"name": "ethereum", "chainId": 0, "addresses": {"v": "0xAAA"}}])
    art = build_targets([a, b])
    # Same name, one unpinned -> still one chain, addresses identical -> no drift.
    assert art.crossTarget.sharedChains == ["ethereum"]
    dd = art.crossTarget.divergentDeployments
    assert len(dd) == 1
    assert dd[0].chainId == 1
    assert dd[0].divergentAddresses is False
    assert art.rollup.chainCount == 1


# ── Low: scalar container fields must degrade, not raise ───────────────────────


def test_scalar_container_fields_degrade_instead_of_raising():
    # A hand-edited scope.json with a scalar where a list belongs ("chains": 1)
    # killed the whole run with an uncaught TypeError and wrote no artefact — the
    # `or []` guard only covers an explicit null. The auditor loses the entire
    # engagement roll-up over one malformed field. (#2832)
    scope = {
        "engagement": {"client": "Acme"},
        "target": {"repository": "acme/core", "framework": "foundry"},
        "inScope": 5,
        "chains": 1,
        "dependencies": 5,
        "assumptions": 5,
    }
    art = build_targets([scope])
    t = art.targets[0]
    assert t.inScope == []
    assert t.chains == []
    assert t.dependencies == []
    assert art.crossTarget.bridgeAssumptions == []
    assert art.rollup.chainCount == 0


def test_string_container_field_is_not_iterated_per_character():
    # A string is iterable, so the old `or []` guard would have silently turned
    # "inScope": "src/Vault.sol" into one entry per character rather than
    # degrading. (#2832)
    scope = {
        "target": {"repository": "acme/core"},
        "inScope": "src/Vault.sol",
        "assumptions": "The LayerZero bridge relayer is honest",
    }
    art = build_targets([scope])
    assert art.targets[0].inScope == []
    assert art.crossTarget.bridgeAssumptions == []


# ── Nit: address divergence must be judged per role, not on values alone ───────


def test_swapped_address_roles_read_as_divergent():
    # Target A's vault is target B's router and vice versa: the same *values*,
    # different contracts per role. Comparing only the flattened value set said
    # "Same chain reached by multiple targets." — telling the auditor there is
    # nothing to verify on exactly the divergent-deployment surface this
    # artefact exists to flag. (#3043)
    a = _scope("acme/a", chains=[{
        "name": "ethereum", "chainId": 1,
        "addresses": {"vault": "0xAAA", "router": "0xBBB"}}])
    b = _scope("acme/b", chains=[{
        "name": "ethereum", "chainId": 1,
        "addresses": {"vault": "0xBBB", "router": "0xAAA"}}])
    art = build_targets([a, b])
    dd = art.crossTarget.divergentDeployments
    assert len(dd) == 1
    assert dd[0].divergentAddresses is True
    assert "differing declared" in dd[0].note


def test_differing_address_roles_read_as_divergent():
    # Same address, declared under a different role name in each target — the
    # role sets themselves diverge. (#3043)
    a = _scope("acme/a", chains=[
        {"name": "op", "chainId": 10, "addresses": {"vault": "0xAAA"}}])
    b = _scope("acme/b", chains=[
        {"name": "op", "chainId": 10, "addresses": {"router": "0xAAA"}}])
    art = build_targets([a, b])
    assert art.crossTarget.divergentDeployments[0].divergentAddresses is True


def test_reordered_address_list_under_one_role_is_not_divergent():
    # Role-keyed comparison must stay order-insensitive within a role, or a
    # reshuffled list would raise a false divergence alarm. (#3043)
    a = _scope("acme/a", chains=[
        {"name": "op", "chainId": 10, "addresses": {"vaults": ["0xAAA", "0xBBB"]}}])
    b = _scope("acme/b", chains=[
        {"name": "op", "chainId": 10, "addresses": {"vaults": ["0xBBB", "0xAAA"]}}])
    art = build_targets([a, b])
    assert art.crossTarget.divergentDeployments[0].divergentAddresses is False


# ── Nit: same-named but physically distinct chains need distinct labels ────────


def test_same_named_distinct_chains_are_disambiguated_by_chain_id():
    # Two different chains both named "l2" (ids 10 and 8453) emitted two
    # identical `l2` entries in rollup.chains / sharedChains — the rendered
    # report showed two indistinguishable bullets and set(chains) disagreed with
    # chainCount. (#3047)
    def l2(chain_id, addr):
        return [{"name": "l2", "chainId": chain_id, "addresses": {"v": addr}}]

    art = build_targets([
        _scope("acme/a", chains=l2(10, "0xAAA")),
        _scope("acme/b", chains=l2(10, "0xAAA")),
        _scope("acme/c", chains=l2(8453, "0xCCC")),
        _scope("acme/d", chains=l2(8453, "0xCCC")),
    ])
    assert art.rollup.chainCount == 2
    assert len(set(art.rollup.chains)) == art.rollup.chainCount
    assert sorted(art.rollup.chains) == ["l2 (10)", "l2 (8453)"]
    assert sorted(art.crossTarget.sharedChains) == ["l2 (10)", "l2 (8453)"]
    assert {d.chain for d in art.crossTarget.divergentDeployments} == {
        "l2 (10)", "l2 (8453)"}


def test_unique_chain_name_keeps_plain_label():
    # Only colliding names are qualified — the ordinary case must not grow a
    # chainId suffix. (#3047)
    a = _scope("acme/a", chains=[{"name": "ethereum", "chainId": 1, "addresses": {}}])
    b = _scope("acme/b", chains=[{"name": "base", "chainId": 8453, "addresses": {}}])
    art = build_targets([a, b])
    assert art.rollup.chains == ["ethereum", "base"]


# ── Nit: bridge keyword matching over CamelCase names and bare "canonical" ────


def test_camelcase_contract_names_are_recognised_as_bridge_assumptions():
    # An assumption that literally names a bridge contract ("the L1StandardBridge
    # is trusted") was dropped from crossTarget.bridgeAssumptions because the \b
    # anchors never fire inside CamelCase — the cross-chain trust the auditor
    # most needs to see went missing. (#3049)
    hits = [
        "Messages delivered by the L2Bridge are authentic.",
        "The L1StandardBridge is trusted.",
        "The CrossChainMessenger delivers messages in order.",
        "The OP Stack sequencer never censors.",
    ]
    art = build_targets([_scope("acme/a", assumptions=hits)])
    assert art.crossTarget.bridgeAssumptions == hits


def test_bare_canonical_no_longer_reads_as_a_bridge_assumption():
    # "The canonical ordering of settlement events is preserved." is not a
    # cross-chain trust assumption; surfacing it as one is a false alarm that
    # costs the auditor as much as a missed assumption. Only canonical + a
    # cross-domain noun counts. (#3049)
    art = build_targets([_scope("acme/a", assumptions=[
        "The canonical ordering of settlement events is preserved.",
        "Owner is trusted",
        "The canonical token is minted only by the escrow.",
    ])])
    assert art.crossTarget.bridgeAssumptions == [
        "The canonical token is minted only by the escrow."]


# ── Nit: per-target name must identify the target, not the client ─────────────


def test_target_name_prefers_repository_over_engagement_client():
    # A real ScopeArtefact has no top-level `name`, so preferring
    # engagement.client labelled every target "Acme" — the Name column in
    # targets.md carried zero information for exactly the multi-target case the
    # artefact exists for. (#3052)
    art = build_targets([
        _scope("github.com/acme/core.git"),
        _scope("github.com/acme/periphery"),
    ])
    assert [t.name for t in art.targets] == ["core", "periphery"]
    assert art.engagement.client == "Acme"


def test_target_name_falls_back_to_client_without_repository():
    # Client stays as a last resort before the positional default. (#3052)
    art = build_targets([_scope("")])
    assert art.targets[0].name == "Acme"
