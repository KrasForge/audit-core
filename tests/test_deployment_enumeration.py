"""Lock-in tests for phase 0.6 on-chain probing (#891).

Covers the two documented 0.6 core capabilities added to ``probe_onchain``:
  1. same-address cross-chain probing → UNDECLARED chain discovery,
  2. factory / beacon child enumeration.

All ``cast`` access is mocked via ``which`` / ``run`` — NO real network.
"""

from __future__ import annotations

import json

import audit_core.phases.p0_scoping.deployment_enumeration as mod
from audit_core.models import ContractInstance, FactoryEntry

_A_SEED = "0x1111111111111111111111111111111111111111"
_A_IMPL = "0x2222222222222222222222222222222222222222"
_A_CHILD1 = "0x3333333333333333333333333333333333333333"
_A_CHILD2 = "0x4444444444444444444444444444444444444444"
_A_BEACON = "0x5555555555555555555555555555555555555555"


class _Proc:
    def __init__(self, stdout: str = "", returncode: int = 0) -> None:
        self.stdout = stdout
        self.stderr = ""
        self.returncode = returncode


def _word(addr: str) -> str:
    """ABI-encode an address as a left-padded 32-byte word."""
    return "0x" + "0" * 24 + addr[2:]


# ── 1. same-address cross-chain probing ─────────────────────────────────────


def test_cross_chain_probe_records_undeclared_chain(tmp_path, monkeypatch):
    """A seed address with live bytecode on an UNDECLARED chain is recorded as
    a discovered chain; empty code on a chain is not."""
    seeds = [ContractInstance(address=_A_SEED, chain="ethereum")]

    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] != "code":
            return _Proc(stdout="", returncode=1)   # not a proxy/beacon/diamond
        # cmd == ["cast", "code", <addr>, "--rpc-url", <rpc>]
        rpc = cmd[cmd.index("--rpc-url") + 1]
        if rpc == "https://base.example":
            return _Proc(stdout="0x6001600101")   # non-empty bytecode
        return _Proc(stdout="0x")                 # empty on the others

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    result = mod.probe_onchain(
        seeds, tmp_path, rpc="https://eth.example",
        declared_chains={"ethereum"},
        chain_rpcs={
            "base": "https://base.example",       # undeclared → discovered
            "arbitrum": "https://arb.example",     # undeclared → empty code
            "ethereum": "https://eth.example",     # declared → skipped
        },
    )

    assert len(result.discovered) == 1
    disc = result.discovered[0]
    assert disc.chain == "base"
    assert disc.chainId == 8453          # resolved from the chain registry
    assert disc.address == _A_SEED
    assert disc.source == "onchain-crosschain"


def test_cross_chain_probe_skips_declared_chains(tmp_path, monkeypatch):
    """Declared chains are never probed cross-chain even if code is present."""
    seeds = [ContractInstance(address=_A_SEED, chain="ethereum")]
    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run",
                        lambda *a, **k: _Proc(stdout="0xdeadbeef"))

    result = mod.probe_onchain(
        seeds, tmp_path, rpc="https://eth.example",
        declared_chains={"ethereum", "base"},
        chain_rpcs={"ethereum": "https://eth.example",
                    "base": "https://base.example"},
    )
    assert result.discovered == []


# ── 2a. beacon child enumeration ────────────────────────────────────────────


def test_beacon_child_impl_enumerated(tmp_path, monkeypatch):
    """A beacon's implementation() is resolved and recorded as a child."""
    insts = [ContractInstance(address=_A_SEED, chain="ethereum")]

    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "implementation":
            return _Proc(stdout="", returncode=1)          # not a UUPS proxy
        if cmd[1] == "storage":
            return _Proc(stdout=_word(_A_BEACON))          # beacon slot set
        if cmd[1] == "call" and "implementation()(address)" in cmd:
            return _Proc(stdout=_A_IMPL)                    # beacon impl
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    result = mod.probe_onchain(insts, tmp_path, rpc="https://eth.example")

    assert insts[0].kind == "beacon"
    children = [c for c in result.children if c.source == "onchain-beacon"]
    assert len(children) == 1
    assert children[0].address == _A_IMPL
    assert children[0].kind == "implementation"


# ── 2b. factory child enumeration ───────────────────────────────────────────


def test_factory_children_extracted_from_logs(tmp_path, monkeypatch):
    """cast logs child-creation events → created addresses extracted."""
    factory_addr = "0x6666666666666666666666666666666666666666"
    factories = [FactoryEntry(
        address=factory_addr, chain="ethereum",
        childEvent="InstanceDeployed(address)")]

    logs = (
        "- address: " + factory_addr + "\n"
        "  topics: [\n"
        "        0xabc0000000000000000000000000000000000000000000000000000000000000\n"
        "        " + _word(_A_CHILD1) + "\n"
        "  ]\n"
        "  data: 0x\n"
        "- address: " + factory_addr + "\n"
        "  topics: [\n"
        "        0xabc0000000000000000000000000000000000000000000000000000000000000\n"
        "        " + _word(_A_CHILD2) + "\n"
        "  ]\n"
        "  data: 0x\n"
    )

    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "logs":
            return _Proc(stdout=logs)
        return _Proc(stdout="", returncode=1)   # no proxy/beacon/diamond

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    result = mod.probe_onchain(
        [], tmp_path, "https://eth.example", factories=factories)

    kids = [c for c in result.children if c.source == "onchain-factory"]
    got = {c.address for c in kids}
    assert got == {_A_CHILD1, _A_CHILD2}
    assert all(c.kind == "clone" for c in kids)
    assert factories[0].childCount == 2


# ── 3. offline / absent cast → clean no-op ──────────────────────────────────


def test_offline_absent_cast_is_noop(tmp_path, monkeypatch):
    """cast absent → empty ProbeResult, no crash, no run() calls."""
    called = []
    monkeypatch.setattr(mod, "which", lambda name: False)
    monkeypatch.setattr(mod, "run",
                        lambda *a, **k: called.append(a) or _Proc())

    insts = [ContractInstance(address=_A_SEED, chain="ethereum")]
    result = mod.probe_onchain(
        insts, tmp_path, rpc="https://eth.example",
        factories=[FactoryEntry(address=_A_SEED, chain="ethereum")],
        declared_chains={"ethereum"},
        chain_rpcs={"base": "https://base.example"},
    )

    assert result.pairs == []
    assert result.discovered == []
    assert result.children == []
    assert called == []            # never shelled out to cast


def test_run_deployment_set_offline_unchanged(tmp_path, monkeypatch):
    """Offline run_deployment_set leaves the new fields empty (unchanged)."""
    monkeypatch.setattr(mod, "which", lambda name: False)
    scope = {"chains": [{"name": "ethereum", "addresses": {"v": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope)  # no rpc → offline
    assert dset.onchainProbed is False
    assert dset.discoveredChains == []
    assert dset.enumeratedChildren == []


# ── 4. orchestrator wiring with RPC ─────────────────────────────────────────


def test_run_deployment_set_wires_probe_and_declared_not_discovered(
        tmp_path, monkeypatch):
    """Orchestrator wires probe_onchain: onchainProbed True, and a chain the
    client DID declare (in scope.chains) is never flagged as discovered even
    when it has an rpcUrl and live code — only truly undeclared chains are."""
    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "code":
            return _Proc(stdout="0x6001")   # live everywhere probed
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    scope = {"chains": [
        {"name": "ethereum", "addresses": {"vault": _A_SEED}},
        {"name": "base", "rpcUrl": "https://base.example"},
    ]}
    dset = mod.run_deployment_set(tmp_path, scope, rpc="https://eth.example")
    assert dset.onchainProbed is True
    # Both ethereum and base are declared in scope.chains → neither is an
    # "undeclared" discovery; candidate RPCs are drawn from chains the client
    # did NOT name (registry-sourced), so no false-positive discovery here.
    assert all(c.chain not in ("ethereum", "base")
               for c in dset.discoveredChains)


# ── 5. broadcast run-latest.json shape validation (Medium) ──────────────────


def _write_broadcast(tmp_path, script: str, chain_id: str, payload) -> None:
    """Drop a broadcast/<script>/<chainId>/run-latest.json with any payload."""
    d = tmp_path / "broadcast" / script / chain_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "run-latest.json").write_text(json.dumps(payload))


def test_broadcast_malformed_shapes_do_not_crash(tmp_path):
    """A malformed run-latest.json (bare list, non-list transactions, non-dict
    tx element, non-string address) is skipped without an AttributeError; the
    one well-formed artifact still yields its instance."""
    _write_broadcast(tmp_path, "A.s.sol", "1", [])                     # bare list
    _write_broadcast(tmp_path, "B.s.sol", "1", {"transactions": [123]})  # bad tx
    _write_broadcast(tmp_path, "C.s.sol", "1", {"transactions": "nope"})  # not list
    _write_broadcast(tmp_path, "D.s.sol", "1",
                     {"transactions": [{"contractAddress": 42}]})       # non-str addr
    _write_broadcast(tmp_path, "E.s.sol", "1", {
        "chain": 1,
        "transactions": [
            {"contractAddress": _A_SEED, "contractName": "Vault"},
            {"contractAddress": _A_IMPL, "contractName": {"bad": "shape"}},
        ],
    })

    instances = mod.enumerate_deployment_artifacts(tmp_path)   # must not raise
    by_addr = {i.address: i for i in instances}
    assert _A_SEED in by_addr
    assert by_addr[_A_SEED].label == "Vault"
    assert by_addr[_A_SEED].chain == "ethereum"
    # non-string contractName degrades to empty label, not a crash
    assert _A_IMPL in by_addr
    assert by_addr[_A_IMPL].label == ""


def test_deployments_non_string_address_does_not_crash(tmp_path):
    """A deployments/*.json with a non-string ``address`` is skipped (no
    ``.lower()`` crash); a well-formed sibling is still ingested (Low)."""
    dep = tmp_path / "deployments" / "mainnet"
    dep.mkdir(parents=True, exist_ok=True)
    (dep / "Bad.json").write_text(json.dumps({"address": 12345}))
    (dep / "Good.json").write_text(json.dumps({"address": _A_SEED}))

    instances = mod.enumerate_deployment_artifacts(tmp_path)   # must not raise
    addrs = {i.address for i in instances}
    assert _A_SEED in addrs
    assert len(instances) == 1


# ── 6. diamond facet enumeration (Medium) ───────────────────────────────────


def test_diamond_facets_enumerated_from_plain_addresses(tmp_path, monkeypatch):
    """facetAddresses()(address[]) decodes to PLAIN addresses, not left-padded
    log words — they must be extracted (was zero facets via the log parser)."""
    insts = [ContractInstance(address=_A_SEED, chain="ethereum")]
    facets_out = f"[{_A_CHILD1}, {_A_CHILD2}]"

    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "call" and "facetAddresses()(address[])" in cmd:
            return _Proc(stdout=facets_out)
        return _Proc(stdout="", returncode=1)   # not proxy/beacon

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    result = mod.probe_onchain(insts, tmp_path, rpc="https://eth.example")

    assert insts[0].kind == "diamond"
    facets = [c for c in result.children if c.source == "onchain-diamond"]
    assert {c.address for c in facets} == {_A_CHILD1, _A_CHILD2}
    assert all(c.kind == "implementation" for c in facets)


def test_addresses_from_call_vs_logs_parsers():
    """The plain-address parser reads a decoded array; the log-word parser
    (32-byte left-padded words) finds nothing in that same plain text."""
    plain = f"[{_A_CHILD1}, {_A_CHILD2}]"
    assert mod._addresses_from_call(plain) == [_A_CHILD1, _A_CHILD2]
    assert mod._addresses_from_logs(plain) == []
    # and vice-versa: a padded log word is a word, not a plain-array entry
    word = _word(_A_CHILD1)
    assert mod._addresses_from_logs(word) == [_A_CHILD1]


# ── 7. cross-chain probe is live through the orchestrator (Medium) ──────────


def test_build_chain_rpcs_sources_undeclared_registry_chains():
    """_build_chain_rpcs draws candidate RPCs from the registry (via the public
    fallback) so undeclared chains are actually probeable — previously empty."""
    rpcs = mod._build_chain_rpcs({"chains": []}, "https://eth.example")
    assert rpcs.get("arbitrum") == mod._PUBLIC_RPC["arbitrum"]
    assert rpcs.get("base") == mod._PUBLIC_RPC["base"]
    # a client-supplied rpcUrl overrides the registry fallback
    rpcs2 = mod._build_chain_rpcs(
        {"chains": [{"name": "base", "rpcUrl": "https://custom.base"}]}, "d")
    assert rpcs2["base"] == "https://custom.base"
    # a non-dict scope.chains entry is skipped, not crashed on
    rpcs3 = mod._build_chain_rpcs(
        {"chains": ["ethereum", {"name": "base", "rpcUrl": "u"}]}, "d")
    assert rpcs3["base"] == "u"


def test_run_deployment_set_discovers_undeclared_chain_end_to_end(
        tmp_path, monkeypatch):
    """Through run_deployment_set (not a hand-built probe_onchain call), a seed
    address that has live bytecode on an UNDECLARED registry chain is recorded
    in discoveredChains — the headline 0.6 defense actually fires."""
    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "code":
            rpc = cmd[cmd.index("--rpc-url") + 1]
            if rpc == mod._PUBLIC_RPC["arbitrum"]:
                return _Proc(stdout="0x6001")      # live on undeclared arbitrum
            return _Proc(stdout="0x")              # empty elsewhere
        return _Proc(stdout="", returncode=1)      # not proxy/beacon/diamond

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    scope = {"chains": [{"name": "ethereum", "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope, rpc="https://eth.example")

    discovered = {d.chain: d for d in dset.discoveredChains}
    assert "arbitrum" in discovered
    assert discovered["arbitrum"].chainId == 42161
    assert discovered["arbitrum"].address == _A_SEED
    assert discovered["arbitrum"].source == "onchain-crosschain"
    assert "ethereum" not in discovered          # declared → never discovered


# ── 8. orchestrator robustness + dedup + chainId (Low) ──────────────────────


def test_run_deployment_set_tolerates_malformed_scope_and_intake(tmp_path):
    """Non-dict scope.chains entries, a non-dict questionnaire, and non-list
    deploymentTargets all degrade rather than crashing; a well-formed chain
    entry is still ingested (Low)."""
    scope = {"chains": [
        "ethereum",                                       # non-dict → skipped
        {"name": "base", "addresses": {"v": _A_SEED}},    # well-formed
        {"name": "arbitrum", "addresses": ["not-a-dict"]},  # addresses not dict
    ]}
    intake = {"questionnaire": {"deploymentTargets": "eth"}}  # targets not list

    dset = mod.run_deployment_set(tmp_path, scope, intake)    # must not raise
    all_addrs = {i.address for c in dset.chains for i in c.instances}
    assert _A_SEED in all_addrs

    # a non-dict intake as a whole is tolerated too
    dset2 = mod.run_deployment_set(tmp_path, {"chains": []}, ["bad-intake"])
    assert dset2.onchainProbed is False


def test_scope_address_deduped_against_artifact(tmp_path):
    """An address present in both a broadcast artifact and scope.chains yields a
    single ContractInstance row, not a duplicate (Low)."""
    _write_broadcast(tmp_path, "Deploy.s.sol", "1", {
        "chain": 1,
        "transactions": [{"contractAddress": _A_SEED, "contractName": "Vault"}],
    })
    scope = {"chains": [{"name": "ethereum", "addresses": {"dup": _A_SEED}}]}

    dset = mod.run_deployment_set(tmp_path, scope)          # offline
    rows = [i for c in dset.chains for i in c.instances
            if i.address == _A_SEED]
    assert len(rows) == 1


def test_deployment_chain_chainid_populated(tmp_path):
    """DeploymentChain.chainId is resolved from the registry (was always 0)."""
    scope = {"chains": [
        {"name": "ethereum", "addresses": {"v": _A_SEED}},
        {"name": "arbitrum", "addresses": {"w": _A_IMPL}},
    ]}
    dset = mod.run_deployment_set(tmp_path, scope)          # offline
    ids = {c.name: c.chainId for c in dset.chains}
    assert ids["ethereum"] == 1
    assert ids["arbitrum"] == 42161


# ── 7. dedup / discovery regressions from the 0.6 fixes (#1746 re-review) ────


def test_scope_same_address_dedup_is_per_chain(tmp_path):
    """Scope-address dedup is keyed on (chain, address): the SAME address on two
    different chains is a legitimate CREATE2/deterministic cross-chain
    deployment and must be kept once per chain, while a repeat on the SAME chain
    still collapses to a single instance. Address-only dedup (the pre-fix
    behavior) silently dropped the second chain's instance."""
    scope = {"chains": [
        {"name": "ethereum", "addresses": {"vault": _A_SEED, "alias": _A_SEED}},
        {"name": "base", "addresses": {"vault": _A_SEED}},
    ]}
    dset = mod.run_deployment_set(tmp_path, scope)          # offline
    by_name = {c.name: c for c in dset.chains}
    eth_hits = [i for i in by_name["ethereum"].instances
                if i.address == _A_SEED]
    base_hits = [i for i in by_name["base"].instances
                 if i.address == _A_SEED]
    assert len(eth_hits) == 1      # same-chain repeat collapsed
    assert len(base_hits) == 1     # cross-chain instance preserved (regression)


def test_same_address_map_groups_cross_chain_deployment(tmp_path):
    """The CREATE2/deterministic same-address → chains map groups one address that
    lives on >=2 chains into one logical multi-instance contract (#1977)."""
    other = "0x" + "2" * 40
    scope = {"chains": [
        {"name": "ethereum", "addresses": {"vault": _A_SEED, "router": other}},
        {"name": "arbitrum", "addresses": {"vault": _A_SEED}},
    ]}
    dset = mod.run_deployment_set(tmp_path, scope)              # offline
    groups = {g.address: g for g in dset.sameAddressMap}
    # the vault at the same address on 2 chains is grouped; the router (1 chain) is not
    assert _A_SEED in groups
    assert sorted(groups[_A_SEED].chains) == ["arbitrum", "ethereum"]
    assert groups[_A_SEED].likelyCreate2 is True
    assert other not in groups


def test_instance_storage_independent_defaults_true(tmp_path):
    scope = {"chains": [{"name": "ethereum", "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope)
    inst = dset.chains[0].instances[0]
    assert inst.storageIndependent is True


def test_declared_alias_chain_not_reported_as_discovered(tmp_path, monkeypatch):
    """A chain declared by a registry ALIAS ("mainnet" for ethereum) must not be
    surfaced as an *undeclared* cross-chain discovery. declared_chains is
    canonicalized through the registry so it matches the canonical candidate key
    ("ethereum") in chain_rpcs; without it the ethereum public-RPC candidate
    fires and wrongly reports the client's own declared chain as discovered."""
    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "code":
            return _Proc(stdout="0x6001")      # live code wherever probed
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    scope = {"chains": [{"name": "mainnet", "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope, rpc="https://eth.example")
    assert dset.onchainProbed is True
    assert all(c.chain != "ethereum" for c in dset.discoveredChains)


def test_chain_56_maps_to_canonical_bsc() -> None:
    # #phase-0 review: _CHAIN_NAMES must use the registry canonical name so a
    # chain-56 broadcast artifact groups with a scope.chains entry named "bsc"
    # (and lines up with the "bsc"-keyed _PUBLIC_RPC candidate). "bnb" is only
    # a registry alias and split the (chain, address) dedup key.
    from audit_core import chains as chain_registry
    assert mod._chain_name("56") == "bsc"
    assert chain_registry.CHAINS["bsc"].chain_id == 56
    # every hardcoded id→name must equal the registry's canonical name
    for cid, name in mod._CHAIN_NAMES.items():
        prof = chain_registry.resolve(int(cid))
        if prof is not None:
            assert prof.name == name, f"{cid} -> {name} != canonical {prof.name}"
