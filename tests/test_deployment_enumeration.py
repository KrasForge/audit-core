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


_ZERO_WORD = "0x" + "0" * 64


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
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")                        # rpc reachable
        if cmd[1] == "implementation":
            return _Proc(stdout="", returncode=1)          # not a UUPS proxy
        if cmd[1] == "storage" and mod.ERC1967_IMPL_SLOT in cmd:
            return _Proc(stdout=_ZERO_WORD)                 # impl slot empty
        if cmd[1] == "storage" and mod.ERC1967_BEACON_SLOT in cmd:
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
        childEvent="InstanceDeployed(address)", createsVia="clone")]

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
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")            # rpc reachable
        if cmd[1] == "logs":
            return _Proc(stdout=logs)
        # Every candidate child is now code-verified before it is reported, so
        # the fake has to answer `cast code` for the two real children. (#3702)
        if cmd[1] == "code" and cmd[2] in (_A_CHILD1, _A_CHILD2):
            return _Proc(stdout="0x6080604052")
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
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")        # rpc reachable
        if cmd[1] == "code":
            return _Proc(stdout="0x6001")   # live everywhere probed
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    scope = {"chains": [
        {"name": "ethereum", "addresses": {"vault": _A_SEED}},
        {"name": "base", "rpcUrl": "https://base.example"},
    ]}
    dset = mod.run_deployment_set(tmp_path, scope, rpc="https://eth.example",
                                  allow_public_rpc=True)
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
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")            # rpc reachable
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
    fallback) so undeclared chains are actually probeable — previously empty.
    The public fallback is now opt-in (allow_public), so the default map carries
    only registry-/scope-supplied endpoints. (#2776)"""
    rpcs = mod._build_chain_rpcs(
        {"chains": []}, "https://eth.example", allow_public=True)
    assert rpcs.get("arbitrum") == mod._PUBLIC_RPC["arbitrum"]
    assert rpcs.get("base") == mod._PUBLIC_RPC["base"]
    # a client-supplied rpcUrl overrides the registry fallback
    rpcs2 = mod._build_chain_rpcs(
        {"chains": [{"name": "base", "rpcUrl": "https://custom.base"}]}, "d",
        allow_public=True)
    assert rpcs2["base"] == "https://custom.base"
    # a non-dict scope.chains entry is skipped, not crashed on
    rpcs3 = mod._build_chain_rpcs(
        {"chains": ["ethereum", {"name": "base", "rpcUrl": "u"}]}, "d",
        allow_public=True)
    assert rpcs3["base"] == "u"


def test_run_deployment_set_discovers_undeclared_chain_end_to_end(
        tmp_path, monkeypatch):
    """Through run_deployment_set (not a hand-built probe_onchain call), a seed
    address that has live bytecode on an UNDECLARED registry chain is recorded
    in discoveredChains — the headline 0.6 defense actually fires."""
    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")               # rpc reachable
        if cmd[1] == "code":
            rpc = cmd[cmd.index("--rpc-url") + 1]
            if rpc == mod._PUBLIC_RPC["arbitrum"]:
                return _Proc(stdout="0x6001")      # live on undeclared arbitrum
            return _Proc(stdout="0x")              # empty elsewhere
        return _Proc(stdout="", returncode=1)      # not proxy/beacon/diamond

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    scope = {"chains": [{"name": "ethereum", "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope, rpc="https://eth.example",
                                  allow_public_rpc=True)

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
    assert other not in groups
    # `likelyCreate2 is True` here used to assert the dataclass default rather
    # than behaviour. With no broadcast deploy record the heuristic still says
    # "likely", but that is now a computed fallback and must be declared as
    # assumed in `unresolved` instead of passing for a measured result. (#3102)
    assert groups[_A_SEED].likelyCreate2 is True
    assert any("CREATE2 provenance assumed" in u and _A_SEED in u
               for u in dset.unresolved)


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
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")           # rpc reachable
        if cmd[1] == "code":
            return _Proc(stdout="0x6001")      # live code wherever probed
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    scope = {"chains": [{"name": "mainnet", "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope, rpc="https://eth.example",
                                  allow_public_rpc=True)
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


# ── 9. p0 review round: reachability, canonicalisation, egress ──────────────


def _write(path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


_FACTORY_SRC = (
    "contract Factory {\n"
    "  event VaultDeployed(address vault, address owner);\n"
    "  function createVault(address owner) external returns (address v) {\n"
    "    v = Clones.clone(impl); emit VaultDeployed(v, owner);\n"
    "  }\n"
    "}\n"
)


def test_factory_children_enumerated_through_run_deployment_set(
        tmp_path, monkeypatch):
    # detect_source_shapes is the only FactoryEntry producer and always set
    # address="", while probe_onchain skips every factory whose address fails
    # _valid_addr — so documented 0.6 step 4 (factory child enumeration) was
    # unreachable through run_deployment_set: zero `cast logs` calls and
    # childCount stuck at -1 on every real run. (#2579)
    factory_addr = "0x6666666666666666666666666666666666666666"
    _write(tmp_path / "src" / "Factory.sol", _FACTORY_SRC)
    _write_broadcast(tmp_path, "Deploy.s.sol", "1", {
        "chain": 1,
        "transactions": [
            {"contractAddress": factory_addr, "contractName": "Factory"},
        ],
    })
    logs = (
        "- address: " + factory_addr + "\n"
        "  data: " + _word(_A_CHILD1) + "\n"
        "- address: " + factory_addr + "\n"
        "  data: " + _word(_A_CHILD2) + "\n"
    )
    calls = []

    def _fake_run(cmd, cwd, timeout=600, env=None):
        calls.append(cmd)
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        if cmd[1] == "logs":
            return _Proc(stdout=logs)
        # A candidate is only reported as a child once it is shown to hold
        # code, so the fake answers `cast code` for the two clones. (#3702)
        if cmd[1] == "code" and cmd[2] in (_A_CHILD1, _A_CHILD2):
            return _Proc(stdout="0x363d3d37363d3d3d363d73")
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    dset = mod.run_deployment_set(
        tmp_path, {"chains": []}, rpc="https://eth.example")

    assert any(c[1] == "logs" for c in calls)      # step 4 actually ran
    assert dset.factories[0].address == factory_addr
    assert dset.factories[0].chain == "ethereum"
    assert dset.factories[0].childCount == 2
    kids = {c.address for c in dset.enumeratedChildren
            if c.source == "onchain-factory"}
    assert kids == {_A_CHILD1, _A_CHILD2}


def test_unjoined_factory_records_that_step4_did_not_run(tmp_path, monkeypatch):
    # A factory seen only in source (no deployed address to join to) cannot be
    # enumerated; childCount -1 plus an empty child list must not read as "this
    # factory spawned nothing" — the gap is recorded. (#2579)
    _write(tmp_path / "src" / "Factory.sol", _FACTORY_SRC)

    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    dset = mod.run_deployment_set(
        tmp_path, {"chains": []}, rpc="https://eth.example")
    assert dset.factories[0].childCount == -1
    assert any("child enumeration" in u for u in dset.unresolved)


#: A registry that DEPLOYS NOTHING but whose `createOrder` matches the factory
#: hint, and which declares no child-creation event — the BOB Gateway offramp
#: shape. Its "children" are struct records in a mapping. (#3831)
_NON_FACTORY_SRC = (
    "contract Registry {\n"
    "  struct Order { address owner; uint256 amount; }\n"
    "  mapping(uint256 => Order) public orders;\n"
    "  uint256 public nextOrderId;\n"
    "  function createOrder(address orderOwner, uint256 amount) external {\n"
    "    orders[nextOrderId++] = Order(orderOwner, amount);\n"
    "  }\n"
    "}\n"
)


def test_unkeyed_log_dump_is_not_enumerated_as_children(tmp_path, monkeypatch):
    # With no child-creation event to key on, the log query used to run
    # UNFILTERED — so every left-padded address word in every log the address
    # ever emitted (a sender, an order owner, a token) was reported as a
    # `kind="clone"` child. On the BOB gateway registry that fabricated 473
    # instances, the first of which was the registry's own `owner()`. Withhold
    # instead: childCount stays -1 (unknown) and the gap is a note. (#3831)
    registry_addr = "0x6666666666666666666666666666666666666666"
    _write(tmp_path / "src" / "Registry.sol", _NON_FACTORY_SRC)
    _write_broadcast(tmp_path, "Deploy.s.sol", "1", {
        "chain": 1,
        "transactions": [
            {"contractAddress": registry_addr, "contractName": "Registry"},
        ],
    })
    # One OrderCreated log: uint256 id, address sender, address orderOwner,
    # address token, uint256 amount — three address-shaped words, no child.
    data = ("0x"
            + "2a".rjust(64, "0")
            + "0" * 24 + _A_CHILD1[2:]
            + "0" * 24 + _A_CHILD2[2:]
            + "0" * 24 + _A_BEACON[2:]
            + "64".rjust(64, "0"))
    logs = ("- address: " + registry_addr + "\n  data: " + data + "\n")
    calls = []

    def _fake_run(cmd, cwd, timeout=600, env=None):
        calls.append(cmd)
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        if cmd[1] == "logs":
            return _Proc(stdout=logs)
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    dset = mod.run_deployment_set(
        tmp_path, {"chains": []}, rpc="https://eth.example")

    assert not any(c[1] == "logs" for c in calls)   # the unkeyed query is never sent
    assert [c for c in dset.enumeratedChildren
            if c.source == "onchain-factory"] == []
    # And it is not named a factory in the first place: `function createOrder`
    # is the vocabulary of an order book, not evidence of CREATE. Withholding
    # the child set alone still left the registry listed under `factories[]`,
    # which the Phase-1 hand-off reads as a deployment surface to map. (#3702)
    assert dset.factories == []


#: A REAL deployer — `new Surrogate(...)` is a CREATE site — that declares no
#: creation event in its own file (BobStaking's shape: the events live in an
#: interface). It is a factory, so #3702's narrowing does not filter it, and
#: the unkeyed log dump was reachable through it. (#3831)
_EVENTLESS_FACTORY_SRC = (
    "contract Spawner {\n"
    "  mapping(address => address) public surrogates;\n"
    "  function spawn(address who) external returns (address s) {\n"
    "    s = new Surrogate(who);\n"
    "    surrogates[who] = s;\n"
    "  }\n"
    "}\n"
)


def test_eventless_factory_withholds_instead_of_dumping_all_logs(
        tmp_path, monkeypatch):
    # The complement to the `cast code` verification (#3702): a counterparty
    # that HOLDS code — a token, a router, the protocol's own Safe — passes
    # that check and was still reported as an instance of this factory, because
    # an unkeyed `cast logs --address <factory>` returns every log the address
    # ever emitted and every address word in them was read as a created
    # contract. Of the 473 BOB phantoms, 3 held code for exactly this reason.
    # No creation event to key on means the step did not run. (#3831)
    factory_addr = "0x6666666666666666666666666666666666666666"
    _write(tmp_path / "src" / "Spawner.sol", _EVENTLESS_FACTORY_SRC)
    _write_broadcast(tmp_path, "Deploy.s.sol", "1", {
        "chain": 1,
        "transactions": [
            {"contractAddress": factory_addr, "contractName": "Spawner"},
        ],
    })
    logs = ("- address: " + factory_addr + "\n  data: 0x"
            + "0" * 24 + _A_CHILD1[2:] + "\n")
    calls = []

    def _fake_run(cmd, cwd, timeout=600, env=None):
        calls.append(cmd)
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        if cmd[1] == "logs":
            return _Proc(stdout=logs)
        if cmd[1] == "code":
            return _Proc(stdout="0x6001600101")   # the counterparty HAS code
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    dset = mod.run_deployment_set(
        tmp_path, {"chains": []}, rpc="https://eth.example")

    assert dset.factories and dset.factories[0].address == factory_addr
    assert not any(c[1] == "logs" for c in calls)
    assert [c for c in dset.enumeratedChildren
            if c.source == "onchain-factory"] == []
    assert dset.factories[0].childCount == -1        # unknown, not zero
    # dset.notes is the joined note string, not a list.
    assert "no child-creation event" in dset.notes


def test_enumerate_factory_children_returns_none_without_event(
        tmp_path, monkeypatch):
    # Unit-level companion: the withholding lives in the enumerator, so a
    # future caller cannot reintroduce the unfiltered query. (#3831)
    monkeypatch.setattr(mod, "run", lambda *a, **k: _Proc(stdout="", returncode=1))
    assert mod._enumerate_factory_children(
        "0x6666666666666666666666666666666666666666", "", "rpc", tmp_path) is None
    assert mod._enumerate_factory_children(
        "0x6666666666666666666666666666666666666666", "InstanceDeployed",
        "rpc", tmp_path) is None


def test_broadcast_same_address_two_chains_kept(tmp_path):
    # enumerate_deployment_artifacts deduped by address ALONE, so one
    # deterministic deploy script run on two chains collapsed to a single
    # instance — the second chain vanished from the artifact and the CREATE2
    # sameAddressMap was empty for the most common address source. (#2582)
    payload = {"transactions": [
        {"contractAddress": _A_SEED, "contractName": "Vault"}]}
    _write_broadcast(tmp_path, "Deploy.s.sol", "1", {"chain": 1, **payload})
    _write_broadcast(tmp_path, "Deploy.s.sol", "42161",
                     {"chain": 42161, **payload})

    instances = mod.enumerate_deployment_artifacts(tmp_path)
    assert {(i.address, i.chain) for i in instances} == {
        (_A_SEED, "ethereum"), (_A_SEED, "arbitrum")}

    dset = mod.run_deployment_set(tmp_path, {"chains": []})   # offline
    groups = {g.address: g for g in dset.sameAddressMap}
    assert sorted(groups[_A_SEED].chains) == ["arbitrum", "ethereum"]


def test_deployments_network_directory_becomes_the_chain(tmp_path):
    # deployments/<network>/<Name>.json ingestion discarded the network
    # directory, so every hardhat-deploy address filed under chain "unknown"
    # with chainId 0 and was excluded from the same-address grouping (which
    # skips "unknown"). (#2586)
    for net in ("mainnet", "arbitrum"):
        _write(tmp_path / "deployments" / net / "Vault.json",
               json.dumps({"address": _A_SEED}))
    # hardhat-deploy compiler-input sidecars are not deployment records
    _write(tmp_path / "deployments" / "mainnet" / "solcInputs" / "abc.json",
           json.dumps({"address": _A_IMPL}))

    instances = mod.enumerate_deployment_artifacts(tmp_path)
    assert {(i.address, i.chain) for i in instances} == {
        (_A_SEED, "ethereum"), (_A_SEED, "arbitrum")}

    dset = mod.run_deployment_set(tmp_path, {"chains": []})   # offline
    ids = {c.name: c.chainId for c in dset.chains}
    assert ids == {"ethereum": 1, "arbitrum": 42161}
    groups = {g.address: g for g in dset.sameAddressMap}
    assert sorted(groups[_A_SEED].chains) == ["arbitrum", "ethereum"]


def test_deployments_chain_id_field_wins_over_directory(tmp_path):
    # hardhat-deploy writes the numeric chainId into the artifact; it is
    # authoritative when the directory is a local nickname. (#2586)
    _write(tmp_path / "deployments" / "l2" / "Vault.json",
           json.dumps({"address": _A_SEED, "chainId": "8453"}))
    instances = mod.enumerate_deployment_artifacts(tmp_path)
    assert instances[0].chain == "base"


def test_alias_chain_and_broadcast_chain_id_are_one_row(tmp_path):
    # A chain declared under a registry alias ("mainnet") plus the same chain
    # derived from a broadcast chain-id ("ethereum") produced TWO
    # DeploymentChain rows with the same chainId, a duplicated instance, a
    # duplicated unresolved lead, and a FALSE sameAddressMap CREATE2 group
    # spanning one physical chain. (#2588)
    _write_broadcast(tmp_path, "Deploy.s.sol", "1", {
        "chain": 1,
        "transactions": [{"contractAddress": _A_SEED, "contractName": "Vault"}],
    })
    scope = {"chains": [
        {"name": "mainnet", "chainId": 1, "addresses": {"vault": _A_SEED}}]}

    dset = mod.run_deployment_set(tmp_path, scope)            # offline
    assert [(c.name, c.chainId, len(c.instances)) for c in dset.chains] == [
        ("ethereum", 1, 1)]
    assert dset.sameAddressMap == []
    assert len([u for u in dset.unresolved if _A_SEED in u]) == 1


def test_failed_probe_is_not_reported_as_a_clean_probe(tmp_path, monkeypatch):
    # Every cast call failing (typo'd host, expired key, rate limit) produced an
    # artifact identical to a successful probe that found nothing: onchainProbed
    # True, no failure recorded, and the offline "classify via RPC" leads
    # suppressed — leaving the auditor with LESS than a run with no --rpc. (#2590)
    def _fake_run(cmd, cwd, timeout=600, env=None):
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    scope = {"chains": [{"name": "ethereum", "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope, rpc="https://typo.example")

    assert dset.onchainProbed is False
    assert any("classify" in u for u in dset.unresolved)
    assert "treated as offline" in dset.notes


def test_absent_cast_with_rpc_is_not_reported_as_probed(tmp_path, monkeypatch):
    # cast missing entirely still set onchainProbed True, i.e. an artifact that
    # claims an on-chain probe that never happened. (#2590)
    monkeypatch.setattr(mod, "which", lambda name: False)
    scope = {"chains": [{"name": "ethereum", "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope, rpc="https://eth.example")
    assert dset.onchainProbed is False
    assert "cast not installed" in dset.notes
    assert any("classify" in u for u in dset.unresolved)


def test_probe_uses_each_instances_chain_rpc(tmp_path, monkeypatch):
    insts = [
        ContractInstance(address=_A_SEED, chain="ethereum"),
        ContractInstance(address=_A_IMPL, chain="base"),
    ]
    seen: dict[str, str] = {}

    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        if cmd[1] == "implementation":
            seen[cmd[2]] = cmd[cmd.index("--rpc-url") + 1]
            return _Proc(stdout="", returncode=1)
        if cmd[1] == "storage":
            return _Proc(stdout=_ZERO_WORD)
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    mod.probe_onchain(
        insts, tmp_path, rpc="https://eth.example",
        declared_chains={"ethereum", "base"},
        chain_rpcs={
            "ethereum": "https://eth.example",
            "base": "https://base.example",
        },
    )

    assert seen[_A_SEED] == "https://eth.example"
    assert seen[_A_IMPL] == "https://base.example"


def test_rpc_option_cannot_erase_static_proxy_evidence(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "F.sol").write_text(
        "contract F {\n"
        "  address public vaultBeacon;\n"
        "  address public vaultImplementation;\n"
        "}\n")
    scope = {"inScope": ["src/F.sol"], "chains": []}
    monkeypatch.setattr(mod, "which", lambda name: False)

    offline = mod.run_deployment_set(tmp_path, scope)
    with_rpc = mod.run_deployment_set(tmp_path, scope, rpc="https://eth.example")

    assert len(offline.proxyImplementationPairs) == 1
    assert [(p.proxy, p.implementation) for p in with_rpc.proxyImplementationPairs] == [
        ("vaultBeacon", "vaultImplementation")]


def test_free_text_chain_label_with_chain_id_is_declared(tmp_path, monkeypatch):
    # A scope chain named with a human label ("Ethereum Mainnet") resolved to
    # nothing, so the client's OWN declared chain — and every other candidate —
    # was reported as an UNDECLARED cross-chain discovery. The declared numeric
    # chainId is authoritative. (#2593)
    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        if cmd[1] == "code":
            return _Proc(stdout="0x6001")      # live wherever probed
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    scope = {"chains": [{"name": "Ethereum Mainnet", "chainId": 1,
                         "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope, rpc="https://eth.example",
                                  allow_public_rpc=True)
    assert all(d.chain != "ethereum" for d in dset.discoveredChains)
    assert [c.name for c in dset.chains] == ["ethereum"]


def test_unresolvable_declared_chain_is_surfaced(tmp_path):
    # Without a chainId a free-text label cannot be canonicalised at all, so the
    # cross-chain probe may still flag the client's own chain — say so instead
    # of letting it silently inflate discoveredChains. (#2593)
    scope = {"chains": [{"name": "Our Staging Rollup",
                         "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope)            # offline
    assert "not in the registry" in dset.notes
    assert "our staging rollup" in dset.notes


def test_log_words_walked_not_anchored_on_0x_prefix():
    # _addresses_from_logs anchored on a literal "0x", so in a concatenated
    # `cast logs` data blob it saw only the FIRST 32-byte word: a leading uint
    # param was reported as a deployed child and the real child address was
    # never returned. (#2759)
    blob = "  data: 0x" + "0" * 63 + "5" + "0" * 24 + _A_CHILD1[2:]
    assert mod._addresses_from_logs(blob) == [_A_CHILD1]


def test_broadcast_dry_run_artifacts_are_not_deployed_instances(tmp_path):
    # `forge script` without --broadcast writes simulation-predicted addresses
    # to broadcast/<script>/<id>/dry-run/run-latest.json; rglob matched them, so
    # contracts that were never deployed were ingested as real instances with
    # the same source="broadcast" as a genuine one. (#2762)
    _write_broadcast(tmp_path, "Deploy.s.sol", "1", {
        "chain": 1,
        "transactions": [{"contractAddress": _A_SEED, "contractName": "Vault"}],
    })
    _write(tmp_path / "broadcast" / "Deploy.s.sol" / "1" / "dry-run"
           / "run-latest.json",
           json.dumps({"chain": 1, "transactions": [
               {"contractAddress": _A_IMPL, "contractName": "NeverDeployed"}]}))

    instances = mod.enumerate_deployment_artifacts(tmp_path)
    assert {i.address for i in instances} == {_A_SEED}


def test_cross_chain_probe_uses_a_short_timeout(tmp_path, monkeypatch):
    # Every probe call inherited the runner's 600 s default, so one unresponsive
    # public RPC could stall Phase 0 for hours. (#2769)
    seen: list[int] = []

    def _fake_run(cmd, cwd, timeout=600, env=None):
        seen.append(timeout)
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        return _Proc(stdout="0x")

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    mod.probe_onchain(
        [ContractInstance(address=_A_SEED, chain="ethereum")],
        tmp_path, rpc="https://eth.example",
        declared_chains={"ethereum"},
        chain_rpcs={"base": "https://base.example"},
    )
    assert seen and max(seen) <= mod._LOGS_TIMEOUT
    assert all(t <= mod._PROBE_TIMEOUT for t in seen)


def test_cross_chain_probe_abandons_a_dead_chain(tmp_path, monkeypatch):
    # A dead endpoint fails for EVERY address, so the uncapped loop spent
    # len(seed_addrs) x timeout on one chain that could never answer. (#2769)
    insts = [ContractInstance(address=f"0x{i:040x}", chain="ethereum")
             for i in range(1000, 1010)]
    code_calls = []

    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        if cmd[1] == "code":
            code_calls.append(cmd)
            return _Proc(stdout="", returncode=1)
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    result = mod.probe_onchain(
        insts, tmp_path, rpc="https://eth.example",
        declared_chains={"ethereum"},
        chain_rpcs={"base": "https://dead.example"},
    )
    assert len(code_calls) == mod._PROBE_CHAIN_FAILURE_LIMIT
    assert any("abandoned for base" in n for n in result.notes)


def test_cross_chain_probe_caps_the_seed_list(tmp_path, monkeypatch):
    # Nothing capped seed_addrs, so a mid-size protocol's instance list turned
    # into hundreds of sequential subprocesses; the truncation is recorded. (#2769)
    insts = [ContractInstance(address=f"0x{i:040x}", chain="ethereum")
             for i in range(1000, 1040)]
    code_calls = []

    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        if cmd[1] == "code":
            code_calls.append(cmd)
            return _Proc(stdout="0x")
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    result = mod.probe_onchain(
        insts, tmp_path, rpc="https://eth.example",
        declared_chains={"ethereum"},
        chain_rpcs={"base": "https://base.example"},
    )
    assert len(code_calls) == mod._PROBE_SEED_CAP
    assert any("limited to the first" in n for n in result.notes)


def test_public_rpc_fallback_is_opt_in(tmp_path, monkeypatch):
    # _PUBLIC_RPC sent every deployed address of a confidential target to 12
    # third-party hosts with no way to disable the fallback, even when the
    # auditor supplied their own node. It is now opt-in, and the resulting gap
    # in the "missing chain" defense is recorded rather than read as "no
    # undeclared chains". (#2776)
    assert mod._build_chain_rpcs({"chains": []}, "https://eth.example") == {}

    contacted: list[str] = []

    def _fake_run(cmd, cwd, timeout=600, env=None):
        if "--rpc-url" in cmd:
            contacted.append(cmd[cmd.index("--rpc-url") + 1])
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    scope = {"chains": [{"name": "ethereum", "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(
        tmp_path, scope, rpc="https://my-private-node.example")

    assert set(contacted) == {"https://my-private-node.example"}
    assert not any(u in contacted for u in mod._PUBLIC_RPC.values())
    assert "public-endpoint fallback is off" in dset.notes


def test_in_scope_entries_are_type_and_containment_checked(tmp_path):
    # detect_source_shapes built paths straight from scope["inScope"], so a
    # non-string entry raised TypeError out of the whole phase and an absolute
    # or ../ entry read files outside the repo. (#2781)
    outside = tmp_path.parent / f"outside-{tmp_path.name}"
    _write(outside / "Evil.sol", "contract E is UUPSUpgradeable {}")
    repo = tmp_path / "repo"
    _write(repo / "src" / "Good.sol", "contract G { }")

    scope = {"inScope": [None, 123, {"path": "src/Good.sol"},
                         str(outside / "Evil.sol"),
                         f"../outside-{tmp_path.name}/Evil.sol",
                         "src/Good.sol"]}
    proxy_types, factories = mod.detect_source_shapes(repo, scope)  # no raise
    assert proxy_types == []          # the out-of-repo UUPS file was not read
    assert factories == []


def test_in_scope_directory_entry_is_expanded(tmp_path):
    # A directory entry used to be dropped by the later is_file() gate. (#2781)
    _write(tmp_path / "src" / "Proxy.sol",
           "contract P is UUPSUpgradeable { }")
    proxy_types, _ = mod.detect_source_shapes(tmp_path, {"inScope": ["src"]})
    assert "uups" in proxy_types


def _proxy_probe(monkeypatch, admin_word: str, admin_rc: int = 0):
    """Mock a UUPS/transparent proxy whose ERC-1967 admin slot is admin_word."""
    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        if cmd[1] == "implementation":
            return _Proc(stdout=_A_IMPL)
        if cmd[1] == "storage" and mod.ERC1967_ADMIN_SLOT in cmd:
            return _Proc(stdout=admin_word, returncode=admin_rc)
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)


def test_proxy_type_distinguishes_transparent_from_uups(tmp_path, monkeypatch):
    # ERC1967_ADMIN_SLOT was defined but never read, so every on-chain-resolved
    # proxy was emitted as proxyType="erc1967" — a distinction the Phase-4
    # upgradeability lane depends on. (#3026)
    _proxy_probe(monkeypatch, _word(_A_BEACON))
    insts = [ContractInstance(address=_A_SEED, chain="ethereum")]
    res = mod.probe_onchain(insts, tmp_path, rpc="https://eth.example")
    assert res.pairs[0].proxyType == "transparent"

    _proxy_probe(monkeypatch, _ZERO_WORD)
    insts = [ContractInstance(address=_A_SEED, chain="ethereum")]
    res = mod.probe_onchain(insts, tmp_path, rpc="https://eth.example")
    assert res.pairs[0].proxyType == "uups"


def test_proxy_type_withheld_when_the_admin_slot_read_fails(
        tmp_path, monkeypatch):
    # An unreadable admin slot must not be reported as "no admin" (i.e. UUPS) —
    # a failed call is not evidence. (#3026)
    _proxy_probe(monkeypatch, "", admin_rc=1)
    insts = [ContractInstance(address=_A_SEED, chain="ethereum")]
    res = mod.probe_onchain(insts, tmp_path, rpc="https://eth.example")
    assert res.pairs[0].proxyType == "erc1967"


def test_erc1967_impl_slot_is_read_when_implementation_fails(
        tmp_path, monkeypatch):
    # ERC1967_IMPL_SLOT was dead code: with `cast implementation` unavailable or
    # reverting (a transparent proxy called by a non-admin) the proxy was never
    # classified at all. (#3026)
    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        if cmd[1] == "storage" and mod.ERC1967_IMPL_SLOT in cmd:
            return _Proc(stdout=_word(_A_IMPL))
        if cmd[1] == "storage" and mod.ERC1967_ADMIN_SLOT in cmd:
            return _Proc(stdout=_word(_A_BEACON))
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    insts = [ContractInstance(address=_A_SEED, chain="ethereum")]
    res = mod.probe_onchain(insts, tmp_path, rpc="https://eth.example")
    assert insts[0].kind == "proxy"
    assert res.pairs[0].implementation == _A_IMPL
    assert res.pairs[0].proxyType == "transparent"


def test_factory_join_withholds_an_ambiguous_contract_name(tmp_path):
    # The factory-address join must not attach the address of the CHILD the
    # factory deploys: a file declaring both `contract VaultFactory` and
    # `contract Vault` gives no sound key, and enumerating the vault's logs as
    # factory children would fabricate a child set. (#2579)
    _write(tmp_path / "src" / "Pair.sol",
           "contract VaultFactory { function createVault() external "
           "{ emit VaultDeployed(address(new Vault())); } }\n"
           "contract Vault { }\n")
    _write_broadcast(tmp_path, "Deploy.s.sol", "1", {
        "chain": 1,
        "transactions": [{"contractAddress": _A_SEED, "contractName": "Vault"}],
    })
    _proxy_types, found, _pairs = mod._scan_factory_sources(tmp_path, {})
    assert found[0].names == {"Pair"}      # neither declared name is usable
    mod._correlate_factory_addresses(
        found, mod.enumerate_deployment_artifacts(tmp_path))
    assert found[0].entry.address == ""


def test_probe_failure_note_redacts_the_rpc_url(tmp_path, monkeypatch):
    # The recorded failure reason must not carry the RPC url back into the
    # artifact: cast echoes the failing url (which may embed an API key) and
    # this phase's contract is that RPC secrets never reach disk. (#2590)
    def _fake_run(cmd, cwd, timeout=600, env=None):
        p = _Proc(stdout="", returncode=1)
        p.stderr = ("Error: error sending request for url "
                    "(https://eth.example/v2/SECRETKEY123)")
        return p

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)

    scope = {"chains": [{"name": "ethereum", "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(
        tmp_path, scope, rpc="https://eth.example/v2/SECRETKEY123")
    assert "SECRETKEY123" not in dset.notes
    assert "<rpc>" in dset.notes


# ── 8. same-address CREATE2 provenance (#3102) ──────────────────────────────


def _broadcast(repo, chain_id, txs):
    """Write a Foundry broadcast run artifact for one chain."""
    d = repo / "broadcast" / "Deploy.s.sol" / str(chain_id)
    d.mkdir(parents=True)
    (d / "run-latest.json").write_text(
        json.dumps({"chain": chain_id, "transactions": txs}))


def test_same_address_group_create2_false_for_plain_create_deploy(tmp_path):
    # `likelyCreate2` was never assigned, so it kept the dataclass default True
    # for EVERY group — including two independent nonce-0 deployments from one
    # EOA, which collide at the same address on two chains under plain CREATE
    # and are demonstrably not a deterministic deploy. The auditor read "Yes"
    # on a group whose cross-chain address equality is pure coincidence. (#3102)
    for cid in (1, 42161):
        _broadcast(tmp_path, cid, [{"contractAddress": _A_SEED,
                                    "contractName": "Vault",
                                    "transactionType": "CREATE"}])
    dset = mod.run_deployment_set(tmp_path, {})                 # offline
    groups = {g.address: g for g in dset.sameAddressMap}
    assert sorted(groups[_A_SEED].chains) == ["arbitrum", "ethereum"]
    assert groups[_A_SEED].likelyCreate2 is False
    # measured, so it must NOT be reported as an assumption
    assert not any("CREATE2 provenance assumed" in u for u in dset.unresolved)


def test_same_address_group_create2_true_when_broadcast_records_create2(tmp_path):
    # The positive direction of the same derivation: a recorded CREATE2 deploy
    # must yield likelyCreate2 True as a *measured* result, not as the default
    # that used to make the flag unfalsifiable. (#3102)
    for cid in (1, 8453):
        _broadcast(tmp_path, cid, [{"contractAddress": _A_SEED,
                                    "contractName": "Vault",
                                    "transactionType": "CREATE2"}])
    dset = mod.run_deployment_set(tmp_path, {})                 # offline
    groups = {g.address: g for g in dset.sameAddressMap}
    assert sorted(groups[_A_SEED].chains) == ["base", "ethereum"]
    assert groups[_A_SEED].likelyCreate2 is True
    assert not any("CREATE2 provenance assumed" in u for u in dset.unresolved)


def test_create2_provenance_leaves_unrecorded_address_unknown(tmp_path):
    # An address with no transactionType must be ABSENT from the mapping, not
    # recorded False: "no deploy record" and "recorded as plain CREATE" are
    # different answers, and collapsing them would let a missing field silently
    # downgrade a real CREATE2 group. (#3102)
    _broadcast(tmp_path, 1, [{"contractAddress": _A_SEED, "contractName": "V"},
                             {"contractAddress": _A_IMPL, "contractName": "I",
                              "transactionType": "CREATE"}])
    prov = mod._create2_provenance(tmp_path)
    assert _A_SEED not in prov
    assert prov[_A_IMPL] is False


def test_create2_provenance_degrades_on_malformed_broadcast(tmp_path):
    # A hand-edited/truncated run-latest.json must degrade to "unknown", never
    # raise out of p0.6 — graceful degradation, same contract the sibling
    # artifact parser already honours. (#3102)
    d = tmp_path / "broadcast" / "Deploy.s.sol" / "1"
    d.mkdir(parents=True)
    (d / "run-latest.json").write_text("{not json")
    assert mod._create2_provenance(tmp_path) == {}
    assert mod._create2_provenance(tmp_path / "nope") == {}


def test_create2_provenance_ignores_dry_run_artifacts(tmp_path):
    # dry-run artifacts are simulated addresses that were never deployed, so
    # their transactionType must not become provenance for a real group. (#3102)
    d = tmp_path / "broadcast" / "Deploy.s.sol" / "1" / "dry-run"
    d.mkdir(parents=True)
    (d / "run-latest.json").write_text(json.dumps({"chain": 1, "transactions": [
        {"contractAddress": _A_SEED, "transactionType": "CREATE2"}]}))
    assert mod._create2_provenance(tmp_path) == {}


def test_declared_chain_id_survives_an_unregistered_chain(tmp_path):
    # A chain audit-core's registry does not carry was reported with
    # `chainId: 0` even though scope.chains[].chainId stated the real id — a
    # positive assertion of a WRONG chain id, which downstream consumers of
    # deployment-set.json read as fact. The advice attached to it told the
    # operator to "add a chainId", the one field they had already populated.
    # Uses an id no registry entry claims, so ADDING the chain later cannot
    # mask the mechanism this pins. (#3706)
    scope = {"chains": [
        {"name": "Our Staging Rollup", "chainId": 424242,
         "addresses": {"vault": _A_SEED}},
        {"name": "ethereum", "chainId": 1, "addresses": {"w": _A_IMPL}},
    ]}
    dset = mod.run_deployment_set(tmp_path, scope)            # offline
    ids = {c.name: c.chainId for c in dset.chains}
    assert ids["our staging rollup"] == 424242
    assert ids["ethereum"] == 1
    # The note names the real gap (audit-core's registry) and the consequence,
    # and never asks for the chainId that is already there.
    assert ("not in audit-core's chain registry: our staging rollup "
            "(chainId 424242)") in dset.notes
    assert "Add a chainId" not in dset.notes


def test_numeric_chain_label_from_broadcast_keeps_its_id(tmp_path):
    # Same mechanism, other id source: `_chain_name` falls back to the bare
    # numeric id for a chain the registry does not know, so the row was named
    # "424242" and still carried `chainId: 0` with its id sitting in the name.
    # (#3706)
    _write_broadcast(tmp_path, "Deploy.s.sol", "424242", {
        "chain": 424242,
        "transactions": [{"contractAddress": _A_SEED, "contractName": "Vault"}],
    })
    dset = mod.run_deployment_set(tmp_path, {})               # offline
    ids = {c.name: c.chainId for c in dset.chains}
    assert ids["424242"] == 424242


def test_unregistered_chain_without_an_id_still_asks_for_one(tmp_path):
    # The remediation that IS actionable must survive: no chainId anywhere is
    # the operator's to fix. (#3706)
    scope = {"chains": [{"name": "Our Staging Rollup",
                         "addresses": {"vault": _A_SEED}}]}
    dset = mod.run_deployment_set(tmp_path, scope)            # offline
    assert "Add a chainId to scope.chains[]" in dset.notes
    assert {c.chainId for c in dset.chains} == {0}


# ── #3702: a factory is a CREATE site, and a child holds code ───────────────

def test_naming_heuristics_alone_do_not_make_a_factory():
    # `function create…(` and `emit …Created` used to be sufficient evidence.
    # They are the vocabulary of every order book, auction and proposal in
    # DeFi, and on the BOB Gateway offramp registry — orders are struct records
    # in `mapping(uint256 => OfframpOrderDetails) orders`, the contract holds no
    # contract-creation expression at all — they named it a factory whose whole
    # event log was then enumerated as 473 `kind="clone"` children, 470 of them
    # EOAs and the first one the protocol's own owner. (#3702)
    registry = (
        "contract GatewayOfframpRegistryV1 {\n"
        "  struct Order { address owner; uint256 amount; }\n"
        "  mapping(uint256 => Order) public orders;\n"
        "  event OrderCreated(uint256 id, address sender, address owner);\n"
        "  function createOrder(address owner, uint256 amount) external {\n"
        "    orders[nextOrderId++] = Order(owner, amount);\n"
        "    emit OrderCreated(nextOrderId, msg.sender, owner);\n"
        "  }\n"
        "}\n"
    )
    assert not mod._FACTORY_HINT.search(registry)
    # Every real deploy path still is one, including the plain `new X(...)`
    # form the old hint could not see at all (it required `new X{`).
    for src in (
        "contract F { function make() external { v = new Vault(msg.sender); } }",
        "contract F { function make() external { v = new Vault{salt: s}(); } }",
        "contract F { function make() external { v = Clones.clone(impl); } }",
        "contract F { function make() external { v = Create2.deploy(0, s, c); } }",
        "contract F { function make() external { c = type(Vault).creationCode; } }",
        "contract F { function make() external { assembly { a := create2(0, p, n, s) } } }",
    ):
        assert mod._FACTORY_HINT.search(src), src
    # …and a memory allocation is not a deployment.
    assert not mod._FACTORY_HINT.search(
        "contract C { function f() external { bytes memory b = new bytes(32); } }")


def test_interface_only_file_is_not_deployable_through_natspec():
    # `_CONTRACT_DECL` is a bare word match, so the NatSpec line
    # `/// @notice The relay contract` followed by `function relay()` read as a
    # `contract` declaration named `function` — which is how
    # IGatewayOfframpRegistryV1.sol passed the guard whose entire job is to
    # reject an interface-only file, and shipped as `factories[1]`. (#3702)
    src = (
        "interface IGatewayOfframpRegistryV1 {\n"
        "    /// @notice The relay contract\n"
        "    function relay() external view returns (address);\n"
        "}\n"
    )
    assert mod.is_deployable_source(src) is False


def test_a_child_without_code_is_not_reported_as_an_instance(
        tmp_path, monkeypatch):
    # A creation-event-keyed query still returns the event's OTHER address
    # parameters — `VaultDeployed(address vault, address owner)` yields the
    # owner too — and an address with no code is not a contract, so it cannot
    # be an instance of anything. There was no code check at all: `kind` and
    # `storageIndependent` were stamped on whatever the log dump contained,
    # and p2/p4 reason over both. (#3702)
    factory_addr = "0x6666666666666666666666666666666666666666"
    factories = [FactoryEntry(
        address=factory_addr, chain="ethereum",
        childEvent="VaultDeployed(address,address)", createsVia="create")]
    logs = ("- address: " + factory_addr + "\n  data: 0x"
            + "0" * 24 + _A_CHILD1[2:]      # the vault  — has code
            + "0" * 24 + _A_CHILD2[2:]      # the owner  — an EOA
            + "\n")

    def _fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[1] == "chain-id":
            return _Proc(stdout="1")
        if cmd[1] == "logs":
            return _Proc(stdout=logs)
        if cmd[1] == "code":
            return _Proc(stdout="0x6080604052" if cmd[2] == _A_CHILD1 else "0x")
        return _Proc(stdout="", returncode=1)

    monkeypatch.setattr(mod, "which", lambda name: True)
    monkeypatch.setattr(mod, "run", _fake_run)
    result = mod.probe_onchain(
        [], tmp_path, "https://eth.example", factories=factories)

    kids = [c for c in result.children if c.source == "onchain-factory"]
    assert [c.address for c in kids] == [_A_CHILD1]
    assert factories[0].childCount == 1
    # …and without clone evidence in source it is an instance, not a `clone`.
    assert kids[0].kind == "instance"
    assert any("hold code" in n for n in result.notes)
