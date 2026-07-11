"""Lock-in tests for phase 0.6 on-chain probing (#891).

Covers the two documented 0.6 core capabilities added to ``probe_onchain``:
  1. same-address cross-chain probing → UNDECLARED chain discovery,
  2. factory / beacon child enumeration.

All ``cast`` access is mocked via ``which`` / ``run`` — NO real network.
"""

from __future__ import annotations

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
