"""Tests for Move resource/acquires fingerprinting (Aptos) (#60)."""

from __future__ import annotations

from audit_core.move_lang.fingerprint import fingerprint_resources, run_fingerprint

APTOS_MOD = '''
module 0xCAFE::bank {
    struct Account has key { balance: u64, owner: address }
    struct Config has key { fee: u64 }
    struct Receipt has drop { amount: u64 }

    public entry fun deposit(s: &signer, amount: u64) acquires Account {
        let a = borrow_global_mut<Account>(signer::address_of(s));
    }

    public fun total(addr: address): u64 acquires Account, Config {
        borrow_global<Account>(addr).balance
    }

    fun pure_helper(x: u64): u64 { x + 1 }
}
'''


def _pkg(tmp_path):
    pkg = tmp_path / "sources"
    pkg.mkdir()
    (pkg / "bank.move").write_text(APTOS_MOD)
    return tmp_path


def test_resources_are_key_structs(tmp_path):
    res = fingerprint_resources(_pkg(tmp_path))
    names = {r["name"] for r in res["resources"]}
    assert names == {"Account", "Config"}  # Receipt (drop) is not a resource
    account = next(r for r in res["resources"] if r["name"] == "Account")
    assert "key" in account["abilities"]
    assert any("balance" in f for f in account["fields"])


def test_acquires_edges(tmp_path):
    res = fingerprint_resources(_pkg(tmp_path))
    edges = {e["function"]: e["acquires"] for e in res["acquires"]}
    assert edges["deposit"] == ["Account"]
    assert set(edges["total"]) == {"Account", "Config"}
    assert "pure_helper" not in edges  # no acquires


def test_run_fingerprint_includes_resources(tmp_path):
    fp = run_fingerprint(_pkg(tmp_path))
    assert {r["name"] for r in fp["resources"]} == {"Account", "Config"}
    assert any(e["function"] == "deposit" for e in fp["acquires"])
