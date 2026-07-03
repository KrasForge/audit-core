"""Tests for Move Sui object fingerprinting + emit (#61)."""

from __future__ import annotations

from audit_core.move_lang.fingerprint import fingerprint_sui, run_fingerprint

SUI_MOD = '''
module examples::nft {
    use sui::object::{Self, UID};
    use sui::transfer;
    use sui::tx_context::TxContext;

    struct Nft has key, store { id: UID, name: vector<u8> }
    struct Registry has key { id: UID, count: u64 }
    struct Witness has drop {}

    public entry fun mint(ctx: &mut TxContext) {
        let nft = Nft { id: object::new(ctx), name: b"x" };
        transfer::public_transfer(nft, tx_context::sender(ctx));
    }

    public entry fun publish(reg: Registry) {
        transfer::share_object(reg);
    }
}
'''


def _pkg(tmp_path):
    pkg = tmp_path / "sources"
    pkg.mkdir()
    (pkg / "nft.move").write_text(SUI_MOD)
    return tmp_path


def test_sui_objects_are_uid_key_structs(tmp_path):
    sui = fingerprint_sui(_pkg(tmp_path))
    names = {o["name"] for o in sui["suiObjects"]}
    assert names == {"Nft", "Registry"}  # Witness (drop, no UID) excluded


def test_ownership_and_store(tmp_path):
    sui = fingerprint_sui(_pkg(tmp_path))
    objs = {o["name"]: o for o in sui["suiObjects"]}
    assert objs["Nft"]["store"] is True
    assert objs["Registry"]["store"] is False
    # module uses both public_transfer (owned) and share_object (shared)
    assert "owned" in objs["Nft"]["ownership"]
    assert "shared" in objs["Nft"]["ownership"]


def test_run_fingerprint_sets_chain_and_objects(tmp_path):
    fp = run_fingerprint(_pkg(tmp_path))
    assert fp["chain"] == "sui"
    assert {o["name"] for o in fp["suiObjects"]} == {"Nft", "Registry"}


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    pkg = _pkg(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "move-fingerprint", str(pkg), "--output-dir", str(out), "--skip-tools"],
    )
    main()
    data = json.loads((out / "move" / "fingerprint.json").read_text())
    assert data["chain"] == "sui"
