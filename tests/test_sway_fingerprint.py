"""Tests for the Sway fingerprint step (source scan + Forc.toml parsing)."""

from __future__ import annotations

from audit_core.sway import source
from audit_core.sway.fingerprint import run_fingerprint

SWAY_LIB = '''
contract;

abi Vault {
    #[storage(read)]
    fn balance_of(who: Identity) -> u64;

    #[storage(write)]
    #[payable]
    fn deposit();

    #[storage(read, write)]
    fn withdraw(to: Identity, amount: u64);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
    owner: Identity = Identity::Address(Address::from(ZERO_B256)),
}

impl Vault for Contract {
    #[storage(read)]
    fn balance_of(who: Identity) -> u64 {
        storage.balances.get(who).try_read().unwrap_or(0)
    }

    #[storage(write)]
    #[payable]
    fn deposit() {
        let amount = msg_amount();
        let sender = msg_sender().unwrap();
        storage.balances.insert(sender, amount);
    }

    #[storage(read, write)]
    fn withdraw(to: Identity, amount: u64) {
        storage.balances.insert(to, amount);
        transfer(to, AssetId::default(), amount);
    }
}
'''

NON_SWAY_LIB = '''
fn add(a: u64, b: u64) -> u64 {
    a + b
}
'''

FORC_TOML = """\
[project]
authors = ["test"]
entry = "main.sw"
license = "Apache-2.0"
name = "vault"

[dependencies]
std = "0.66.0"
"""


def _write_program(tmp_path, sway_text, with_manifest=True):
    prog = tmp_path / "vault"
    prog.mkdir(parents=True)
    (prog / "main.sw").write_text(sway_text)
    if with_manifest:
        (prog / "Forc.toml").write_text(FORC_TOML)
    return prog


class TestSourceScan:
    def test_detects_sway_and_kind(self, tmp_path):
        prog = _write_program(tmp_path, SWAY_LIB)
        sources = source.load_program(prog)
        assert source.is_sway(sources)
        assert source.program_kind(sources) == "contract"

    def test_abi_and_storage_names(self, tmp_path):
        prog = _write_program(tmp_path, SWAY_LIB)
        sources = source.load_program(prog)
        assert source.abi_names(sources) == ["Vault"]
        assert source.storage_field_names(sources) == ["balances", "owner"]

    def test_impls_and_functions(self, tmp_path):
        prog = _write_program(tmp_path, SWAY_LIB)
        sources = source.load_program(prog)
        impls = source.parse_impls(sources)
        assert len(impls) == 1
        fns = {fn.name: fn for fn in impls[0].fns}
        assert set(fns) == {"balance_of", "deposit", "withdraw"}
        assert fns["deposit"].is_payable is True
        assert fns["balance_of"].storage_read is True
        assert fns["balance_of"].storage_write is False
        assert fns["withdraw"].storage_read is True
        assert fns["withdraw"].storage_write is True
        assert all(fn.is_pub for fn in fns.values())

    def test_no_main_functions_for_contract(self, tmp_path):
        prog = _write_program(tmp_path, SWAY_LIB)
        sources = source.load_program(prog)
        assert source.main_functions(sources) == []

    def test_predicate_main_function(self, tmp_path):
        text = (
            "predicate;\n\n"
            "fn main(signature: B512, expected_owner: b256) -> bool {\n"
            "    true\n"
            "}\n"
        )
        prog = _write_program(tmp_path, text, with_manifest=False)
        sources = source.load_program(prog)
        assert source.program_kind(sources) == "predicate"
        mains = source.main_functions(sources)
        assert len(mains) == 1
        assert mains[0].name == "main"
        assert mains[0].impl_type == "<predicate>"


class TestFingerprintArtefact:
    def test_sway_fingerprint_shape(self, tmp_path):
        prog = _write_program(tmp_path, SWAY_LIB)
        fp = run_fingerprint(prog)
        assert fp["isSway"] is True
        assert fp["framework"] == "sway"
        assert fp["programKind"] == "contract"
        assert fp["abis"] == ["Vault"]
        assert fp["storageFields"] == ["balances", "owner"]
        assert {f["name"] for f in fp["functions"]} == {
            "balance_of", "deposit", "withdraw",
        }
        deposit = next(f for f in fp["functions"] if f["name"] == "deposit")
        assert deposit["isPayable"] is True
        withdraw = next(f for f in fp["functions"] if f["name"] == "withdraw")
        assert withdraw["storageRead"] is True
        assert withdraw["storageWrite"] is True
        # Every parameter type here is a known primitive, so every function
        # gets a best-effort (heuristic, not forc-exact) 8-byte selector.
        assert len(withdraw["selector"]) == 16
        int(withdraw["selector"], 16)  # valid hex
        assert fp["upgradeable"] is False
        assert fp["swayStdVersion"] == "0.66.0"
        assert "std" in fp["forcDependencies"]
        assert fp["exportedCount"] == 3

    def test_non_sway_partial(self, tmp_path):
        prog = _write_program(tmp_path, NON_SWAY_LIB, with_manifest=False)
        fp = run_fingerprint(prog)
        assert fp["isSway"] is False
        assert fp["framework"] == "unknown"
        assert fp["abis"] == []
        assert "partial" in fp["notes"].lower()
