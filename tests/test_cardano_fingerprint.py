"""Tests for the Cardano fingerprint step (source scan + aiken.toml parsing)."""

from __future__ import annotations

from audit_core.cardano import source
from audit_core.cardano.fingerprint import run_fingerprint

AIKEN_LIB = '''
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  owner: ByteArray,
  amount: Int,
}

pub type Redeemer {
  Withdraw
  Cancel
}

validator vault {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    let must_be_signed = list.has(self.extra_signatories, d.owner)
    must_be_signed
  }

  mint(redeemer: Redeemer, policy_id: ByteArray, self: Transaction) {
    True
  }
}

fn helper(a: Int, b: Int) -> Int {
  a + b
}
'''

NON_AIKEN_LIB = '''
def add(a, b):
    return a + b
'''

AIKEN_TOML = """\
name = "acme/vault"
version = "0.0.0"
compiler = "v1.1.21"
plutus = "v3"
license = "Apache-2.0"

[repository]
user = "acme"
project = "vault"
platform = "github"

[[dependencies]]
name = "aiken-lang/stdlib"
version = "v2.2.0"
source = "github"
"""


def _write_program(tmp_path, aiken_text, with_manifest=True):
    prog = tmp_path / "vault"
    prog.mkdir(parents=True)
    (prog / "validators").mkdir()
    (prog / "validators" / "vault.ak").write_text(aiken_text)
    if with_manifest:
        (prog / "aiken.toml").write_text(AIKEN_TOML)
    return prog


class TestSourceScan:
    def test_detects_aiken(self, tmp_path):
        prog = _write_program(tmp_path, AIKEN_LIB)
        sources = source.load_program(prog)
        assert source.is_aiken(sources)

    def test_validators_and_handlers(self, tmp_path):
        prog = _write_program(tmp_path, AIKEN_LIB)
        sources = source.load_program(prog)
        validators = source.parse_validators(sources)
        assert len(validators) == 1
        v = validators[0]
        assert v.name == "vault"
        purposes = {h.purpose for h in v.handlers}
        assert purposes == {"spend", "mint"}

    def test_library_functions(self, tmp_path):
        prog = _write_program(tmp_path, AIKEN_LIB)
        sources = source.load_program(prog)
        lib_fns = source.library_functions(sources)
        assert len(lib_fns) == 1
        assert lib_fns[0].name == "helper"
        assert lib_fns[0].purpose == ""

    def test_parse_types(self, tmp_path):
        prog = _write_program(tmp_path, AIKEN_LIB)
        sources = source.load_program(prog)
        types = {t.name: t for t in source.parse_types(sources)}
        assert set(types) == {"Datum", "Redeemer"}
        assert types["Datum"].is_pub is True
        assert types["Datum"].is_alias is False

    def test_parse_uses(self, tmp_path):
        prog = _write_program(tmp_path, AIKEN_LIB)
        sources = source.load_program(prog)
        uses = source.parse_uses(sources)
        paths = {u.path for u in uses}
        assert paths == {"aiken/collection/list", "cardano/transaction"}
        tx_use = next(u for u in uses if u.path == "cardano/transaction")
        assert set(tx_use.items) == {"Transaction", "OutputReference"}


class TestFingerprintArtefact:
    def test_aiken_fingerprint_shape(self, tmp_path):
        prog = _write_program(tmp_path, AIKEN_LIB)
        fp = run_fingerprint(prog)
        assert fp["isAiken"] is True
        assert fp["framework"] == "aiken"
        assert fp["protocol"] == "acme/vault"
        assert fp["compilerVersion"] == "v1.1.21"
        assert fp["plutusVersion"] == "v3"
        assert fp["validatorCount"] == 1
        assert fp["handlerCount"] == 2
        assert fp["purposeCounts"]["spend"] == 1
        assert fp["purposeCounts"]["mint"] == 1
        assert fp["libraryFunctionCount"] == 1
        assert fp["datumTypes"] == ["Datum"]
        assert fp["redeemerTypes"] == ["Redeemer"]
        assert fp["validatorModules"] == ["validators/vault.ak"]
        assert fp["libraryModules"] == []
        assert "aiken/collection/list" in fp["imports"]
        assert fp["dependencies"] == [
            {"name": "aiken-lang/stdlib", "version": "v2.2.0", "source": "github"}
        ]
        assert fp["notes"] == ""

    def test_non_aiken_partial(self, tmp_path):
        prog = _write_program(tmp_path, NON_AIKEN_LIB, with_manifest=False)
        fp = run_fingerprint(prog)
        assert fp["isAiken"] is False
        assert fp["framework"] == "unknown"
        assert fp["validatorCount"] == 0
        assert "partial" in fp["notes"].lower()
