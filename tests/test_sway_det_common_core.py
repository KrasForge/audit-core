"""Targeted tests for the Sway common-core detectors (parity with the
rust_wasm/Stylus/Soroban siblings) plus the four Sway-specific detectors
(missing-storage-attr, unchecked-msg-asset, predicate-auth, unchecked-transfer).

The parametrized ``test_sway_fixtures`` harness already proves every detector
flags its golden ``bad`` and stays quiet on its golden ``good``; these add
per-detector severity/confidence and edge-case assertions.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.sway.checks.dos_griefing import DETECTOR as DOS
from audit_core.sway.checks.emergency_pause import DETECTOR as PAUSE
from audit_core.sway.checks.governance_flashloan import DETECTOR as GOV
from audit_core.sway.checks.mev_ordering import DETECTOR as MEV
from audit_core.sway.checks.missing_storage_attr import DETECTOR as MISSING_STORAGE_ATTR
from audit_core.sway.checks.native_value_accounting import DETECTOR as NATIVE
from audit_core.sway.checks.oracle_validation import DETECTOR as ORACLE
from audit_core.sway.checks.predicate_auth import DETECTOR as PREDICATE_AUTH
from audit_core.sway.checks.reentrancy import DETECTOR as REENTRANCY
from audit_core.sway.checks.rounding_direction import DETECTOR as ROUNDING
from audit_core.sway.checks.signature_safety import DETECTOR as SIG
from audit_core.sway.checks.token_compatibility import DETECTOR as TOKEN
from audit_core.sway.checks.unchecked_msg_asset import DETECTOR as UNCHECKED_MSG_ASSET
from audit_core.sway.checks.unchecked_transfer import DETECTOR as UNCHECKED_TRANSFER
from audit_core.sway.checks.vault_shares import DETECTOR as VAULT
from audit_core.sway.detectors import DetectorContext


def _ctx(body: str) -> DetectorContext:
    """Wrap a function body in a minimal ABI impl for the parser."""
    src = (
        "contract;\n\n"
        "abi C {\n    fn f(a: Identity, amount: u64);\n}\n\n"
        "impl C for Contract {\n"
        f"    fn f(a: Identity, amount: u64) {{\n{body}\n    }}\n"
        "}\n"
    )
    return DetectorContext.from_sources(Path("."), [("main.sw", src)])


def test_reentrancy_high_severity() -> None:
    f = REENTRANCY.run(_ctx(
        "        transfer(a, AssetId::default(), amount);\n"
        "        storage.balances.insert(a, amount);"
    ))
    assert f and f[0].severity == "high" and f[0].confidence == 0.5


def test_reentrancy_quiet_when_no_external_call() -> None:
    assert REENTRANCY.run(_ctx("        storage.balances.insert(a, amount);")) == []


def test_oracle_flags_price_read() -> None:
    f = ORACLE.run(_ctx("        let p = abi(OracleAbi, a).get_price();"))
    assert f and f[0].severity == "high"


def test_oracle_quiet_with_timestamp_guard() -> None:
    assert ORACLE.run(_ctx(
        "        let d = abi(OracleAbi, a).get_price();\n"
        "        assert(d.timestamp + 60 > height());"
    )) == []


def test_rounding_flags_amount_division() -> None:
    f = ROUNDING.run(_ctx("        let out = amount * 3 / 2;"))
    assert f and f[0].severity == "medium" and f[0].confidence == 0.4


def test_rounding_quiet_when_no_amount_hint() -> None:
    assert ROUNDING.run(_ctx("        let idx = a_len / 2;")) == []


def test_vault_flags_raw_balance_shares() -> None:
    f = VAULT.run(_ctx(
        "        let bal = abi(SRC20, a).balance_of(a);\n"
        "        let shares = amount / bal;"
    ))
    assert f and f[0].severity == "high"


def test_token_compat_flags_hardcoded_pow() -> None:
    f = TOKEN.run(_ctx("        let scaled = amount * 10u64.pow(7);"))
    assert f and f[0].severity == "medium"


def test_token_compat_quiet_on_dynamic_decimals() -> None:
    assert TOKEN.run(_ctx(
        "        let d = abi(SRC20, a).decimals();\n"
        "        let scaled = amount * 10u64.pow(d);"
    )) == []


def test_dos_flags_unbounded_loop() -> None:
    f = DOS.run(_ctx("        for _x in 0..amount {\n            let _ = _x;\n        }"))
    assert f and f[0].severity == "medium"


def test_dos_quiet_with_len_guard() -> None:
    assert DOS.run(_ctx(
        "        if amount > 100 { revert(0); }\n"
        "        for _x in items.iter() {\n"
        "            if items.len() > 100 { break; }\n        }"
    )) == []


def test_emergency_pause_flags_unpausable_transfer() -> None:
    f = PAUSE.run(_ctx("        transfer(a, AssetId::default(), amount);"))
    assert f and f[0].severity == "medium"


def test_signature_safety_flags_unbound_verify() -> None:
    f = SIG.run(_ctx("        let ok = ec_recover_address(sig, hash);"))
    assert f and f[0].severity == "high" and f[0].confidence == 0.5


def test_signature_safety_quiet_with_nonce() -> None:
    src = (
        "contract;\n\nabi C {\n    fn f(pk: b256, nonce: u64);\n}\n\n"
        "impl C for Contract {\n"
        "    fn f(pk: b256, nonce: u64) {\n"
        "        let ok = ec_recover_address(pk, pk);\n"
        "        storage.used.insert(nonce, true);\n"
        "    }\n}\n"
    )
    ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
    assert SIG.run(ctx) == []


def test_mev_flags_unprotected_swap() -> None:
    f = MEV.run(_ctx("        let out = swap_exact(amount);\n        let _ = out;"))
    assert f and f[0].severity == "medium" and f[0].confidence == 0.45


def test_mev_quiet_with_min_out() -> None:
    assert MEV.run(_ctx(
        "        let min_out = amount / 2;\n"
        "        let out = swap_exact(amount);\n"
        "        require(out >= min_out, \"slippage\");"
    )) == []


def test_governance_flags_spot_balance_vote() -> None:
    f = GOV.run(_ctx(
        "        let power = abi(SRC20, a).balance_of(a);\n"
        "        cast_vote(power);"
    ))
    assert f and f[0].severity == "high" and f[0].confidence == 0.5


def test_governance_quiet_with_snapshot() -> None:
    assert GOV.run(_ctx(
        "        let power = abi(VotesAbi, a).balance_of_at(a, 10u32);\n"
        "        cast_vote(power);"
    )) == []


def _program(*fns: str) -> DetectorContext:
    """Build an ``impl C for Contract`` block from whole ``fn ...`` definitions."""
    body = "\n".join(fns)
    src = f"contract;\n\nimpl C for Contract {{\n{body}\n}}\n"
    return DetectorContext.from_sources(Path("."), [("main.sw", src)])


_DEPOSIT_FN = (
    "    #[storage(write)]\n"
    "    #[payable]\n"
    "    fn deposit() {\n"
    "        let amount = msg_amount();\n"
    "        let sender = msg_sender().unwrap();\n"
    "        storage.balances.insert(sender, amount);\n"
    "    }"
)


def test_native_value_flags_deposit_without_withdraw() -> None:
    f = NATIVE.run(_program(_DEPOSIT_FN))
    assert f and f[0].severity == "high" and f[0].confidence == 0.45
    assert "deposit" in f[0].context


def test_native_value_quiet_with_withdraw() -> None:
    withdraw_fn = (
        "    #[storage(read, write)]\n"
        "    fn withdraw(to: Identity, amount: u64) {\n"
        "        transfer(to, AssetId::default(), amount);\n"
        "    }"
    )
    assert NATIVE.run(_program(_DEPOSIT_FN, withdraw_fn)) == []


class TestMissingStorageAttr:
    def test_flags_write_without_attr(self) -> None:
        src = (
            "contract;\n\nimpl C for Contract {\n"
            "    fn increment() {\n"
            "        storage.counter.write(storage.counter.read() + 1);\n"
            "    }\n}\n"
        )
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        findings = MISSING_STORAGE_ATTR.run(ctx)
        assert findings
        assert findings[0].severity == "medium"
        assert findings[0].confidence == 0.55
        assert findings[0].context == "increment"

    def test_quiet_with_storage_write_attr(self) -> None:
        src = (
            "contract;\n\nimpl C for Contract {\n"
            "    #[storage(read, write)]\n"
            "    fn increment() {\n"
            "        storage.counter.write(storage.counter.read() + 1);\n"
            "    }\n}\n"
        )
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        assert MISSING_STORAGE_ATTR.run(ctx) == []

    def test_quiet_when_storage_not_touched(self) -> None:
        src = "contract;\n\nimpl C for Contract {\n    fn ping() {\n    }\n}\n"
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        assert MISSING_STORAGE_ATTR.run(ctx) == []


class TestUncheckedMsgAsset:
    def test_flags_msg_amount_without_asset_check(self) -> None:
        src = (
            "contract;\n\nimpl C for Contract {\n"
            "    #[payable]\n"
            "    fn deposit() {\n"
            "        let amount = msg_amount();\n"
            "        let _ = amount;\n"
            "    }\n}\n"
        )
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        findings = UNCHECKED_MSG_ASSET.run(ctx)
        assert findings
        assert findings[0].severity == "high"
        assert findings[0].confidence == 0.5
        assert findings[0].context == "deposit"

    def test_quiet_with_asset_check(self) -> None:
        src = (
            "contract;\n\nimpl C for Contract {\n"
            "    #[payable]\n"
            "    fn deposit() {\n"
            "        require(msg_asset_id() == AssetId::default(), \"wrong asset\");\n"
            "        let amount = msg_amount();\n"
            "        let _ = amount;\n"
            "    }\n}\n"
        )
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        assert UNCHECKED_MSG_ASSET.run(ctx) == []

    def test_quiet_when_msg_amount_not_read(self) -> None:
        src = "contract;\n\nimpl C for Contract {\n    fn ping() {\n    }\n}\n"
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        assert UNCHECKED_MSG_ASSET.run(ctx) == []


class TestPredicateAuth:
    def test_flags_unconditional_true(self) -> None:
        src = "predicate;\n\nfn main() -> bool {\n    true\n}\n"
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        findings = PREDICATE_AUTH.run(ctx)
        assert findings
        assert findings[0].severity == "high"
        assert findings[0].confidence == 0.5

    def test_quiet_with_signature_check(self) -> None:
        src = (
            "predicate;\n\n"
            "fn main(signature: B512, expected_owner: b256) -> bool {\n"
            "    let result = ec_recover_address(signature, tx_id());\n"
            "    match result {\n"
            "        Ok(pubkey) => pubkey.value == expected_owner,\n"
            "        Err(_) => false,\n"
            "    }\n"
            "}\n"
        )
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        assert PREDICATE_AUTH.run(ctx) == []

    def test_ignores_contract_programs(self) -> None:
        src = "contract;\n\nimpl C for Contract {\n    fn f() {\n    }\n}\n"
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        assert PREDICATE_AUTH.run(ctx) == []


class TestUncheckedTransfer:
    def test_flags_bare_transfer(self) -> None:
        src = (
            "contract;\n\nimpl C for Contract {\n"
            "    fn withdraw(amount: u64) {\n"
            "        let to = msg_sender().unwrap();\n"
            "        transfer(to, AssetId::default(), amount);\n"
            "    }\n}\n"
        )
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        findings = UNCHECKED_TRANSFER.run(ctx)
        assert findings
        assert findings[0].severity == "medium"
        assert findings[0].confidence == 0.4

    def test_quiet_with_precondition(self) -> None:
        src = (
            "contract;\n\nimpl C for Contract {\n"
            "    fn withdraw(amount: u64) {\n"
            "        require(amount <= storage.balance.read(), \"too much\");\n"
            "        let to = msg_sender().unwrap();\n"
            "        transfer(to, AssetId::default(), amount);\n"
            "    }\n}\n"
        )
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        assert UNCHECKED_TRANSFER.run(ctx) == []

    def test_flags_force_transfer_to_contract_too(self) -> None:
        src = (
            "contract;\n\nimpl C for Contract {\n"
            "    fn sweep(target: ContractId, amount: u64) {\n"
            "        force_transfer_to_contract(target, AssetId::default(), amount);\n"
            "    }\n}\n"
        )
        ctx = DetectorContext.from_sources(Path("."), [("main.sw", src)])
        assert UNCHECKED_TRANSFER.run(ctx)
