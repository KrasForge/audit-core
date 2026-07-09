"""Targeted tests for the Soroban common-core detectors (parity with the
rust_wasm/ink/cosmwasm siblings).

The parametrized ``test_soroban_fixtures`` harness already proves every detector
flags its golden ``bad`` and stays quiet on its golden ``good``; these add the
per-detector severity/confidence and edge-case assertions.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.dos_griefing import DETECTOR as DOS
from audit_core.soroban.checks.emergency_pause import DETECTOR as PAUSE
from audit_core.soroban.checks.governance_flashloan import DETECTOR as GOV
from audit_core.soroban.checks.mev_ordering import DETECTOR as MEV
from audit_core.soroban.checks.native_value_accounting import DETECTOR as NATIVE
from audit_core.soroban.checks.oracle_validation import DETECTOR as ORACLE
from audit_core.soroban.checks.reentrancy import DETECTOR as REENTRANCY
from audit_core.soroban.checks.rounding_direction import DETECTOR as ROUNDING
from audit_core.soroban.checks.signature_safety import DETECTOR as SIG
from audit_core.soroban.checks.token_compatibility import DETECTOR as TOKEN
from audit_core.soroban.checks.vault_shares import DETECTOR as VAULT
from audit_core.soroban.detectors import DetectorContext


def _ctx(body: str) -> DetectorContext:
    """Wrap a function body in a minimal contractimpl for the parser."""
    src = (
        "use soroban_sdk::{contract, contractimpl, Address, Env};\n"
        "#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n"
        f"    pub fn f(env: Env, a: Address, amount: i128) {{\n{body}\n    }}\n"
        "}\n"
    )
    return DetectorContext.from_sources(Path("."), [("lib.rs", src)])


def test_reentrancy_high_severity() -> None:
    f = REENTRANCY.run(_ctx(
        "        let c = token::Client::new(&env, &a);\n"
        "        c.transfer(&env.current_contract_address(), &a, &amount);\n"
        "        env.storage().persistent().set(&a, &amount);"
    ))
    assert f and f[0].severity == "high" and f[0].confidence == 0.5


def test_reentrancy_quiet_when_no_external_call() -> None:
    assert REENTRANCY.run(_ctx("        env.storage().persistent().set(&a, &amount);")) == []


def test_oracle_flags_price_read() -> None:
    f = ORACLE.run(_ctx("        let p = OracleClient::new(&env, &a).lastprice(&env);"))
    assert f and f[0].severity == "high"


def test_oracle_quiet_with_timestamp_guard() -> None:
    assert ORACLE.run(_ctx(
        "        let d = OracleClient::new(&env, &a).lastprice(&env);\n"
        "        assert!(d.timestamp + 60 > env.ledger().timestamp());"
    )) == []


def test_rounding_flags_amount_division() -> None:
    f = ROUNDING.run(_ctx("        let out = amount * 3 / 2;"))
    assert f and f[0].severity == "medium" and f[0].confidence == 0.4


def test_rounding_quiet_when_no_amount_hint() -> None:
    assert ROUNDING.run(_ctx("        let idx = a_len / 2;")) == []


def test_vault_flags_raw_balance_shares() -> None:
    f = VAULT.run(_ctx(
        "        let bal = TokenClient::new(&env, &a).balance(&a);\n"
        "        let shares = amount / bal;"
    ))
    assert f and f[0].severity == "high"


def test_token_compat_flags_hardcoded_pow() -> None:
    f = TOKEN.run(_ctx("        let scaled = amount * 10i128.pow(7);"))
    assert f and f[0].severity == "medium"


def test_token_compat_quiet_on_dynamic_decimals() -> None:
    assert TOKEN.run(_ctx(
        "        let d = TokenClient::new(&env, &a).decimals();\n"
        "        let scaled = amount * 10i128.pow(d);"
    )) == []


def test_dos_flags_unbounded_loop() -> None:
    f = DOS.run(_ctx("        for _x in 0..amount {\n            let _ = _x;\n        }"))
    assert f and f[0].severity == "medium"


def test_dos_quiet_with_len_guard() -> None:
    assert DOS.run(_ctx(
        "        if amount > 100 { panic!(\"cap\"); }\n"
        "        for _x in items.iter() {\n"
        "            if items.len() > 100 { break; }\n        }"
    )) == []


def test_emergency_pause_flags_unpausable_transfer() -> None:
    f = PAUSE.run(_ctx(
        "        let c = token::Client::new(&env, &a);\n"
        "        c.transfer(&env.current_contract_address(), &a, &amount);"
    ))
    assert f and f[0].severity == "medium"


def test_signature_safety_flags_unbound_verify() -> None:
    f = SIG.run(_ctx("        env.crypto().ed25519_verify(&pk, &msg, &sig);"))
    assert f and f[0].severity == "high" and f[0].confidence == 0.5


def test_signature_safety_quiet_with_nonce() -> None:
    src = (
        "use soroban_sdk::{contract, contractimpl, Env, BytesN};\n"
        "#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n"
        "    pub fn f(env: Env, pk: BytesN<32>, nonce: u64) {\n"
        "        env.crypto().ed25519_verify(&pk, &pk, &pk);\n"
        "        env.storage().persistent().set(&nonce, &true);\n"
        "    }\n}\n"
    )
    ctx = DetectorContext.from_sources(Path("."), [("lib.rs", src)])
    assert SIG.run(ctx) == []


def test_mev_flags_unprotected_swap() -> None:
    f = MEV.run(_ctx("        let out = swap_exact(amount);\n        let _ = out;"))
    assert f and f[0].severity == "medium" and f[0].confidence == 0.45


def test_mev_quiet_with_min_out() -> None:
    assert MEV.run(_ctx(
        "        let min_out = amount / 2;\n"
        "        let out = swap_exact(amount);\n"
        "        assert!(out >= min_out);"
    )) == []


def test_governance_flags_spot_balance_vote() -> None:
    f = GOV.run(_ctx(
        "        let power = TokenClient::new(&env, &a).balance(&a);\n"
        "        cast_vote(power);"
    ))
    assert f and f[0].severity == "high" and f[0].confidence == 0.5


def test_governance_quiet_with_snapshot() -> None:
    assert GOV.run(_ctx(
        "        let power = VotesClient::new(&env, &a).balance_at(&a, &10u32);\n"
        "        cast_vote(power);"
    )) == []


def _contract(*fns: str) -> DetectorContext:
    """Build a contractimpl from whole `pub fn ...` definitions."""
    body = "\n".join(fns)
    src = (
        "use soroban_sdk::{contract, contractimpl, token, Address, Env};\n"
        f"#[contract]\npub struct C;\n#[contractimpl]\nimpl C {{\n{body}\n}}\n"
    )
    return DetectorContext.from_sources(Path("."), [("lib.rs", src)])


_DEPOSIT_FN = (
    "    pub fn deposit(env: Env, from: Address, t: Address, amount: i128) {\n"
    "        from.require_auth();\n"
    "        token::Client::new(&env, &t)"
    ".transfer(&from, &env.current_contract_address(), &amount);\n"
    "    }"
)


def test_native_value_flags_deposit_without_withdraw() -> None:
    f = NATIVE.run(_contract(_DEPOSIT_FN))
    assert f and f[0].severity == "high" and f[0].confidence == 0.45
    assert "deposit" in f[0].context


def test_native_value_quiet_with_withdraw() -> None:
    withdraw_fn = (
        "    pub fn withdraw(env: Env, to: Address, t: Address, amount: i128) {\n"
        "        to.require_auth();\n"
        "        token::Client::new(&env, &t)"
        ".transfer(&env.current_contract_address(), &to, &amount);\n"
        "    }"
    )
    assert NATIVE.run(_contract(_DEPOSIT_FN, withdraw_fn)) == []
