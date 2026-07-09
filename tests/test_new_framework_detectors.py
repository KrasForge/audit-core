"""Targeted tests for the new framework-specific detectors (issues #715-#720).

The per-pack fixtures harnesses already prove each detector flags its golden
``bad`` and stays quiet on its golden ``good``; these add severity/edge-case
assertions and confirm the low-false-positive guards.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.unchecked_syscall import DETECTOR as CAIRO_SYSCALL
from audit_core.cairo.detectors import DetectorContext as CairoCtx
from audit_core.cosmwasm.checks.unchecked_address import DETECTOR as CW_ADDR
from audit_core.cosmwasm.detectors import DetectorContext as CwCtx
from audit_core.ink.checks.allow_reentry import DETECTOR as INK_REENTRY
from audit_core.ink.detectors import DetectorContext as InkCtx
from audit_core.move_lang.checks.randomness import DETECTOR as MOVE_RAND
from audit_core.move_lang.detectors import DetectorContext as MoveCtx
from audit_core.solana.checks.remaining_accounts import DETECTOR as SOL_REMAIN
from audit_core.solana.detectors import DetectorContext as SolCtx
from audit_core.soroban.checks.temporary_storage import DETECTOR as SB_TEMP
from audit_core.soroban.detectors import DetectorContext as SbCtx


def _one(ctxcls, text):
    return ctxcls.from_sources(Path("."), [("lib.rs", text)])


# ── solana: unvalidated remaining_accounts ─────────────────────────────────


def test_solana_remaining_accounts_flags_high():
    f = SOL_REMAIN.run(_one(SolCtx,
        "pub fn f(ctx: Context<D>) -> Result<()> {\n"
        "  for a in ctx.remaining_accounts.iter() {\n"
        "    invoke(&ix(a), &[a.clone()])?;\n  }\n  Ok(()) }"))
    assert f and f[0].severity == "high"
    assert f[0].category == "unvalidated-remaining-accounts"


def test_solana_remaining_accounts_quiet_with_owner_check():
    assert SOL_REMAIN.run(_one(SolCtx,
        "pub fn f(ctx: Context<D>) -> Result<()> {\n"
        "  for a in ctx.remaining_accounts.iter() {\n"
        "    require_keys_eq!(*a.owner, spl_token::ID);\n"
        "    invoke(&ix(a), &[a.clone()])?;\n  }\n  Ok(()) }")) == []


def test_solana_remaining_accounts_quiet_without_cpi():
    assert SOL_REMAIN.run(_one(SolCtx,
        "pub fn f(ctx: Context<D>) { let n = ctx.remaining_accounts.iter().count(); }")) == []


# ── cairo: unchecked syscall result ────────────────────────────────────────


def test_cairo_syscall_flags_discarded():
    f = CAIRO_SYSCALL.run(_one(CairoCtx,
        "fn f() { let _ = call_contract_syscall(a, s, d); }"))
    assert f and f[0].severity == "medium"


def test_cairo_syscall_quiet_when_handled():
    assert CAIRO_SYSCALL.run(_one(CairoCtx,
        "fn f() { call_contract_syscall(a, s, d).unwrap_syscall(); }")) == []


def test_cairo_syscall_quiet_on_non_syscall_discard():
    assert CAIRO_SYSCALL.run(_one(CairoCtx, "fn f() { let _ = self.x.read(); }")) == []


# ── move: randomness in public entry ───────────────────────────────────────


def test_move_randomness_flags_public_entry():
    f = MOVE_RAND.run(_one(MoveCtx,
        "module 0xA::m {\n  public entry fun draw(u: &signer) {\n"
        "    let r = randomness::u64_range(0, 10);\n  }\n}"))
    assert f and f[0].severity == "high"


def test_move_randomness_quiet_with_gate():
    assert MOVE_RAND.run(_one(MoveCtx,
        "module 0xA::m {\n  #[randomness]\n  entry fun draw(u: &signer) {\n"
        "    let r = randomness::u64_range(0, 10);\n  }\n}")) == []


def test_move_randomness_quiet_without_randomness():
    assert MOVE_RAND.run(_one(MoveCtx,
        "module 0xA::m { public entry fun f(u: &signer) { do_thing(u); } }")) == []


# ── cosmwasm: unchecked address ────────────────────────────────────────────


def test_cosmwasm_addr_flags_user_input():
    f = CW_ADDR.run(_one(CwCtx, "fn f(m: Msg) { let o = Addr::unchecked(m.owner); }"))
    assert f and f[0].severity == "high"


def test_cosmwasm_addr_quiet_on_validate():
    assert CW_ADDR.run(_one(CwCtx,
        "fn f(deps: DepsMut, m: Msg) { let o = deps.api.addr_validate(&m.owner)?; }")) == []


def test_cosmwasm_addr_quiet_on_literal():
    assert CW_ADDR.run(_one(CwCtx, 'fn f() { let o = Addr::unchecked("cosmos1const"); }')) == []


# ── ink: ALLOW_REENTRY ─────────────────────────────────────────────────────


def test_ink_allow_reentry_flags_flag():
    f = INK_REENTRY.run(_one(InkCtx, "fn f() { b.call_flags(CallFlags::ALLOW_REENTRY).invoke(); }"))
    assert f and f[0].severity == "high"


def test_ink_allow_reentry_flags_setter():
    assert INK_REENTRY.run(_one(InkCtx, "fn f() { c.set_allow_reentry(true); }"))


def test_ink_allow_reentry_quiet_by_default():
    assert INK_REENTRY.run(_one(InkCtx, "fn f() { b.call(to).invoke(); }")) == []


# ── soroban: critical state in temporary storage ───────────────────────────


def _sb(body):
    src = ("use soroban_sdk::{contract, contractimpl, Env};\n#[contract]\n"
           "pub struct C;\n#[contractimpl]\nimpl C {\n"
           f"    pub fn f(env: Env) {{\n{body}\n    }}\n}}\n")
    return SbCtx.from_sources(Path("."), [("lib.rs", src)])


def test_soroban_temp_flags_balance():
    f = SB_TEMP.run(_sb("        env.storage().temporary().set(&DataKey::Balance(a), &amount);"))
    assert f and f[0].severity == "high"


def test_soroban_temp_quiet_on_persistent():
    assert SB_TEMP.run(_sb("        env.storage().persistent().set(&DataKey::Balance(a), &amount);")) == []


def test_soroban_temp_quiet_on_ephemeral():
    assert SB_TEMP.run(_sb("        env.storage().temporary().set(&DataKey::Lock, &true);")) == []
