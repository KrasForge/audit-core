"""Regression tests for ecosystem-pack defects found by cross-pack review.

Each test pins one reproduced false positive / mis-mapping so it cannot come
back: the shared Rust overflow scan's literal stripping and unary-operator
handling, the TON sender check's stdlib spelling, Anchor SPL authority linking,
the external-analyzer "informational" severity, and the Move pack's taxonomy
title lookup through pack_bridge.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.pack_bridge import _taxonomy_title, bridge_finding
from audit_core.rust_wasm.overflow import scan_unchecked_arithmetic

# ── #1 rust_wasm/overflow.py: literal stripping + unary deref ─────────────


@pytest.mark.parametrize("line", [
    'msg!("fee - see https://docs.example.com");',
    'let x = "amount - fee // note";',
])
def test_overflow_scan_ignores_string_containing_double_slash(line: str) -> None:
    # Comment-stripping used to run before string blanking, so the `//` inside
    # the literal cut it open and its prose was scanned as arithmetic.
    assert scan_unchecked_arithmetic("lib.rs", f"fn f() {{\n    {line}\n}}") == []


@pytest.mark.parametrize("line", [
    "if *balance < amount { return 0; }",
    "match *amount { 0 => 1, _ => 2 }",
    "return *self.total_supply;",
    "return -amount;",
])
def test_overflow_scan_ignores_unary_operator_after_keyword(line: str) -> None:
    assert scan_unchecked_arithmetic("lib.rs", f"fn f() {{\n    {line}\n}}") == []


@pytest.mark.parametrize("line, op", [
    ("let y = total * amount;", "*"),
    ("let z = amount - fee; // http://example.com", "-"),
    ("balance += amount;", "+"),
])
def test_overflow_scan_still_flags_binary_arithmetic(line: str, op: str) -> None:
    hits = scan_unchecked_arithmetic("lib.rs", f"fn f() {{\n    {line}\n}}")
    assert [h.operator for h in hits] == [op]


def test_solana_unchecked_math_quiet_on_url_in_msg() -> None:
    from audit_core.solana.checks.unchecked_math import DETECTOR
    from audit_core.solana.detectors import DetectorContext

    src = (
        "pub fn process(balance: &u64, amount: u64) -> u64 {\n"
        '    msg!("fee - see https://docs.example.com");\n'
        "    if *balance < amount { return 0; }\n"
        "    0\n"
        "}\n"
    )
    ctx = DetectorContext.from_sources(Path("."), [("lib.rs", src)])
    assert DETECTOR.run(ctx) == []


# ── #2 TON: equal_slices_bits / equal_slice_bits sender check ─────────────

_MINTER = """
() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    if (in_msg_body.slice_empty?()) { return (); }
    slice cs = in_msg_full.begin_parse();
    int flags = cs~load_uint(4);
    if (flags & 1) { return (); }
    slice sender_address = cs~load_msg_addr();
    int op = in_msg_body~load_uint(32);
    (int total_supply, slice admin_address, cell content) = load_data();
    if (op == op::change_admin) {
        throw_unless(73, EQ(sender_address, admin_address));
        save_data(total_supply, in_msg_body~load_msg_addr(), content);
        return ();
    }
    throw(0xffff);
}
"""


def _ton_ctx(text: str):
    from audit_core.ton.detectors import DetectorContext

    return DetectorContext.from_sources(Path("."), [("minter.fc", text)])


@pytest.mark.parametrize("builtin", ["equal_slices", "equal_slices_bits", "equal_slice_bits"])
def test_ton_unchecked_sender_accepts_every_stdlib_spelling(builtin: str) -> None:
    from audit_core.ton.checks.unchecked_sender import DETECTOR

    assert DETECTOR.run(_ton_ctx(_MINTER.replace("EQ(", f"{builtin}("))) == []


def test_ton_unchecked_sender_still_flags_missing_check() -> None:
    from audit_core.ton.checks.unchecked_sender import DETECTOR

    src = _MINTER.replace("throw_unless(73, EQ(sender_address, admin_address));\n", "")
    findings = DETECTOR.run(_ton_ctx(src))
    assert [f.detector for f in findings] == ["ton.unchecked-sender"]


@pytest.mark.parametrize("builtin", ["equal_slices_bits", "equal_slice_bits"])
def test_ton_access_guard_and_threat_model_accept_bits_spelling(builtin: str) -> None:
    from audit_core.ton import threat_model
    from audit_core.ton.checks._common import has_auth_guard

    assert has_auth_guard(f"if (x) {{ k = {builtin}(sender_address, owner_address); }}")
    assert threat_model._SENDER_SIGNAL.search(f"{builtin}(a, b)")


# ── #3 Solana: Anchor SPL token::authority links to the signer ────────────


@pytest.mark.parametrize("attr", [
    "mut, token::authority = authority",
    "mut, associated_token::mint = mint, associated_token::authority = authority",
])
def test_solana_missing_constraint_accepts_spl_token_authority(attr: str) -> None:
    from audit_core.solana.checks.missing_constraint import DETECTOR
    from audit_core.solana.detectors import DetectorContext

    src = (
        "#[derive(Accounts)]\n"
        "pub struct Deposit<'info> {\n"
        f"    #[account({attr})]\n"
        "    pub user_token: Account<'info, TokenAccount>,\n"
        "    pub authority: Signer<'info>,\n"
        "}\n"
    )
    assert DETECTOR.run(DetectorContext.from_sources(Path("."), [("lib.rs", src)])) == []


def test_solana_missing_constraint_token_authority_must_be_the_signer() -> None:
    from audit_core.solana.checks.missing_constraint import DETECTOR
    from audit_core.solana.detectors import DetectorContext

    src = (
        "#[derive(Accounts)]\n"
        "pub struct Deposit<'info> {\n"
        "    #[account(mut, token::authority = someone_else)]\n"
        "    pub user_token: Account<'info, TokenAccount>,\n"
        "    pub authority: Signer<'info>,\n"
        "}\n"
    )
    findings = DETECTOR.run(DetectorContext.from_sources(Path("."), [("lib.rs", src)]))
    assert [f.category for f in findings] == ["missing-constraint"]


# ── #4 external analyzers: "Informational" maps to info ───────────────────


@pytest.mark.parametrize("module", [
    "audit_core.solana.integrations._external",
    "audit_core.move_lang.integrations._external",
    "audit_core.cairo.integrations._external",
])
def test_external_informational_maps_to_info(module: str) -> None:
    import importlib

    normalise = importlib.import_module(module).normalise
    payload = {"issues": [{"title": "Missing doc", "severity": "Informational"}]}
    assert [f.severity for f in normalise("x", payload)] == ["info"]


# ── #5 pack_bridge: move → move_lang taxonomy alias ───────────────────────


def test_pack_bridge_resolves_move_taxonomy_title() -> None:
    from audit_core.move_lang import taxonomy

    expected = taxonomy.CATEGORIES["capability-leak"].title
    assert _taxonomy_title("move", "capability-leak") == expected
    bridged = bridge_finding(
        {"detector": "move.capability-leak", "category": "capability-leak",
         "severity": "high", "message": "m"},
        pack="move", index=0,
    )
    assert bridged["title"] == expected
    assert bridged["pack"] == "move"  # provenance keeps the pack name verbatim
