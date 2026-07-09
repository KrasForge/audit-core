"""Regression guard for the string-literal / comment false-positive class (#744).

The amount-scanning detectors (division-by-zero, rounding-direction,
precision-loss, token-compatibility, and the unchecked/overflow arithmetic
scanners) used to treat the contents of string literals and trailing comments
as code: a panic/trace message like ``"fee must be non-negative"`` or an oracle
pair id like ``"ETH/USD"``, or an ``as u64`` / ``1000000`` mentioned in prose,
would register as phantom arithmetic. Every pack's line-scanners now blank
string-literal contents (and trailing ``//``/``;;`` comments) before matching.

For each pack this test feeds a contract whose ONLY amount-word-plus-operator /
``/`` / narrow-cast / hardcoded-decimal occurrence lives inside a string, and
asserts none of the arithmetic-class detectors fire. A positive control proves
the fix is narrow: the same shape in real code still fires.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import audit_core.cairo.checks  # noqa: F401
import audit_core.cardano.checks  # noqa: F401
import audit_core.cosmwasm.checks  # noqa: F401
import audit_core.ink.checks  # noqa: F401
import audit_core.move_lang.checks  # noqa: F401
import audit_core.rust_wasm.checks  # noqa: F401
import audit_core.solana.checks  # noqa: F401
import audit_core.soroban.checks  # noqa: F401
import audit_core.stylus.checks  # noqa: F401
import audit_core.sway.checks  # noqa: F401
import audit_core.ton.checks  # noqa: F401
from audit_core.cairo.detectors import DetectorContext as CairoCtx
from audit_core.cairo.detectors import all_detectors as cairo_detectors
from audit_core.cardano.detectors import DetectorContext as CardanoCtx
from audit_core.cardano.detectors import all_detectors as cardano_detectors
from audit_core.cosmwasm.detectors import DetectorContext as CosmwasmCtx
from audit_core.cosmwasm.detectors import all_detectors as cosmwasm_detectors
from audit_core.ink.detectors import DetectorContext as InkCtx
from audit_core.ink.detectors import all_detectors as ink_detectors
from audit_core.move_lang.detectors import DetectorContext as MoveCtx
from audit_core.move_lang.detectors import all_detectors as move_detectors
from audit_core.rust_wasm.detectors import DetectorContext as RustWasmCtx
from audit_core.rust_wasm.detectors import all_detectors as rust_wasm_detectors
from audit_core.solana.detectors import DetectorContext as SolanaCtx
from audit_core.solana.detectors import all_detectors as solana_detectors
from audit_core.soroban.detectors import DetectorContext as SorobanCtx
from audit_core.soroban.detectors import all_detectors as soroban_detectors
from audit_core.stylus.detectors import DetectorContext as StylusCtx
from audit_core.stylus.detectors import all_detectors as stylus_detectors
from audit_core.sway.detectors import DetectorContext as SwayCtx
from audit_core.sway.detectors import all_detectors as sway_detectors
from audit_core.ton.detectors import DetectorContext as TonCtx
from audit_core.ton.detectors import all_detectors as ton_detectors

# Detector categories whose line-scanners look at amount words / operators /
# ``/`` / narrow casts / hardcoded decimals -- the ones a string literal could
# spuriously trip.
_ARITH_CATEGORIES = frozenset({
    "division-by-zero",
    "rounding-direction",
    "precision-loss",
    "token-compatibility",
    "unchecked-arithmetic",
    "arithmetic-overflow",
    "precision-arithmetic",
})


def _rust_wasm_ctx(text: str) -> Any:
    return RustWasmCtx.from_sources(Path("."), [("lib.rs", text)])


def _soroban_ctx(text: str) -> Any:
    return SorobanCtx.from_sources(Path("."), [("lib.rs", text)])


def _stylus_ctx(text: str) -> Any:
    return StylusCtx.from_sources(Path("."), [("lib.rs", text)])


def _sway_ctx(text: str) -> Any:
    return SwayCtx.from_sources(Path("."), [("main.sw", text)])


def _ink_ctx(text: str) -> Any:
    return InkCtx.from_sources(Path("."), [("lib.rs", text)])


def _cosmwasm_ctx(text: str) -> Any:
    return CosmwasmCtx.from_sources(Path("."), [("contract.rs", text)])


def _ton_ctx(text: str) -> Any:
    return TonCtx.from_sources(Path("."), [("main.fc", text)])


def _cardano_ctx(text: str) -> Any:
    return CardanoCtx.from_sources(Path("."), [("main.ak", text)])


def _cairo_ctx(text: str) -> Any:
    return CairoCtx.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def _move_ctx(text: str) -> Any:
    return MoveCtx.from_sources(Path("."), [("m.move", text)], "generic")


def _solana_ctx(text: str) -> Any:
    return SolanaCtx.from_sources(Path("."), [("lib.rs", text)])


# A string/comment whose prose mentions an amount, a subtraction, an "ETH/USD"
# slash, an "as u64" narrowing, and a hardcoded 1000000 scale -- none of which
# is real arithmetic. Embedded in each pack's own function/message idiom.
_RUST_FAMILY_MSG = 'the fee amount must be non-negative, price ETH/USD as u64 scale 1000000'

# (pack, all_detectors, ctx_builder, string-only source)
_CASES: list[tuple[str, Callable[[], list[Any]], Callable[[str], Any], str]] = [
    (
        "rust_wasm", rust_wasm_detectors, _rust_wasm_ctx,
        f'pub fn note() {{\n    panic!("{_RUST_FAMILY_MSG}");\n}}\n',
    ),
    (
        "soroban", soroban_detectors, _soroban_ctx,
        '#[contractimpl]\nimpl C {\n    pub fn note(e: Env) {\n'
        f'        panic!("{_RUST_FAMILY_MSG}");\n    }}\n}}\n',
    ),
    (
        "stylus", stylus_detectors, _stylus_ctx,
        '#[public]\nimpl C {\n    pub fn note(&self) {\n'
        f'        panic!("{_RUST_FAMILY_MSG}");\n    }}\n}}\n',
    ),
    (
        "sway", sway_detectors, _sway_ctx,
        'impl C for Contract {\n    fn note() {\n'
        f'        require(true, "{_RUST_FAMILY_MSG}");\n    }}\n}}\n',
    ),
    (
        "ink", ink_detectors, _ink_ctx,
        f'#[ink(message)]\npub fn note(&self) {{\n    panic!("{_RUST_FAMILY_MSG}");\n}}\n',
    ),
    (
        "cosmwasm", cosmwasm_detectors, _cosmwasm_ctx,
        f'pub fn note() {{\n    let _e = String::from("{_RUST_FAMILY_MSG}");\n}}\n',
    ),
    (
        "ton", ton_detectors, _ton_ctx,
        '() note() impure {\n'
        '    ;; the fee amount must be non-negative, price ETH/USD scale 1000000\n'
        '    return "the fee amount must be non-negative, price ETH/USD scale 1000000";\n}\n',
    ),
    (
        "cardano", cardano_detectors, _cardano_ctx,
        'fn note() -> Bool {\n'
        '    trace @"the fee amount must be non-negative, price ETH/USD as u64 scale 1000000"\n'
        '    True\n}\n',
    ),
    (
        "cairo", cairo_detectors, _cairo_ctx,
        "fn note() {\n"
        "    let _s = 'fee amount shares a * b / c 1000000000000000000 as u64';\n}\n",
    ),
    (
        "move_lang", move_detectors, _move_ctx,
        "module 0x1::m {\n    fun redeem_note() {\n"
        '        let _s = b"fee amount shares a * b / c as u64 scale 1000000";\n    }\n}\n',
    ),
    (
        "solana", solana_detectors, _solana_ctx,
        "pub fn note() {\n"
        '    msg!("fee amount shares a / b as u64 scale 1000000000");\n}\n',
    ),
]

_CASE_IDS = [name for name, *_ in _CASES]


@pytest.mark.parametrize("name, detectors, ctx_builder, src", _CASES, ids=_CASE_IDS)
def test_arith_detectors_ignore_string_literals(
    name: str,
    detectors: Callable[[], list[Any]],
    ctx_builder: Callable[[str], Any],
    src: str,
) -> None:
    ctx = ctx_builder(src)
    fired = [
        det.category
        for det in detectors()
        for _ in det.run(ctx)
        if det.category in _ARITH_CATEGORIES
    ]
    assert not fired, (
        f"{name}: arithmetic-class detector fired on content that lives only "
        f"inside a string/comment: {sorted(set(fired))}"
    )


def test_positive_control_real_arithmetic_still_fires() -> None:
    """The fix is narrow: the same amount arithmetic in REAL code still fires."""
    # rust_wasm: a real unguarded subtraction on amount-like operands.
    ctx = _rust_wasm_ctx(
        "pub fn debit(bal: u128, amount: u128) -> u128 {\n"
        "    let remaining = bal - amount;\n"
        "    remaining\n}\n"
    )
    cats = {det.category for det in rust_wasm_detectors() for _ in det.run(ctx)}
    assert "arithmetic-overflow" in cats or "unchecked-arithmetic" in cats

    # ton: a real unguarded amount subtraction.
    tctx = _ton_ctx(
        "() debit(int amount) impure {\n"
        "    int balance = get_balance();\n"
        "    int remaining = balance - amount;\n"
        "    save_data(remaining);\n}\n"
    )
    tcats = {det.category for det in ton_detectors() for _ in det.run(tctx)}
    assert "unchecked-arithmetic" in tcats
