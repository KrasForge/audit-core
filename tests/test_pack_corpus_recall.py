"""Mutation-based RECALL guard for the per-pack clean corpora (#749).

The clean corpora (``tests/<pack>_clean.py``, ``CLEAN: list[str]``) and the
harness in ``tests/test_pack_precision.py`` assert ZERO findings over a set of
fully-defensive contracts: a *precision* floor. #747 deepened those contracts so
each detector's SAFE path is genuinely present-but-guarded rather than merely
absent. But a zero-findings benchmark proves nothing about *recall*: a detector
that silently stopped recognizing a safe idiom -- or one whose guard the clean
contract leans on turns out never to have been load-bearing -- would keep the
precision benchmark green while quietly going blind.

This module adds the missing direction. Each ``RecallCase`` names a guard
substring that exists in at least one of a pack's clean contracts and a minimal
unsafe/removed replacement, then checks BOTH directions against the FIRST clean
contract that contains the guard:

* the CLEAN contract -> the target detector category does NOT fire (a sanity
  check: the guard really is what keeps that detector quiet), and
* the MUTATED contract (``original.replace(find, replace, 1)``) -> the target
  category DOES fire (proof the detector still recognizes the unsafe shape, so
  the guard in the clean contract is load-bearing).

A stale ``find`` (a guard the corpus no longer contains) fails loudly rather
than silently passing, so this test also pins the exact defensive idioms the
clean corpora are built on. Every mutation is minimal and anchored on a stable
substring; because #744 blanks string-literal contents before the arithmetic
scanners match, each unsafe replacement puts its operator / ``/`` / amount in
REAL code, never inside a string.

Coverage: at least one case for every one of the 11 shipped ecosystem packs
(solana, cairo, move_lang, cosmwasm, ink, rust_wasm, soroban, stylus, sway, ton,
cardano). See tests/test_pack_precision.py for the sibling precision benchmark.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import audit_core.cairo.checks  # noqa: F401  (registers all detectors)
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
from tests.cairo_clean import CLEAN as CAIRO_CLEAN
from tests.cardano_clean import CLEAN as CARDANO_CLEAN
from tests.cosmwasm_clean import CLEAN as COSMWASM_CLEAN
from tests.ink_clean import CLEAN as INK_CLEAN
from tests.move_clean import CLEAN as MOVE_CLEAN
from tests.rust_wasm_clean import CLEAN as RUST_WASM_CLEAN
from tests.solana_clean import CLEAN as SOLANA_CLEAN
from tests.soroban_clean import CLEAN as SOROBAN_CLEAN
from tests.stylus_clean import CLEAN as STYLUS_CLEAN
from tests.sway_clean import CLEAN as SWAY_CLEAN
from tests.ton_clean import CLEAN as TON_CLEAN


# --- ctx builders: same DetectorContext.from_sources seam as test_pack_precision
def _solana_ctx(text: str) -> Any:
    return SolanaCtx.from_sources(Path("."), [("lib.rs", text)])


def _cairo_ctx(text: str) -> Any:
    return CairoCtx.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def _move_ctx(text: str) -> Any:
    return MoveCtx.from_sources(Path("."), [("m.move", text)], "generic")


def _cosmwasm_ctx(text: str) -> Any:
    return CosmwasmCtx.from_sources(Path("."), [("contract.rs", text)])


def _ink_ctx(text: str) -> Any:
    return InkCtx.from_sources(Path("."), [("lib.rs", text)])


def _rust_wasm_ctx(text: str) -> Any:
    return RustWasmCtx.from_sources(Path("."), [("lib.rs", text)])


def _soroban_ctx(text: str) -> Any:
    return SorobanCtx.from_sources(Path("."), [("lib.rs", text)])


def _stylus_ctx(text: str) -> Any:
    return StylusCtx.from_sources(Path("."), [("lib.rs", text)])


def _sway_ctx(text: str) -> Any:
    return SwayCtx.from_sources(Path("."), [("main.sw", text)])


def _ton_ctx(text: str) -> Any:
    # A Tact contract carries a ``contract Name { ... }`` block; a FunC program
    # does not. The file extension selects the parser, so pick it by content.
    fname = "main.tact" if "contract " in text else "main.fc"
    return TonCtx.from_sources(Path("."), [(fname, text)])


def _cardano_ctx(text: str) -> Any:
    return CardanoCtx.from_sources(Path("."), [("main.ak", text)])


@dataclass(frozen=True)
class RecallCase:
    """One curated mutation: locate the first ``clean`` contract containing
    ``find``; the target ``category`` must be quiet on it and must fire once
    ``find`` is replaced by the unsafe/removed ``replace``."""

    pack: str
    detectors: Callable[[], list[Any]]  # pack all_detectors
    ctx_builder: Callable[[str], Any]
    clean: list[str]  # the pack CLEAN list
    find: str  # guard substring present in >= 1 clean contract
    replace: str  # unsafe/removed replacement that makes `category` fire
    category: str  # the detector category expected to fire after mutation


CASES: list[RecallCase] = [
    # solana -- dos-griefing: the unbounded ``for acc in remaining_accounts``
    # loop is only safe because of the ``len() <= MAX_RECIPIENTS`` bound; drop
    # the bound and the compute-budget griefing loop is flagged again.
    RecallCase(
        "solana", solana_detectors, _solana_ctx, SOLANA_CLEAN,
        "ctx.remaining_accounts.len() <= MAX_RECIPIENTS",
        "true",
        "dos-griefing",
    ),
    # cairo -- upgrade-authority: the ``replace_class_syscall`` class-hash
    # upgrade is gated by a stored-owner assertion; remove the gate and anyone
    # can swap the code.
    RecallCase(
        "cairo", cairo_detectors, _cairo_ctx, CAIRO_CLEAN,
        "assert(get_caller_address() == self.owner.read(), 'not owner');\n"
        "        replace_class_syscall(new_class).unwrap_syscall();",
        "replace_class_syscall(new_class).unwrap_syscall();",
        "upgrade-authority",
    ),
    # move_lang -- dos-griefing: the batch ``payout`` loop is bounded by a
    # ``vector::length(&recipients) <= 100`` check; weaken it to an always-true
    # ``>= 0`` and the unbounded loop is flagged.
    RecallCase(
        "move_lang", move_detectors, _move_ctx, MOVE_CLEAN,
        "assert!(vector::length(&recipients) <= 100, 1);",
        "assert!(vector::length(&recipients) >= 0, 1);",
        "dos-griefing",
    ),
    # cosmwasm -- access-control: the ``Payout`` execute arm dispatches a
    # ``BankMsg::Send`` behind an ``ensure_eq!(info.sender, ADMIN, ...)`` gate;
    # drop the sender gate and the value-moving arm is flagged.
    RecallCase(
        "cosmwasm", cosmwasm_detectors, _cosmwasm_ctx, COSMWASM_CLEAN,
        "ensure_eq!(info.sender, ADMIN.load(deps.storage)?, ContractError::Unauthorized {});",
        "let _ = deps.storage;",
        "access-control",
    ),
    # ink -- zero-address: ``set_guardian`` writes a caller value into the
    # ``guardian`` slot behind an ``AccountId::from([0u8; 32])`` check; drop the
    # check and the privileged-slot write is flagged.
    RecallCase(
        "ink", ink_detectors, _ink_ctx, INK_CLEAN,
        'assert!(new_guardian != AccountId::from([0u8; 32]), "zero address");',
        "let _ = new_guardian;",
        "zero-address",
    ),
    # rust_wasm -- zero-address: ``set_admin`` writes ``new_admin`` into the
    # ``admin`` slot behind an ``Address::zero()`` guard; drop the guard.
    RecallCase(
        "rust_wasm", rust_wasm_detectors, _rust_wasm_ctx, RUST_WASM_CLEAN,
        'require(new_admin != Address::zero(), "zero address");\n    self.admin = new_admin;',
        "self.admin = new_admin;",
        "zero-address",
    ),
    # rust_wasm -- arithmetic-overflow: the vault debits with
    # ``bal.checked_sub(amount)``; turn it into a bare ``bal - amount`` on
    # amount-hint operands and the overflow scanner fires.
    RecallCase(
        "rust_wasm", rust_wasm_detectors, _rust_wasm_ctx, RUST_WASM_CLEAN,
        "self.balances.insert(caller, bal.checked_sub(amount).unwrap());",
        "self.balances.insert(caller, bal - amount);",
        "arithmetic-overflow",
    ),
    # soroban -- missing-require-auth: ``set_fee`` gates the mutation on
    # ``admin.require_auth()``; remove the auth call.
    RecallCase(
        "soroban", soroban_detectors, _soroban_ctx, SOROBAN_CLEAN,
        "admin.require_auth();",
        "let _ = admin;",
        "missing-require-auth",
    ),
    # stylus -- zero-address: ``set_owner`` guards the owner write with
    # ``new_owner != Address::ZERO``; invert it to ``==`` so the guard no longer
    # rejects the zero address.
    RecallCase(
        "stylus", stylus_detectors, _stylus_ctx, STYLUS_CLEAN,
        'assert!(new_owner != Address::ZERO, "zero address");',
        'assert!(new_owner == Address::ZERO, "zero address");',
        "zero-address",
    ),
    # stylus -- unchecked-arithmetic: the vault withdrawal debits with
    # ``bal.checked_sub(amount)``; turn it into a bare ``bal - amount``.
    RecallCase(
        "stylus", stylus_detectors, _stylus_ctx, STYLUS_CLEAN,
        'let remaining = bal.checked_sub(amount).expect("underflow");',
        "let remaining = bal - amount;",
        "unchecked-arithmetic",
    ),
    # sway -- zero-address: ``set_owner`` writes ``new_owner`` behind a
    # ``ZERO_B256`` check; drop the check entirely.
    RecallCase(
        "sway", sway_detectors, _sway_ctx, SWAY_CLEAN,
        'require(new_owner != Identity::Address(Address::from(ZERO_B256)), "zero owner");',
        "let _ = new_owner;",
        "zero-address",
    ),
    # ton -- unchecked-arithmetic: the ``preview_share`` get-method does its
    # share math with the scaled ``muldivr`` builtin; replace it with bare
    # ``*`` / ``/`` on amount-hint operands and the scanner fires.
    RecallCase(
        "ton", ton_detectors, _ton_ctx, TON_CLEAN,
        "muldivr(user_part, pool_total, total_shares)",
        "user_part * pool_total / total_shares",
        "unchecked-arithmetic",
    ),
    # cardano -- division-by-zero: the ``redeem_amount`` helper guards its
    # ``numerator / total_shares`` division with ``expect total_shares > 0``;
    # weaken it to an always-true ``>= 0`` and the bare division is flagged.
    RecallCase(
        "cardano", cardano_detectors, _cardano_ctx, CARDANO_CLEAN,
        "expect total_shares > 0\n  let numerator",
        "expect total_shares >= 0\n  let numerator",
        "division-by-zero",
    ),
    # cardano -- missing-signer-check: the vault ``spend`` authorizes the
    # withdrawal with ``must_be_signed_by(self, d.owner)``; remove the signer
    # check.
    RecallCase(
        "cardano", cardano_detectors, _cardano_ctx, CARDANO_CLEAN,
        "expect must_be_signed_by(self, d.owner)",
        'expect d.owner != #""',
        "missing-signer-check",
    ),
]

_CASE_IDS = [f"{c.pack}-{c.category}" for c in CASES]

# The 11 shipped ecosystem packs; every one must carry at least one recall case.
_ALL_PACKS = frozenset({
    "solana", "cairo", "move_lang", "cosmwasm", "ink", "rust_wasm",
    "soroban", "stylus", "sway", "ton", "cardano",
})


def _fired_categories(case: RecallCase, text: str) -> set[str]:
    ctx = case.ctx_builder(text)
    return {det.category for det in case.detectors() for _ in det.run(ctx)}


def _first_clean_with(case: RecallCase) -> str:
    for src in case.clean:
        if case.find in src:
            return src
    raise AssertionError(
        f"[{case.pack}] stale mutation anchor: no clean contract contains "
        f"{case.find!r} -- update the RecallCase to a guard the corpus still has"
    )


def test_every_pack_has_a_recall_case() -> None:
    covered = {c.pack for c in CASES}
    missing = sorted(_ALL_PACKS - covered)
    assert not missing, f"packs with no mutation recall case: {missing}"
    unknown = sorted(covered - _ALL_PACKS)
    assert not unknown, f"recall cases for unknown packs: {unknown}"


@pytest.mark.parametrize("case", CASES, ids=_CASE_IDS)
def test_guard_is_load_bearing(case: RecallCase) -> None:
    original = _first_clean_with(case)

    # Direction 1 (sanity): the clean contract is quiet on the target category,
    # so the guard we are about to remove really is what keeps it quiet.
    clean_fired = _fired_categories(case, original)
    assert case.category not in clean_fired, (
        f"[{case.pack}] {case.category} already fires on the CLEAN contract "
        f"before mutation; this mutation cannot prove the guard is load-bearing "
        f"(clean fired: {sorted(clean_fired)})"
    )

    # Direction 2 (recall): removing the guard makes the detector fire again.
    mutated = original.replace(case.find, case.replace, 1)
    assert mutated != original, (
        f"[{case.pack}] replacing {case.find!r} did not change the contract"
    )
    mutated_fired = _fired_categories(case, mutated)
    assert case.category in mutated_fired, (
        f"[{case.pack}] {case.category} did NOT fire after removing the guard "
        f"{case.find!r} -> {case.replace!r}; the detector no longer recognizes "
        f"the unsafe idiom (mutated fired: {sorted(mutated_fired)})"
    )
