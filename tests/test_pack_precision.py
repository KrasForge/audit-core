"""Per-pack false-positive precision benchmark (#742).

The golden good/bad fixtures in ``tests/<pack>_golden.py`` prove that each
detector fires on its own bad fixture and stays quiet on its own good
fixture -- but a "good" fixture is deliberately minimal and single-axis: it
is safe for *its* category only, and may legitimately still contain another
category's unsafe pattern (e.g. a good ``access-control`` fixture doesn't
also bother to use checked arithmetic). Running the full registry over those
fixtures is not a clean cross-detector signal.

This module runs the FULL detector registry of each STABLE pack over a small
corpus of fully-clean, all-axes-defensive contracts (``tests/<pack>_clean.py``,
``CLEAN: list[str]``) and asserts zero findings. Any detector that fires here
is a genuine cross-detector false positive: either the clean contract is
missing a defensive measure (fix the contract) or the detector's heuristic is
too aggressive (tighten it, without breaking its golden bad-fixture
detection). See docs/ecosystem-packs.md for the full write-up.

Scope: all 11 shipped ecosystem packs (solana, cairo, move_lang, cosmwasm, ink,
rust_wasm, soroban, stylus, sway, ton, cardano).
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


@dataclass(frozen=True)
class PackSpec:
    """One STABLE pack's precision-benchmark wiring."""

    name: str
    all_detectors: Callable[[], list[Any]]
    ctx_builder: Callable[[str], Any]
    clean: list[str]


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


PACKS: list[PackSpec] = [
    PackSpec("solana", solana_detectors, _solana_ctx, SOLANA_CLEAN),
    PackSpec("cairo", cairo_detectors, _cairo_ctx, CAIRO_CLEAN),
    PackSpec("move_lang", move_detectors, _move_ctx, MOVE_CLEAN),
    PackSpec("cosmwasm", cosmwasm_detectors, _cosmwasm_ctx, COSMWASM_CLEAN),
    PackSpec("ink", ink_detectors, _ink_ctx, INK_CLEAN),
    PackSpec("rust_wasm", rust_wasm_detectors, _rust_wasm_ctx, RUST_WASM_CLEAN),
    PackSpec("soroban", soroban_detectors, _soroban_ctx, SOROBAN_CLEAN),
    PackSpec("stylus", stylus_detectors, _stylus_ctx, STYLUS_CLEAN),
    PackSpec("sway", sway_detectors, _sway_ctx, SWAY_CLEAN),
    PackSpec("ton", ton_detectors, _ton_ctx, TON_CLEAN),
    PackSpec("cardano", cardano_detectors, _cardano_ctx, CARDANO_CLEAN),
]

_CASES = [(pack, idx) for pack in PACKS for idx in range(len(pack.clean))]
_CASE_IDS = [f"{pack.name}[{idx}]" for pack, idx in _CASES]


def test_every_pack_has_a_clean_corpus() -> None:
    empty = [pack.name for pack in PACKS if len(pack.clean) < 3]
    assert not empty, f"packs with fewer than 3 clean contracts: {empty}"


def test_clean_contracts_are_substantive() -> None:
    """Guard against vacuous corpora: a benchmark over empty/trivial strings is
    green for the wrong reason. Every clean contract must be a real, non-trivial
    contract (a declaration block, not a stub)."""
    trivial: list[str] = []
    for pack in PACKS:
        for idx, src in enumerate(pack.clean):
            body = src.strip()
            if len(body) < 120 or "\n" not in body:
                trivial.append(f"{pack.name}[{idx}] ({len(body)} chars)")
    assert not trivial, f"trivial/empty clean contracts (fill them): {trivial}"


@pytest.mark.parametrize("pack, idx", _CASES, ids=_CASE_IDS)
def test_clean_contract_trips_nothing(pack: PackSpec, idx: int) -> None:
    ctx = pack.ctx_builder(pack.clean[idx])
    fired = [(det.id, det.category) for det in pack.all_detectors() for _ in det.run(ctx)]
    assert not fired, (
        f"false positive(s) on {pack.name} clean contract #{idx}: "
        + ", ".join(f"{det_id} (category={category})" for det_id, category in fired)
    )


def test_precision_summary(capsys: pytest.CaptureFixture[str]) -> None:
    """Print per-pack (detector count, clean-corpus size, total findings)."""
    lines = ["pack-precision summary (detectors, clean-corpus size, findings):"]
    grand_total = 0
    for pack in PACKS:
        dets = pack.all_detectors()
        total = 0
        for text in pack.clean:
            ctx = pack.ctx_builder(text)
            for det in dets:
                total += len(det.run(ctx))
        grand_total += total
        lines.append(
            f"  {pack.name:<10} detectors={len(dets):>3}  "
            f"clean_corpus={len(pack.clean):>2}  findings={total}"
        )
    print("\n".join(lines))
    assert grand_total == 0
