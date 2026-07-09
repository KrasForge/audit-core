"""Kani bounded-model-checking harness generation for the Rust-family packs.

`Kani <https://model-checking.github.io/kani/>`_ is a bit-precise bounded model
checker for Rust. This shared module turns the p2 threat-model *invariants*
(produced by each pack's ``threat_model.py``) into ``#[kani::proof]`` harness
skeletons and wraps ``cargo kani`` execution with graceful degradation.

Two entry points:

* :func:`generate_harnesses` maps each invariant onto a proof-harness kind
  (arithmetic-no-overflow, balance conservation, monotonic supply/shares,
  no-panic-on-valid-input) and emits Rust source with ``// TODO`` fill-ins for
  the pack-specific state setup.
* :func:`run_kani` writes those harnesses under ``<out>/<pack>/kani/``, invokes
  ``cargo kani`` when the binary is present (returning ``{"available": false}``
  rather than failing when it is not), and writes a ``kani.json`` payload.

The harnesses are scaffolds: a real proof needs the contract's own state
construction wired in where the ``// TODO`` markers sit. They are emitted p5
formal-layer leads, not machine-checked proofs on their own.
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.runner import run

# The cargo subcommand ships as the ``cargo-kani`` binary on PATH.
KANI_BINARY = "cargo-kani"

# Harness kinds, in classification-priority order.
KIND_ARITHMETIC = "arithmetic-no-overflow"
KIND_BALANCE = "balance-conservation"
KIND_SUPPLY = "monotonic-supply"
KIND_NO_PANIC = "no-panic-on-valid-input"

_DEFAULT_OUTPUT_DIR = "audit-output"

# Keyword → kind classification, matched against id + category + statement text.
_ARITHMETIC_HINT = re.compile(r"arithmetic|overflow|underflow|\bmath\b|wrap", re.IGNORECASE)
_SUPPLY_HINT = re.compile(r"supply|\bshare|vault|\bmint\b|monotonic", re.IGNORECASE)
_BALANCE_HINT = re.compile(
    r"conservation|balance|value-accounting|funds|lamport|deposit|withdraw",
    re.IGNORECASE,
)

# Kani "VERIFICATION:- FAILED" lines and the harness they belong to.
_HARNESS_LINE = re.compile(r"Checking harness\s+(?P<name>[\w:]+)")
_VERIFY_FAILED = re.compile(r"VERIFICATION:-\s*FAILED", re.IGNORECASE)


@dataclass(frozen=True)
class Harness:
    """One generated proof harness for a single invariant."""

    invariant_id: str
    kind: str
    fn_name: str
    source: str


def _statement(inv: dict[str, Any]) -> str:
    """Pull the human-readable statement out of a pack's invariant dict.

    Packs name this field differently: ``statement`` (rust_wasm, solana),
    ``invariant`` (ink), ``description`` (cosmwasm).
    """
    for key in ("statement", "invariant", "description"):
        val = inv.get(key)
        if isinstance(val, str) and val:
            return val
    return ""


def _classify(inv: dict[str, Any]) -> str:
    """Map an invariant onto one of the four harness kinds."""
    hay = " ".join(
        str(inv.get(k, "")) for k in ("id", "category", "statement", "invariant", "description")
    )
    if _ARITHMETIC_HINT.search(hay):
        return KIND_ARITHMETIC
    if _SUPPLY_HINT.search(hay):
        return KIND_SUPPLY
    if _BALANCE_HINT.search(hay):
        return KIND_BALANCE
    return KIND_NO_PANIC


def _slug(inv_id: str) -> str:
    """Turn an invariant id into a safe Rust identifier fragment."""
    cleaned = re.sub(r"[^0-9a-zA-Z]+", "_", inv_id).strip("_").lower()
    return cleaned or "invariant"


_KIND_BODY: dict[str, str] = {
    KIND_ARITHMETIC: """    // arithmetic-no-overflow: amount-typed arithmetic must not silently wrap.
    let a: u128 = kani::any();
    let b: u128 = kani::any();
    // TODO({pack}): replace a/b with the value-carrying operands this entrypoint
    //   reads, and call the real checked_/saturating_ arithmetic under test.
    match a.checked_add(b) {{
        Some(sum) => assert!(sum >= a && sum >= b),
        None => {{ /* overflow correctly rejected by the checked path */ }}
    }}""",
    KIND_BALANCE: """    // balance-conservation: no path implicitly mints or burns value.
    let credited: u128 = kani::any();
    let moved: u128 = kani::any();
    kani::assume(moved <= credited);
    // TODO({pack}): model the contract ledger before/after the operation and
    //   read the real totals back instead of this identity.
    let before = credited;
    let after = (credited - moved) + moved;
    assert_eq!(before, after, "value must be conserved across the operation");""",
    KIND_SUPPLY: """    // monotonic-supply: total supply / shares move only in the intended
    // direction for the operation under test.
    let supply: u128 = kani::any();
    let minted: u128 = kani::any();
    // TODO({pack}): drive the mint/burn entrypoint and read total_supply back
    //   rather than modelling the delta directly.
    match supply.checked_add(minted) {{
        Some(next) => assert!(next >= supply, "mint must not decrease supply"),
        None => {{ /* supply overflow correctly rejected */ }}
    }}""",
    KIND_NO_PANIC: """    // no-panic-on-valid-input: a recoverable condition returns Err rather
    // than trapping the whole message.
    let input: u64 = kani::any();
    // TODO({pack}): feed `input` through the entrypoint and assert it returns
    //   Result::Err (not panic/unwrap/trap) on out-of-range but valid input.
    let _ = input;""",
}


def _render(inv: dict[str, Any], kind: str) -> Harness:
    inv_id = str(inv.get("id") or "invariant")
    fn_name = f"kani_{_slug(inv_id)}"
    statement = _statement(inv) or "(no statement provided)"
    category = str(inv.get("category") or "")
    body = _KIND_BODY[kind].format(pack="{pack}")  # placeholder swapped below
    header = (
        f"// Kani proof harness for invariant `{inv_id}` [{kind}]\n"
        f"// category: {category}\n"
        f"// {statement}\n"
        f"//\n"
        f"// This is a p5 scaffold: fill in the `// TODO` markers with the\n"
        f"// contract-specific state construction before it proves anything.\n"
        f"#[cfg(kani)]\n"
        f"#[kani::proof]\n"
        f"fn {fn_name}() {{\n"
    )
    source = header + body + "\n}\n"
    return Harness(invariant_id=inv_id, kind=kind, fn_name=fn_name, source=source)


def _build(invariants: list[dict[str, Any]], *, pack: str) -> list[Harness]:
    """Build one harness per invariant, with the pack name woven into TODOs."""
    harnesses: list[Harness] = []
    seen: set[str] = set()
    for inv in invariants:
        if not isinstance(inv, dict):
            continue
        kind = _classify(inv)
        harness = _render(inv, kind)
        fn_name = harness.fn_name
        # Guarantee unique Rust fn names when ids collide after slugging.
        if fn_name in seen:
            suffix = 2
            while f"{fn_name}_{suffix}" in seen:
                suffix += 1
            fn_name = f"{fn_name}_{suffix}"
            harness = Harness(
                invariant_id=harness.invariant_id,
                kind=harness.kind,
                fn_name=fn_name,
                source=harness.source.replace(harness.fn_name + "()", fn_name + "()"),
            )
        seen.add(fn_name)
        # Weave the concrete pack name into the TODO fill-ins.
        harness = Harness(
            invariant_id=harness.invariant_id,
            kind=harness.kind,
            fn_name=harness.fn_name,
            source=harness.source.replace("{pack}", pack),
        )
        harnesses.append(harness)
    return harnesses


def generate_harnesses(invariants: list[dict[str, Any]], *, pack: str) -> dict[str, str]:
    """Emit a ``#[kani::proof]`` harness source per invariant, keyed by its id.

    Each invariant is classified into one of the four harness kinds and rendered
    with ``// TODO`` fill-ins for the pack-specific state setup.
    """
    return {h.invariant_id: h.source for h in _build(invariants, pack=pack)}


def _parse_failures(output: str, *, pack: str) -> list[dict[str, Any]]:
    """Turn ``cargo kani`` output into failed-property findings."""
    findings: list[dict[str, Any]] = []
    current = ""
    for line in output.splitlines():
        m = _HARNESS_LINE.search(line)
        if m is not None:
            current = m.group("name")
            continue
        if _VERIFY_FAILED.search(line):
            findings.append({
                "detector": f"{pack}.kani",
                "category": "formal-verification",
                "severity": "high",
                "confidence": 0.6,
                "message": (
                    f"Kani verification FAILED for harness {current or '<unknown>'}"
                ),
                "harness": current,
            })
    return findings


def run_kani(
    program_dir: Path,
    *,
    invariants: list[dict[str, Any]] | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    pack: str = "rust_wasm",
    timeout: int = 900,
) -> dict[str, Any]:
    """Generate Kani harnesses for *invariants* and run ``cargo kani``.

    Writes the harness sources under ``<output_dir>/<pack>/kani/`` and a
    ``kani.json`` payload under ``<output_dir>/<pack>/``. When the ``cargo-kani``
    binary is absent (or *skip_tools* is set) the harnesses are still written but
    the run degrades gracefully, returning ``{"available": false, ...}`` instead
    of raising.
    """
    program_dir = Path(program_dir).resolve()
    invariants = invariants or []
    harnesses = _build(invariants, pack=pack)

    out_root = Path(output_dir) if output_dir is not None else program_dir / _DEFAULT_OUTPUT_DIR
    pack_dir = (out_root / pack).resolve()
    kani_dir = pack_dir / "kani"

    harness_rows: list[dict[str, Any]] = []
    if harnesses:
        kani_dir.mkdir(parents=True, exist_ok=True)
        for h in harnesses:
            rel = f"{_slug(h.invariant_id)}.rs"
            (kani_dir / rel).write_text(h.source)
            harness_rows.append({
                "id": h.invariant_id,
                "kind": h.kind,
                "fn": h.fn_name,
                "file": str(kani_dir / rel),
            })

    payload: dict[str, Any] = {
        "tool": "cargo kani",
        "pack": pack,
        "available": False,
        "ran": False,
        "ok": False,
        "skippedReason": "",
        "harnessDir": str(kani_dir),
        "harnesses": harness_rows,
        "findings": [],
    }

    binary = shutil.which(KANI_BINARY)
    available = binary is not None
    payload["available"] = available

    if skip_tools:
        payload["skippedReason"] = "skipped (--skip-tools)"
    elif not available:
        payload["skippedReason"] = f"{KANI_BINARY} not found on PATH"
    else:
        proc = run(["cargo", "kani"], cwd=program_dir, timeout=timeout)
        combined = f"{proc.stdout}\n{proc.stderr}"
        payload["ran"] = True
        payload["ok"] = proc.returncode == 0
        payload["findings"] = _parse_failures(combined, pack=pack)

    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "kani.json").write_text(json.dumps(payload, indent=2))
    return payload
