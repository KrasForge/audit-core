"""Dynamic-analysis harness generation for the TON pack (Phase 5, p5).

The TON parity of the Solana Trident (:mod:`audit_core.solana.dynamic.trident`)
and Soroban/rust_wasm Kani (:mod:`audit_core.rust_wasm.kani`) harness
generators. TON has no in-language property/fuzz runner; the ecosystem's actual
dynamic-testing surface is the TypeScript ``@ton/sandbox`` harness a Blueprint
project scaffolds (the ``blueprint`` tool the pack's
:mod:`audit_core.ton.toolspec` already advertises). So this turns the p2
threat-model *invariants* into property/invariant-shaped ``@ton/sandbox``
``*.spec.ts`` test scaffolds: one ``describe``/``it`` per invariant that drives
the contract under randomized input and asserts the invariant holds after every
message, with ``// TODO`` fill-ins for the contract-specific wiring.

Two layers, mirroring the sibling packs:

* :func:`generate_harness` / :func:`write_harness` emit the scaffold source
  text. They are deterministic, offline, and dependency-free -- they do *not*
  require ``@ton/sandbox`` to be installed; the scaffolds are source, not a run.
* :func:`run_dynamic` writes the scaffolds under ``<out>/ton/dynamic/``, invokes
  ``blueprint test`` when the binary is present (degrading gracefully to a
  scaffold-only run, ``{"available": false, ...}``, when it is not or when
  ``skip_tools`` is set), folds any test failures into findings, and returns the
  ``dynamic.json`` payload.

The scaffolds are p5 leads, not proven properties: a real check needs the
contract's own state construction wired in where the ``// TODO`` markers sit.
"""

from __future__ import annotations

import re
import shutil
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.runner import run
from audit_core.ton import taxonomy
from audit_core.ton.artefacts import TON_DIR

# The Blueprint framework drives @ton/sandbox tests; usually invoked as
# ``npx blueprint test``. The bare ``blueprint`` binary is the toolspec entry.
BLUEPRINT_BINARY = "blueprint"

# Subdirectory (under ``<out>/ton``) the harness scaffolds are written into.
DYNAMIC_SUBDIR = "dynamic"

# Default audit output directory, mirroring the pack CLI.
_DEFAULT_OUTPUT_DIR = "audit-output"

_DETECTOR = "ton.dynamic"


# ── Per-category property strategy ──────────────────────────────────────────
#
# taxonomy category id -> (how an attacker drives the entrypoint,
#                          what the harness must assert after each round).
_PROPERTY_HINT: dict[str, tuple[str, str]] = {
    "native-value-accounting": (
        "send deposits/withdrawals with randomized msg_value from the "
        "attacker treasury",
        "the total TON tracked by the contract equals credited positions -- "
        "no path implicitly mints or burns value and every deposit stays "
        "withdrawable",
    ),
    "reentrancy": (
        "trigger an outbound send and feed a re-entrant / bounced message "
        "back before the next round",
        "committed storage read back after the send matches the pre-send "
        "value -- no follow-up message observes stale state or double-spends",
    ),
    "unchecked-arithmetic": (
        "drive the amount-carrying entrypoint with boundary and random "
        "values (0, 1, max, and a spread in between)",
        "the balance/accumulator read back equals the checked (muldiv/"
        "range-guarded) expected result -- arithmetic never silently wraps "
        "or rounds wrong",
    ),
    "dos-griefing": (
        "send a caller-sized collection / repeat count that grows each round",
        "the transaction stays within the gas limit and does not revert "
        "purely because a caller sized the input",
    ),
    "replay-seqno": (
        "resend the exact same external message (same seqno/nonce) a second "
        "time",
        "the replayed delivery is rejected -- accept_message() runs at most "
        "once per seqno",
    ),
    "missing-bounce-handling": (
        "force an outbound delivery to fail so it bounces back to the "
        "contract",
        "the contract observes and handles the bounce -- a failed send is "
        "never silently swallowed while accounting proceeds as if it "
        "succeeded",
    ),
}

# Fallback for any invariant whose category is not in the map above.
_DEFAULT_HINT: tuple[str, str] = (
    "drive the entrypoint the way an attacker would, with randomized input "
    "each round",
    "the invariant above holds after the message is applied (compare state "
    "read back from the contract against its pre-state)",
)


# ── Harness scaffold template ───────────────────────────────────────────────

_SPEC_TEMPLATE = textwrap.dedent("""\
    // Auto-generated @ton/sandbox invariant harness for {inv_id} [{category}].
    // Invariant: {statement}
    // Category: {category_title} (severity: {severity})
    //
    // p5-style dynamic-analysis scaffold -- the TON analogue of the Solana
    // Trident / Soroban Kani harnesses. It is property/invariant-shaped: it
    // drives the contract under randomized input and asserts the invariant
    // holds after every message. Drop it alongside the project's other
    // *.spec.ts files (a Blueprint scaffold) and fill in the `// TODO`
    // markers. It is a runnable-shaped starting point, not a proven property;
    // as shipped it passes vacuously (the assert is a placeholder).
    //
    // Entrypoints in scope: {entrypoints}

    import {{ Blockchain, SandboxContract, TreasuryContract }} from '@ton/sandbox';
    import {{ Cell, toNano }} from '@ton/core';
    import '@ton/test-utils';

    // Number of randomized rounds this property harness drives.
    const ROUNDS = 64;

    describe('invariant: {inv_id}', () => {{
        let blockchain: Blockchain;
        let deployer: SandboxContract<TreasuryContract>;
        let attacker: SandboxContract<TreasuryContract>;
        // TODO: bind the deployed contract under test via the project's
        // generated wrapper (Blueprint's wrappers/<Contract>.ts).

        beforeEach(async () => {{
            blockchain = await Blockchain.create();
            deployer = await blockchain.treasury('deployer');
            attacker = await blockchain.treasury('attacker');
            // TODO: deploy/instantiate the contract and seed realistic state
            // (fund it, set the owner, seed balances/shares).
        }});

        it('{fn_name}', async () => {{
            for (let round = 0; round < ROUNDS; round++) {{
                // === CAPTURE PRE-STATE ===
                // TODO: read the state this invariant constrains (e.g. via a
                // get-method) before the message is applied.

                // === DRIVE ===
                // {drive_hint}
                // const result = await contract.send(attacker.getSender(), ...);

                // === ASSERT INVARIANT ===
                // Expected: {assert_hint}
                // TODO: replace this placeholder with the concrete invariant
                // check above (compare pre/post state read back from the
                // contract).
                expect(true).toBe(true);
            }}
        }});
    }});
""")


@dataclass(frozen=True)
class Harness:
    """One generated property harness for a single invariant."""

    invariant_id: str
    category: str
    fn_name: str
    source: str


def _slug(inv_id: str) -> str:
    """Turn an invariant id into a safe identifier fragment."""
    cleaned = re.sub(r"[^0-9a-zA-Z]+", "_", inv_id).strip("_").lower()
    return cleaned or "invariant"


def _one_line(value: object) -> str:
    return " ".join(str(value).split())


def _build(
    invariants: list[dict[str, Any]],
    entrypoints: list[str] | None = None,
) -> list[Harness]:
    """Build one property harness per invariant, with unique fn/file names."""
    ep_label = ", ".join(entrypoints or []) or "<none detected>"
    harnesses: list[Harness] = []
    seen: set[str] = set()
    for inv in invariants:
        if not isinstance(inv, dict):
            continue
        inv_id = str(inv.get("id") or "invariant")
        category = str(inv.get("category") or "")
        drive_hint, assert_hint = _PROPERTY_HINT.get(category, _DEFAULT_HINT)
        cat = taxonomy.CATEGORIES.get(category)
        category_title = cat.title if cat is not None else category
        severity = str(inv.get("severity") or (cat.default_severity if cat else ""))

        fn_name = f"holds_{_slug(inv_id)}"
        # Guarantee unique fn/file names when ids collide after slugging.
        if fn_name in seen:
            suffix = 2
            while f"{fn_name}_{suffix}" in seen:
                suffix += 1
            fn_name = f"{fn_name}_{suffix}"
        seen.add(fn_name)

        source = _SPEC_TEMPLATE.format(
            inv_id=inv_id,
            category=category,
            statement=_one_line(inv.get("statement") or "(no statement provided)"),
            category_title=_one_line(category_title),
            severity=severity,
            entrypoints=_one_line(ep_label),
            fn_name=fn_name,
            drive_hint=_one_line(drive_hint),
            assert_hint=_one_line(assert_hint),
        )
        harnesses.append(Harness(inv_id, category, fn_name, source))
    return harnesses


def generate_harness(
    invariants: list[dict[str, Any]],
    entrypoints: list[str] | None = None,
) -> dict[str, str]:
    """Return a mapping of harness file name -> ``@ton/sandbox`` TS source.

    One property/invariant-shaped ``*.spec.ts`` scaffold is emitted per
    invariant, each with ``// TODO`` fill-ins for the contract-specific state
    setup, message dispatch, and assertion. Deterministic and offline: the
    scaffolds are source text and do not require ``@ton/sandbox`` installed.
    """
    return {f"{h.fn_name}.spec.ts": h.source for h in _build(invariants, entrypoints)}


def write_harness(
    invariants: list[dict[str, Any]],
    out_dir: Path,
    entrypoints: list[str] | None = None,
) -> list[Path]:
    """Write the generated harness scaffolds into *out_dir*; return the paths."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, content in generate_harness(invariants, entrypoints).items():
        path = out_dir / name
        path.write_text(content)
        written.append(path)
    return written


# ── Tool-run ingestion (blueprint test) ─────────────────────────────────────

# Jest/mocha-style failure markers Blueprint's test runner emits.
_JEST_FAIL = re.compile(r"^\s*(?:[●✕✗×]|\d+\)|✕)\s+(.+?)\s*$")
_TVM_EXIT = re.compile(r"(?i)\b(?:compute phase )?exit(?:\s*_?)code[:\s]+(-?\d+)")


def parse_violations(text: str) -> list[dict[str, str]]:
    """Extract test failures from ``blueprint test`` output as ``{kind, message}``.

    Exercised directly against captured tool output so a seeded failure is
    caught even without the ``@ton/sandbox`` toolchain present.
    """
    seen: set[str] = set()
    out: list[dict[str, str]] = []

    def add(kind: str, message: str) -> None:
        message = message.strip()
        if message and message not in seen:
            seen.add(message)
            out.append({"kind": kind, "message": message})

    for line in text.splitlines():
        m = _TVM_EXIT.search(line)
        if m and m.group(1) not in ("0",):
            add("tvm-exit", _one_line(line))
            continue
        m = _JEST_FAIL.match(line)
        if m:
            add("test-failure", m.group(1))
    return out


def _to_findings(violations: list[dict[str, str]]) -> list[dict[str, Any]]:
    return [
        {
            "detector": _DETECTOR,
            "category": "dynamic-analysis",
            "severity": "high",
            "confidence": 0.6,
            "message": f"{v['kind']}: {v['message']}",
        }
        for v in violations
    ]


def run_dynamic(
    program_dir: Path,
    *,
    invariants: list[dict[str, Any]] | None = None,
    entrypoints: list[str] | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    timeout: int = 900,
) -> dict[str, Any]:
    """Generate ``@ton/sandbox`` harnesses and optionally run ``blueprint test``.

    When *invariants* / *entrypoints* are not supplied they are derived from the
    program's p2 threat model and fingerprint. The scaffolds are written under
    ``<output_dir>/ton/dynamic/`` (when *output_dir* is given) regardless of
    tool availability; ``blueprint test`` is only invoked when its binary is on
    PATH and *skip_tools* is not set, degrading gracefully otherwise. Returns
    the ``dynamic.json`` payload.
    """
    program_dir = Path(program_dir).resolve()

    if invariants is None or entrypoints is None:
        if invariants is None:
            from audit_core.ton.threat_model import run_threat_model

            tm = run_threat_model(program_dir)
            raw_inv = tm.get("invariants", [])
            invariants = [i for i in raw_inv if isinstance(i, dict)]
        if entrypoints is None:
            from audit_core.ton.fingerprint import run_fingerprint

            fp = run_fingerprint(program_dir)
            entrypoints = [
                str(e.get("name", ""))
                for e in fp.get("entryPoints", [])
                if isinstance(e, dict) and e.get("name")
            ]

    harnesses = _build(invariants, entrypoints)

    harness_dir: Path | None = None
    harness_rows: list[dict[str, Any]] = []
    if output_dir is not None:
        harness_dir = (Path(output_dir) / TON_DIR / DYNAMIC_SUBDIR).resolve()
        if harnesses:
            harness_dir.mkdir(parents=True, exist_ok=True)
        for h in harnesses:
            name = f"{h.fn_name}.spec.ts"
            (harness_dir / name).write_text(h.source)
            harness_rows.append(
                {
                    "id": h.invariant_id,
                    "category": h.category,
                    "fn": h.fn_name,
                    "file": str(harness_dir / name),
                }
            )
    else:
        harness_rows = [
            {
                "id": h.invariant_id,
                "category": h.category,
                "fn": h.fn_name,
                "file": f"{TON_DIR}/{DYNAMIC_SUBDIR}/{h.fn_name}.spec.ts",
            }
            for h in harnesses
        ]

    payload: dict[str, Any] = {
        "tool": "blueprint test (@ton/sandbox)",
        "pack": TON_DIR,
        "available": False,
        "ran": False,
        "ok": False,
        "skippedReason": "",
        "harnessDir": str(harness_dir) if harness_dir is not None
        else f"{TON_DIR}/{DYNAMIC_SUBDIR}",
        "harnessesGenerated": len(harness_rows),
        "harnesses": harness_rows,
        "findings": [],
    }

    binary = shutil.which(BLUEPRINT_BINARY)
    payload["available"] = binary is not None

    if skip_tools:
        payload["skippedReason"] = "skipped (--skip-tools)"
    elif binary is None:
        payload["skippedReason"] = f"{BLUEPRINT_BINARY} not found on PATH"
    else:
        proc = run([BLUEPRINT_BINARY, "test"], cwd=program_dir, timeout=timeout)
        combined = f"{proc.stdout}\n{proc.stderr}"
        violations = parse_violations(combined)
        payload["ran"] = True
        payload["ok"] = proc.returncode == 0 and not violations
        payload["findings"] = _to_findings(violations)

    return payload
