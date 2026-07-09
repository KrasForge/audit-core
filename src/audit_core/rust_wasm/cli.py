"""rust_wasm pack command registration.

The pack exposes a single ``register(subparsers)`` entry point that the main CLI
calls once. All rust_wasm subcommands are added here so the main ``cli.py`` need
only reference the pack by name, keeping the seam intact.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"
RUST_WASM_DIR = "rust_wasm"


def _cmd_rust_wasm_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.rust_wasm.checks import run_findings
    from audit_core.rust_wasm.detectors import DetectorContext
    from audit_core.rust_wasm.source import load_program

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    sources = load_program(program)
    ctx = DetectorContext.from_sources(
        program, [(sf.path, sf.text) for sf in sources]
    )
    payload = run_findings(ctx)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / RUST_WASM_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_rust_wasm_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.rust_wasm.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    payload = run_threat_model(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / RUST_WASM_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_rust_wasm_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.rust_wasm.exploit import run_exploit_gen

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(program, output_dir=output_dir)

    out_path = (output_dir / RUST_WASM_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_rust_wasm_kani(args: argparse.Namespace) -> None:
    import sys

    from audit_core.rust_wasm.kani import run_kani
    from audit_core.rust_wasm.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    tm_path = (output_dir / RUST_WASM_DIR / "threat-model.json").resolve()
    invariants: list[dict] = []
    if tm_path.is_file():
        try:
            invariants = json.loads(tm_path.read_text()).get("invariants", [])
        except (json.JSONDecodeError, ValueError):
            invariants = []
    if not invariants:
        invariants = run_threat_model(program).get("invariants", [])

    payload = run_kani(
        program,
        invariants=invariants,
        output_dir=output_dir,
        skip_tools=args.skip_tools,
        pack=RUST_WASM_DIR,
    )
    print(json.dumps(payload, indent=2))


def _cmd_rust_wasm_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.rust_wasm.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:26} {c.default_severity:6} {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the rust_wasm pack subcommands to *sub*."""
    p_det = sub.add_parser(
        "rust-wasm-detect",
        help="Run the rust_wasm static detectors over a program into findings.json",
    )
    p_det.add_argument(
        "program", type=Path, help="Path to the Rust/Wasm contract or workspace"
    )
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_rust_wasm_detect)

    p_tm = sub.add_parser(
        "rust-wasm-threat-model",
        help=(
            "Build the rust_wasm p2 threat model over a program into "
            "threat-model.json"
        ),
    )
    p_tm.add_argument(
        "program", type=Path, help="Path to the Rust/Wasm contract or workspace"
    )
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_rust_wasm_threat_model)

    p_exp = sub.add_parser(
        "rust-wasm-exploit-gen",
        help=(
            "Generate p6 exploit-PoC scaffolds from findings.json into "
            "rust_wasm/exploit-prep.json (+ Rust test stubs under "
            "rust_wasm/exploits/)"
        ),
    )
    p_exp.add_argument(
        "program", type=Path, help="Path to the Rust/Wasm contract or workspace"
    )
    p_exp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_exp.set_defaults(func=_cmd_rust_wasm_exploit_gen)

    p_kani = sub.add_parser(
        "rust-wasm-kani",
        help=(
            "Generate Kani (p5) proof harnesses from the p2 invariants and run "
            "cargo kani into rust_wasm/kani.json (+ harnesses under rust_wasm/kani/)"
        ),
    )
    p_kani.add_argument(
        "program", type=Path, help="Path to the Rust/Wasm contract or workspace"
    )
    p_kani.add_argument(
        "--skip-tools", action="store_true", help="Do not invoke cargo kani"
    )
    p_kani.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_kani.set_defaults(func=_cmd_rust_wasm_kani)

    p_tax = sub.add_parser(
        "rust-wasm-taxonomy",
        help="List the rust_wasm vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_rust_wasm_taxonomy)
